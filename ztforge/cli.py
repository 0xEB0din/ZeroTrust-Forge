"""
CLI interface for ZeroTrust-Forge.

Provides commands for policy management, certificate operations,
segmentation analysis, and monitoring.
"""

from __future__ import annotations

import json
import logging
import sys
from pathlib import Path

import click
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.tree import Tree

from ztforge.core.config import ForgeConfig
from ztforge.core.engine import AccessRequest, PolicyEngine
from ztforge.core.identity import AuthMethod, DevicePosture, IdentityContext
from ztforge.policies.mtls import CertificateAuthority
from ztforge.policies.segmentation import Segment, SegmentationPolicy, SegmentRule
from ztforge.network.segments import NetworkTopology

console = Console()


@click.group()
@click.option("--config", "-c", default=None, help="Path to forge config YAML")
@click.option("--verbose", "-v", is_flag=True, help="Enable debug logging")
@click.pass_context
def main(ctx: click.Context, config: str | None, verbose: bool) -> None:
    """ZeroTrust-Forge — Zero Trust architecture framework."""
    ctx.ensure_object(dict)

    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(level=level, format="%(levelname)s %(name)s: %(message)s")

    if config:
        ctx.obj["config"] = ForgeConfig.from_yaml(config)
    else:
        ctx.obj["config"] = ForgeConfig()


# ── Policy commands ──────────────────────────────────────────────


@main.group()
def policy() -> None:
    """Manage and evaluate access policies."""


@policy.command("load")
@click.argument("policy_dir", type=click.Path(exists=True))
@click.pass_context
def policy_load(ctx: click.Context, policy_dir: str) -> None:
    """Load and validate policies from a directory."""
    engine = PolicyEngine(ctx.obj["config"])
    count = engine.load_policies(policy_dir)
    console.print(f"[green]Loaded {count} policies from {policy_dir}[/green]")

    table = Table(title="Loaded Policies")
    table.add_column("Name", style="cyan")
    table.add_column("Resource", style="white")
    table.add_column("Actions", style="yellow")
    table.add_column("Priority", justify="right")

    for p in engine.policies:
        table.add_row(p.name, p.resource_pattern, ", ".join(p.allowed_actions), str(p.priority))

    console.print(table)


@policy.command("evaluate")
@click.option("--principal", "-p", required=True, help="Identity principal")
@click.option("--resource", "-r", required=True, help="Target resource")
@click.option("--action", "-a", default="read", help="Action (read/write/execute/admin)")
@click.option("--auth", default="bearer_token", help="Auth method")
@click.option("--policy-dir", default="policies", help="Policy directory")
@click.pass_context
def policy_evaluate(
    ctx: click.Context, principal: str, resource: str, action: str, auth: str, policy_dir: str
) -> None:
    """Evaluate an access request against loaded policies."""
    identity = IdentityContext(
        principal=principal,
        auth_method=AuthMethod(auth),
        roles=["engineer"],
        device=DevicePosture(os_patched=True, firewall_enabled=True, disk_encrypted=True),
    )

    engine = PolicyEngine(ctx.obj["config"])
    engine.load_policies(policy_dir)

    request = AccessRequest(identity=identity, resource=resource, action=action)
    verdict = engine.evaluate(request)

    color = "green" if verdict.is_allowed else "red"
    console.print(Panel(
        f"Decision: [{color}]{verdict.decision.value.upper()}[/{color}]\n"
        f"Trust Score: {verdict.trust_score:.4f}\n"
        f"Policy: {verdict.matched_policy or 'none'}\n"
        f"Reasons: {', '.join(verdict.reasons) if verdict.reasons else 'none'}",
        title=f"Access Verdict — {principal} → {resource}",
    ))


# ── Certificate commands ─────────────────────────────────────────


@main.group()
def certs() -> None:
    """Certificate and mTLS management."""


@certs.command("init-ca")
@click.option("--cn", default="ZTForge Internal CA", help="CA Common Name")
@click.option("--days", default=365, help="CA validity in days")
@click.option("--out", default="ca.pem", help="Output path for CA certificate")
def certs_init_ca(cn: str, days: int, out: str) -> None:
    """Initialize a new Certificate Authority."""
    ca = CertificateAuthority(cn=cn, validity_days=days)
    ca.initialize()
    ca.save_ca_cert(out)

    info = ca.get_ca_info()
    console.print(Panel(
        f"CN: {info['cn']}\n"
        f"Valid: {info['not_before']} — {info['not_after']}\n"
        f"Serial: {info['serial']}\n"
        f"Saved to: {out}",
        title="CA Initialized",
        style="green",
    ))


@certs.command("issue")
@click.argument("service_name")
@click.option("--san", multiple=True, help="Subject Alternative Names")
@click.option("--days", default=90, help="Certificate validity in days")
@click.option("--cert-out", default=None, help="Certificate output path")
@click.option("--key-out", default=None, help="Key output path")
def certs_issue(
    service_name: str, san: tuple[str, ...], days: int, cert_out: str | None, key_out: str | None
) -> None:
    """Issue a service certificate."""
    ca = CertificateAuthority()
    ca.initialize()

    cert_pem, key_pem = ca.issue_service_cert(
        service_name, sans=list(san) if san else None, validity_days=days
    )

    cert_path = cert_out or f"{service_name}.crt"
    key_path = key_out or f"{service_name}.key"

    Path(cert_path).write_bytes(cert_pem)
    Path(key_path).write_bytes(key_pem)

    console.print(f"[green]Certificate: {cert_path}[/green]")
    console.print(f"[green]Private key: {key_path}[/green]")


# ── Segmentation commands ────────────────────────────────────────


@main.group()
def segment() -> None:
    """Network micro-segmentation management."""


@segment.command("topology")
@click.option("--policy-dir", default="policies", help="Policy directory with segmentation config")
def segment_topology(policy_dir: str) -> None:
    """Display the network segmentation topology."""
    seg_policy = _load_segmentation_from_yaml(policy_dir)
    if not seg_policy:
        console.print("[yellow]No segmentation config found[/yellow]")
        return

    topology = NetworkTopology(seg_policy)

    tree = Tree("[bold]Network Topology[/bold]")
    for name, seg in seg_policy.segments.items():
        branch = tree.add(f"[cyan]{name}[/cyan] ({seg.cidr})")
        conns = topology.get_segment_connections(name)
        for out in conns["outbound"]:
            branch.add(f"→ {out['to']} [dim]ports={out['ports']}[/dim]")

    console.print(tree)

    # Show transitive risks
    risks = topology.find_transitive_risks()
    if risks:
        console.print(f"\n[red bold]Transitive Risk Paths ({len(risks)}):[/red bold]")
        for risk in risks:
            console.print(f"  [red]•[/red] {risk['description']}")
    else:
        console.print("\n[green]No transitive risk paths detected.[/green]")


@segment.command("check")
@click.option("--source", "-s", required=True, help="Source segment")
@click.option("--dest", "-d", required=True, help="Destination segment")
@click.option("--port", "-p", type=int, required=True, help="Port number")
@click.option("--protocol", default="tcp", help="Protocol")
@click.option("--policy-dir", default="policies", help="Policy directory")
def segment_check(source: str, dest: str, port: int, protocol: str, policy_dir: str) -> None:
    """Check if traffic between segments is allowed."""
    seg_policy = _load_segmentation_from_yaml(policy_dir)
    if not seg_policy:
        console.print("[yellow]No segmentation config found[/yellow]")
        return

    verdict = seg_policy.check_traffic(source, dest, port, protocol)
    color = "green" if verdict.allowed else "red"
    console.print(f"[{color}]{verdict}[/{color}]")


# ── Info commands ────────────────────────────────────────────────


@main.command("info")
@click.pass_context
def info(ctx: click.Context) -> None:
    """Show current configuration and status."""
    config = ctx.obj["config"]
    console.print(Panel(
        f"Environment: {config.environment}\n"
        f"Trust threshold: {config.trust_score_threshold}\n"
        f"Session timeout: {config.session_timeout_minutes} min\n"
        f"Policy dir: {config.policy_dir}\n"
        f"Enforce mTLS: {config.tls.enforce_mtls}\n"
        f"Min TLS version: {config.tls.min_tls_version}\n"
        f"Monitoring: {'enabled' if config.monitoring.enabled else 'disabled'}\n"
        f"Anomaly threshold: {config.monitoring.anomaly_threshold}\n"
        f"Default deny: {config.segmentation.default_deny}",
        title="ZeroTrust-Forge Configuration",
    ))


def _load_segmentation_from_yaml(policy_dir: str) -> SegmentationPolicy | None:
    """Load segmentation policy from YAML files in the policy directory."""
    import yaml

    seg_policy = SegmentationPolicy(default_deny=True)
    policy_path = Path(policy_dir)

    if not policy_path.is_dir():
        return None

    for f in sorted(policy_path.glob("*.yaml")):
        with open(f) as fh:
            data = yaml.safe_load(fh)
        if not data:
            continue

        for seg_data in data.get("segments", []):
            seg = Segment(
                name=seg_data["name"],
                cidr=seg_data["cidr"],
                vlan_id=seg_data.get("vlan_id"),
                environment=seg_data.get("environment", "production"),
                classification=seg_data.get("classification", "internal"),
                tags=seg_data.get("tags", []),
            )
            try:
                seg_policy.add_segment(seg)
            except ValueError:
                pass  # already exists

        for rule_data in data.get("segment_rules", []):
            rule = SegmentRule(
                name=rule_data["name"],
                source_segment=rule_data["source"],
                destination_segment=rule_data["destination"],
                allowed_ports=rule_data.get("ports", []),
                allowed_protocols=rule_data.get("protocols", ["tcp"]),
                deny=rule_data.get("deny", False),
                priority=rule_data.get("priority", 100),
            )
            try:
                seg_policy.add_rule(rule)
            except ValueError:
                pass

    return seg_policy if seg_policy.segments else None


if __name__ == "__main__":
    main()
