# ZeroTrust-Forge

A policy-as-code Zero Trust framework that enforces **never trust, always verify** across network segmentation, identity verification, mTLS service mesh, and continuous anomaly detection.

Built for security architects who need a programmable, auditable trust evaluation layer — not another marketing checkbox.

---

## What This Actually Does

Most "Zero Trust" tooling is a wrapper around an API gateway with some RBAC bolted on. ZeroTrust-Forge takes a different approach:

1. **Every access request gets a computed trust score** — not a binary allow/deny. The score factors in identity strength, device posture, session freshness, network segment, and policy match.

2. **Policies are YAML, versioned in git** — no click-ops. Define access tiers, segmentation rules, and mTLS communication policies as code. Review them in PRs.

3. **Micro-segmentation with transitive risk detection** — the topology engine doesn't just enforce segment boundaries. It traces indirect paths between segments and flags lateral movement risks you didn't explicitly allow.

4. **Anomaly detection with EWMA baselines** — per-principal behavioral baselining catches access pattern deviations in real time (denial spikes, cross-segment probes, session anomalies).

---

## Architecture

```
                    +------------------+
                    |   CLI / API      |
                    +--------+---------+
                             |
                    +--------v---------+
                    |   Policy Engine  |  <-- trust score evaluation
                    |   (core/engine)  |      default-deny, least privilege
                    +---+---------+----+
                        |         |
           +------------+         +-------------+
           |                                     |
+----------v-----------+           +-------------v-----------+
|  Identity Verifier   |           |  Segmentation Policy    |
|  (core/identity)     |           |  (policies/segmentation)|
|                      |           |                         |
|  - Auth strength     |           |  - CIDR-based segments  |
|  - Device posture    |           |  - Port/protocol rules  |
|  - Session freshness |           |  - VLAN tagging         |
|  - Role/group checks |           |  - Overlap detection    |
+----------+-----------+           +-------------+-----------+
           |                                     |
+----------v-----------+           +-------------v-----------+
|  mTLS Certificate    |           |  Network Topology       |
|  Authority           |           |  (network/segments)     |
|  (policies/mtls)     |           |                         |
|                      |           |  - Graph-based model    |
|  - ECDSA P-384 CA    |           |  - Path finding (BFS)   |
|  - Service cert      |           |  - Transitive risk      |
|    issuance          |           |    detection            |
|  - SAN validation    |           |  - Topology export      |
+----------------------+           +-------------------------+
           |
+----------v-------------------+
|  Monitoring Pipeline         |
|  (monitoring/)               |
|                              |
|  - Event collector (ring     |
|    buffer, listener hooks)   |
|  - Anomaly detector (EWMA   |
|    baselines, z-score)       |
|  - Real-time alerting with   |
|    cooldown suppression      |
+------------------------------+
```

### Trust Score Computation

The policy engine computes a continuous trust score (0.0 – 1.0) for every access request:

```
score = 1.0
score *= role_factor          # 1.0 if role matches, 0.9 if no role restriction
score *= (0.5 + 0.5 * posture_score)   # device posture contributes up to 50%
score *= auth_strength_factor # 0.3 penalty for weak auth
score *= segment_factor       # 0.2 penalty for cross-segment violation
score *= freshness_factor     # 0.4–0.7 penalty for stale sessions
```

Decisions map to thresholds:
- **ALLOW**: score >= threshold (default 0.7)
- **CHALLENGE**: score >= threshold * 0.7 (step-up auth required)
- **DENY**: score below challenge threshold

This gives you granular observability into *why* a request was allowed or denied, not just that it was.

---

## Project Structure

```
ztforge/
  core/
    engine.py          # Policy evaluation engine with trust scoring
    identity.py        # Identity context, device posture, verification pipeline
    config.py          # YAML + env var configuration management
  policies/
    access.py          # Tiered access control (PUBLIC -> CRITICAL)
    mtls.py            # mTLS policy + lightweight ECDSA certificate authority
    segmentation.py    # Micro-segmentation rules, CIDR validation, traffic verdicts
  monitoring/
    collector.py       # Ring-buffer event collection with listener hooks
    anomaly.py         # EWMA-based anomaly detection with alerting
  network/
    segments.py        # Graph-based topology, BFS path finding, transitive risk analysis
    mesh.py            # Service mesh with mTLS certificate issuance
  cli.py               # Click-based CLI with Rich output

policies/               # Example policy YAML files
  access_control.yaml   # Access policies with role/group/action rules
  segmentation.yaml     # Network segments and traffic flow rules
  mtls.yaml             # Service-to-service mTLS communication policies

tests/                  # 55 tests covering all modules
```

---

## Quick Start

### Install

```bash
pip install -e ".[dev]"
```

### Evaluate an access request

```bash
ztforge policy evaluate \
  --principal alice@corp.com \
  --resource api/users \
  --action read \
  --auth mtls \
  --policy-dir policies/
```

### View loaded policies

```bash
ztforge policy load policies/
```

### Check segmentation rules

```bash
# Can the DMZ reach the app tier on port 443?
ztforge segment check --source dmz --dest app-tier --port 443

# Visualize topology and transitive risks
ztforge segment topology --policy-dir policies/
```

### Issue mTLS certificates

```bash
# Initialize a CA
ztforge certs init-ca --cn "My Internal CA" --days 365

# Issue a service certificate
ztforge certs issue api-service --san api-service.local --days 90
```

### View configuration

```bash
ztforge info
```

### Run tests

```bash
pytest tests/ -v
```

---

## Policy-as-Code Examples

### Access Control Policy

```yaml
policies:
  - name: api-write-engineering
    resource: "api/*"
    roles: ["engineer", "lead"]
    groups: ["engineering"]
    actions: ["read", "write"]
    auth_strength: 3          # requires mTLS minimum
    same_segment: false
    priority: 40
```

### Segmentation Rules

```yaml
segments:
  - name: dmz
    cidr: "10.0.1.0/24"
    vlan_id: 100
    classification: public

  - name: data-tier
    cidr: "10.0.3.0/24"
    vlan_id: 300
    classification: confidential

segment_rules:
  - name: deny-data-to-dmz
    source: data-tier
    destination: dmz
    deny: true
    priority: 1
```

### Programmatic Usage

```python
from ztforge.core.engine import AccessRequest, PolicyEngine
from ztforge.core.identity import AuthMethod, DevicePosture, IdentityContext

engine = PolicyEngine()
engine.load_policies("policies/")

identity = IdentityContext(
    principal="alice@corp.com",
    auth_method=AuthMethod.MTLS,
    roles=["engineer"],
    device=DevicePosture(
        os_patched=True,
        firewall_enabled=True,
        disk_encrypted=True,
        endpoint_protection=True,
    ),
)

verdict = engine.evaluate(AccessRequest(
    identity=identity,
    resource="api/users",
    action="read",
))

print(verdict.decision)      # Decision.ALLOW
print(verdict.trust_score)    # 0.85
print(verdict.matched_policy) # "api-read-internal"
```

---

## Design Decisions and Tradeoffs

| Decision | Rationale | Tradeoff |
|---|---|---|
| Trust scores over binary decisions | Enables step-up auth (CHALLENGE), fine-grained audit trails, and tunable thresholds per environment | Adds complexity vs simple RBAC; score formula needs tuning per deployment |
| YAML policy files over database | Git-versioned, diff-reviewable, CI-testable; no operational dependency on a database | Not suitable for high-frequency policy updates (thousands of changes/sec) |
| EWMA for anomaly baselines | Lightweight, no ML dependencies, adapts gradually to behavioral drift | Less accurate than supervised models for complex attack patterns |
| Lightweight internal CA (ECDSA P-384) | Fast bootstrapping for dev/test, no external PKI dependency | Not a production CA — use Vault PKI, step-ca, or AWS ACM Private CA for production |
| Ring-buffer event storage | Bounded memory, fast writes, suitable for edge deployment | Events are lost when buffer fills; production needs SIEM forwarding |
| Default-deny everywhere | Fail-closed is the only sane default for Zero Trust | Requires explicit policy for every allowed flow, which is more work upfront |

---

## Known Limitations

These are architectural constraints and gaps, documented here for transparency:

- **No runtime enforcement plane.** This is a policy evaluation framework, not a proxy or firewall. It computes decisions — you still need an enforcement point (envoy sidecar, iptables, cloud security groups) to act on them.
- **No persistent state.** The policy engine is stateless per evaluation. Anomaly baselines and event history live in-memory and are lost on restart. Production deployments need Redis/TimescaleDB backing.
- **Single-node only.** No distributed consensus for policy propagation. For multi-cluster deployments, you'd need to integrate with something like Open Policy Agent (OPA) for distribution.
- **Certificate revocation not implemented.** The CA issues certs but has no CRL or OCSP responder. Compromised certificates can't be revoked without redeploying.
- **No OIDC/SAML integration.** Identity contexts are constructed manually. There's no built-in IdP connector for Okta, Azure AD, etc.
- **Anomaly detection is statistical only.** The EWMA-based detector catches gross deviations but can't detect sophisticated low-and-slow attacks without ML models.
- **Policy hot-reload not supported.** Policies are loaded at startup. Changes require a restart or explicit reload call.

---

## Security Considerations

- **The internal CA is for development and testing only.** Never use it as a production root CA. For production mTLS, integrate with HashiCorp Vault PKI, AWS ACM Private CA, or step-ca.
- **Policy files should be treated as security-critical configuration.** Protect them with the same rigor as IAM policies — branch protection, mandatory code review, signed commits.
- **Trust score thresholds need environment-specific tuning.** The default 0.7 threshold is a starting point. Run in audit mode (log decisions without enforcing) before tightening.
- **Event buffer sizing matters.** An undersized buffer in a high-throughput environment will silently drop older events. Size it based on your event rate and SIEM ingestion lag.
- **Secrets management.** Private keys generated by the CA are written to disk unencrypted. In production, pipe them directly to a secrets manager or use encrypted storage.

---

## Roadmap

Planned features roughly ordered by priority:

- [ ] **OPA integration** — Export policies to Rego format for distributed enforcement via Open Policy Agent
- [ ] **SPIFFE/SPIRE identity** — Replace manual identity construction with SPIFFE workload identity (SVIDs)
- [ ] **Envoy xDS integration** — Push segmentation rules as Envoy cluster/route config for runtime enforcement
- [ ] **Persistent event store** — TimescaleDB or ClickHouse backend for event collection with retention policies
- [ ] **Certificate revocation (CRL/OCSP)** — Revocation support for the internal CA with automatic propagation
- [ ] **IdP connectors** — OIDC/SAML integration for Okta, Azure AD, Google Workspace identity federation
- [ ] **Policy simulation mode** — Dry-run evaluations against production traffic logs to test policy changes before deployment
- [ ] **Terraform provider** — Manage segments and policies as Terraform resources for IaC workflows
- [ ] **Grafana dashboard templates** — Pre-built dashboards for trust score distributions, denial rates, anomaly alerts
- [ ] **ML-based anomaly detection** — Isolation Forest or Autoencoder models for detecting sophisticated lateral movement patterns
- [ ] **Multi-cluster policy sync** — Gossip-based policy distribution for multi-region deployments
- [ ] **Admission webhook** — Kubernetes admission controller that evaluates pod-to-pod traffic against segmentation policies

---

## Running Tests

```bash
# All tests
pytest tests/ -v

# With coverage
pytest tests/ --cov=ztforge --cov-report=term-missing

# Specific module
pytest tests/test_engine.py -v
```

---

## License

MIT
