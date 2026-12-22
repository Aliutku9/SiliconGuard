# SiliconGuard - OpenShell Feedback

## Environment

- WSL2 Ubuntu 26.04.1 LTS
- Linux 6.18.58.1
- Docker Engine 29.1.3
- Landlock ABI 7
- OpenShell 0.1.12
- Native Docker Engine inside WSL2

## 2026-12-19 - Installation

The default installer selected v0.1.13 but could
not install it because no Debian package was published.

Workaround:

OPENSHELL_VERSION=v0.1.12

The installation succeeded and automatically configured
a local mTLS gateway.

Suggested improvement:

Provide a working installation path for Linux users
when the latest release does not publish Debian packages.

## Phase 1 validation - 2026-12-19

Environment:
- Native Docker Engine inside WSL2
- Docker Desktop not required in this environment
- OpenShell 0.1.12
- Landlock ABI 7
- Custom Ubuntu 24.04 workload image

Validated results:
- 12/12 feasibility tests passed
- Landlock hard_requirement startup succeeded
- Protected reference writes returned EACCES
- Reference SHA-256 remained unchanged
- Icarus Verilog simulation passed 4/4 cases
- Live network policy reload succeeded
- Allowed GET /health returned HTTP 200
- Denied GET /mutants returned HTTP 403
- Denied POST /health returned HTTP 403
- Python network access was denied by binary policy
- Host application received only the permitted request

User experience feedback:

A denied DNS lookup surfaced as a generic Python
Temporary failure in name resolution error.

Supervisor logs revealed the actual reason:
policy_dns_ineligible.

A clearer diagnostic connecting application-level
DNS failures with policy decisions would improve
the developer experience.


## OpenShell plugin 2026.12.16 compatibility warning

OpenClaw 2026.12.16 reported older APIs (migration date 2026-10-01). CLI loaded and Gateway active. The first Full Adder turn completed in 42 seconds. The warning did not block that run.

## Phase 5C & Phase 6B Operational Findings (2026-12-21)

### Provider Expiry Readback Verification

In OpenShell `0.1.12`, credential provider create/update expiry handling required
explicit timestamp readback verification before sandbox creation. Confirming the
effective expiration timestamp directly from the provider state avoided stale
or unexpectedly formatted expiry configurations during sealed runs.

### Audit Log Correlation Limitation

There is no shared request ID propagated end-to-end between OpenShell L7
supervisor logs and host HTTP services. As a result, operator audit verification
in Phases 5C and 6B had to correlate events by combining four weaker signals:

- time window,
- sandbox ID,
- effective policy hash, and
- HTTP method/path.

Adding a proxy-generated correlation header (for example, an opaque request ID
logged on both sides) would make automated security audits deterministic and
easier to verify without parsing overlapping time windows.

### Local WSL HTTPS/TLS Bridge Transport Friction

On the local WSL2 bridge path (`172.17.0.1` -> `127.0.0.1`), HTTPS/TLS transport
introduced friction that blocked a straightforward sealed run setup. For the
trusted, single-user competition prototype, this led to documenting an explicit
authenticated plaintext HTTP exception (with short-lived scoped bearer tokens,
source-address checks, and shutdown rotation). Clearer documentation or helper
tooling for trusted local mTLS/TLS bridge termination on WSL2 would eliminate
this workaround for local evaluators.

## Survey-Ready Summary

**What worked well:**
- Native Docker Engine inside WSL2 with OpenShell `0.1.12` and Landlock ABI 7 (`hard_requirement`) worked reliably without Docker Desktop.
- Phase 6B passed all `9/9` executed controls. Seven filesystem, network, and provider checks covered reference write protection, host evaluator-file isolation, L7 path and method restrictions, binary pinning, destination port restriction, and credential confidentiality. The two application checks covered bearer revocation and budget persistence.
- The sealed Phase 5C agent run (`OpenClaw 2026.12.16`, `openai/gpt-6.2-sol`) took `104.364 s` wall time with zero reported tool errors.

**Friction & suggested improvements:**
- Provide a clearer Linux install fallback when the default installer selects a version without published Debian packages (e.g., pinning `OPENSHELL_VERSION=v0.1.12`).
- Surface policy-driven DNS denials (`policy_dns_ineligible`) with clearer application-level diagnostics instead of generic name-resolution errors.
- Propagate a shared request ID between OpenShell L7 supervisor logs and host HTTP services so audit correlation does not rely on time window, sandbox ID, policy hash, and method/path alone.
- Simplify credential provider expiry validation/readback and provide smoother guidance or tooling for local WSL2 bridge TLS termination (`172.17.0.1` -> `127.0.0.1`).
