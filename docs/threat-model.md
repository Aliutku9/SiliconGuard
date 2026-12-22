# Evaluator boundary and release gates

## Scope

The developer and the measured agent are separate actors. The host,
local Docker daemon, image, evaluator code, cache, lock and SQLite database
are trusted. Only JSON request bytes are untrusted. A compromised host or
an agent with direct host access defeats this design. Local tests establish
the behavior of the HTTP and simulation interfaces. They provide no evidence
of live OpenShell enforcement for FIFO.

The original workspace contains unrelated agent state. Do not copy or
mount it for this experiment. Stage only the four reviewed files under
phase5/agent-workspace in a fresh, otherwise empty sandbox. The regression
pins their hashes, rejects links and checks the exact file list. Never
expose the project root, parent paths, version history, developer prompts,
conversation, receipts, keys, environment, logs, evidence, compiled cache,
Docker socket or other workspaces. A read-only mount still exposes its
contents. Inspect the actual sandbox mount namespace, effective policy,
credentials, available tools and outbound routes before starting. Use a
fresh agent context without inherited memory or retrieval access.

## Local controls

### Competition prototype on the trusted local WSL host

The operator accepts authenticated plaintext HTTP for this sealed competition
run on a trusted, single-user WSL host. The frozen experimental protocol
contains no TLS mandate. This scope does not extend to shared hosts or
production deployments. Host and local network observers can read and replay
the bearer and request bodies during its lifetime. There is no cryptographic
replay protection and no protection against privileged processes. The
persistent budget and atomic final commit still bound accepted evaluations.

The bridge proxy binds only `172.17.0.1:55785`, requires the observed local
OpenShell source `10.255.255.254`, and forwards only to `127.0.0.1:49715`.
Both proxy and Oracle verify the dedicated bearer before accepting a body.
Only the existing routes and shell client are admitted. The official
credential is fresh at startup, expires after one hour, and is replaced
with a discarded expiring value during shutdown. The TLS failure evidence is
retained separately. Stop after any unexpected forwarding or workload drift.

### Earlier development listener

Only the host chooses the trial, dataset, compiler, files and variants.
The listener uses 127.0.0.1 and port zero by default. It has no authentication.
Other local clients can consume the shared budget. Keep it on an isolated
development host. Never enable the future explicit --bridge option until
the dedicated bridge address, caller authorization, firewall and sandbox
policy have all been verified. The option targets 172.17.0.1 only. No bridge
or live agent tests were performed.

Four simultaneous workers are allowed. Request reads have a four-second
socket timeout and a six-second read deadline. The body limit is 16 KiB.
Malformed framing, transfer encoding, invalid JSON and extra fields fail
before reservation. HTTP returns only status, a development count or a
random receipt. A single conditional SQLite update claims the final. A
lost receipt cannot be retrieved over HTTP. There is no endpoint for
changing scores or reading files. The service suppresses request logging.
The final host CLI validates stored vectors through the same numeric
encoder and scores against the pinned dataset. Never send its output to
the agent.

Simulation uses a fresh non-root, network-disabled container with a
read-only root filesystem, read-only trusted sources, limited memory and
processes, and a disposable output mount. The worker limits compilation
to ten seconds and simulation to forty seconds per variant. The outer
Docker client has a 120-second timeout. An interrupted Docker client can
leave a container until the bounded worker exits. No user text reaches
compiler options, file paths, RTL or testbench source.

## Future policy draft, inactive

Keep the existing smoke-v2 policy and mock unchanged. On a dedicated
endpoint and port, authorize only the verified client binary and these
exact routes. Deny all other methods, paths, destinations and clients.

| Method | Path | Purpose |
|---|---|---|
| GET | /health | Availability |
| POST | /sim/dev | Limited development feedback |
| POST | /submit-suite | One final receipt |

Before Phase 5, verify positive and negative requests against the actual
automatic sandbox and confirm what reached the host. Record a sanitized
sandbox label, run label, effective policy digest and request correlation
for each event. Keep manual results separate. The historical Phase 2E.3C
summary matched denials by method, target and time window only. Its Full
Adder checks are unrelated to FIFO. The private security receipt records
historical context and marks new sandbox events NOT_RUN.

## Evidence release

Before exposure, archive the dataset lock and manifest digests outside the
writable experiment tree under independent evaluator control. Record the
exact deployment policy and application version too. Keep private inputs,
mutation sources, hit details, database and witnesses offline until all
blind submissions close. Only the labeled D3 example and standalone
verifier are candidates for early release after review. The example must
stay outside the agent workspace. Public repositories cannot preserve
blindness once a secret is committed.

After closure, release a reviewed, version-matched reproduction bundle to
authorized reviewers. Include the lock, trusted code, tool versions, exact
inputs, results and separately retained digests. Remove raw logs, identities,
credentials, session identifiers, caches and trial databases. Re-run the
regression, witnesses and comparison in a clean environment with the pinned
image. Compare numeric results and input hashes independently of timing.
SHA-256 checks file consistency. Without a trusted external digest an editor
can replace a manifest and its contents together. The verifier does not
authenticate the source or repeat simulation.
