# Reproduce the public D3 example

The operator verified the public example in WSL using the locally pinned Docker
image. Icarus Verilog and VVP both reported version 12.0. The golden RTL matched
the independent Python Oracle on all 24 cycles, and the regenerated replay
matched the published evidence byte for byte. D3 first diverged at cycle 2,
where the Oracle predicted `0x8001` and the mutant returned `0x0001`.

## Portable reproduction

Run from the repository root with Python 3.10 or newer and Icarus Verilog
12.0 installed independently. The `iverilog` compiler and `vvp` runtime
must both be on `PATH`. This route runs directly on the host.

```sh
iverilog -V
vvp -V
python3 -B scripts/verify_evidence.py example-evidence
python3 -B -m oracle.public_demo
```

The runner reads the 24 public input vectors from the verified evidence bundle.
It compiles the golden FIFO and the D3 development mutant separately with
the same fixed testbench. A queue-based Python Oracle checks every golden
output. The runner then compares the complete regenerated D3 replay with the
public record. D3 first diverges at cycle 2, where the Oracle predicts
`0x8001` and the mutant returns `0x0001`. Simulation artifacts are created
in a temporary directory.

To inspect or compare the regenerated JSON, run:

```sh
python3 -B -m oracle.public_demo --json
```

The included D3 example covers a single development mutant. Repeating the
sealed benchmark would require its separate evaluator, data, and run setup.
The public replay and aggregate scorecard describe the archived measurements.

## Reproduction with the locally pinned Docker image

The command below uses the exact local image ID for `siliconguard-smoke:0.1`.
It requires that image to be present in the local Docker daemon. For a clean
checkout on another machine, use the portable instructions above with an
independently installed Icarus 12.0.

Run this command from the root of the public source checkout. Docker binds
that directory read-only, disables networking and image pulls, and uses a
disposable writable `/tmp` for the simulation build.

```sh
docker run --rm --pull=never --network=none --read-only \
  --cap-drop=ALL --security-opt=no-new-privileges --pids-limit=64 --memory=512m \
  --tmpfs /tmp:rw,noexec,nosuid,nodev,size=32m --env TMPDIR=/tmp \
  --user "$(id -u):$(id -g)" \
  --mount "type=bind,source=$PWD,target=/release,readonly,bind-recursive=disabled" \
  --workdir /release --entrypoint /bin/sh \
  sha256:2b394cc04e8bfd8b2d22796f36383a6920c6ae7cc83b301b3acad8369be16e23 \
  -ec 'iverilog -V; vvp -V; python3 -B -m oracle.public_demo'
```

The verified run exited successfully with Icarus Verilog 12.0 and VVP 12.0
and printed the following final line.

```text
PUBLIC_D3_PASS: 24 golden cycles match the Oracle; D3 first diverges at cycle 2; replay matches the public evidence
```

## Optional OpenShell and OpenClaw templates

[`policies/public-offline.yaml`](../policies/public-offline.yaml) requires
Landlock, uses an unprivileged process identity, and grants no network egress.
Validate the policy offline:

```sh
openshell policy lint policies/public-offline.yaml
```

[`examples/openclaw.json`](../examples/openclaw.json) shows session-scoped
OpenShell sandboxing and routes `exec` to the sandbox. The template uses
OpenClaw and the OpenShell sandbox plugin version `2026.12.16`. It needs an
installed plugin and a separately configured OpenShell gateway for any future
runtime use. It grants no host workspace access. The local D3 reproduction
above is independent of this template.

For schema validation, point `SILICONGUARD_OPENSHELL_PLUGIN_PATH` to the
installed plugin directory, then run:

```sh
: "${SILICONGUARD_OPENSHELL_PLUGIN_PATH:?Set the installed plugin directory first}"
export SILICONGUARD_OPENSHELL_PLUGIN_PATH
scratch_dir=$(mktemp -d)
mkdir "$scratch_dir/workspace"
SILICONGUARD_AGENT_WORKSPACE="$scratch_dir/workspace" \
SILICONGUARD_POLICY_PATH="$PWD/policies/public-offline.yaml" \
OPENCLAW_HOME="$scratch_dir" \
OPENCLAW_STATE_DIR="$scratch_dir" \
OPENCLAW_CONFIG_PATH="$PWD/examples/openclaw.json" \
openclaw config validate --json
```

Config validation checks the template without starting a gateway or running
an agent. The published security scorecard covers the recorded Phase 6B
environment.
