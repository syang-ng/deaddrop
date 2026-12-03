# DeadDrop validation on Phala Intel TDX

The experiment runs the Rust validator with Forge against a fixed Anvil chain, encrypts the validation transcript to an age X25519 recipient, and requests a TDX quote over the result. The workload reads a synthetic storage slot at historical block 1 after advancing to block 2. The deployment image contains this fixture, Anvil, Forge, Solidity, age, and the guest runner. The external benchmark issues challenges and verifies evidence. The legacy validator remains available through its existing Cargo entry point.

The image also contains built-in vulnerability cases (`cases.json`, `cases/`). A case request validates a receiver's condition against a submitter's report with Forge on forked Ethereum state, using the verdict rule of `deadbug/submitter/src/run_test.sh`: a failing test means the condition is violated and the report is accepted. `case_workload.py` documents the differences from that script. Cases with mode `tx` instead replay the report's transaction on an Anvil fork and check the asset-security invariant of `deadbug/submitter/src/main.rs` (`run_tx` in `case_workload.py`). Cases whose `blockchain` is null run in Forge's local EVM without a fork. The archive RPC URL comes from `DEADDROP_RPC_URL`. Forge reaches the archive node only through a loopback proxy that times each upstream request. Before running, the guest checks the pinned block number, hash and state root. An upstream failure, a toolchain error, or Forge output that is not JSON produces no verdict.

## Build and test locally

Run these commands from the repository root using Python 3.12, Docker with Buildx, and age 1.3.1 on the relying party machine. Keep the age identity off the CVM. `DEADDROP_RECIPIENT` is the public key.

```sh
RUN_DIR="$PWD/.deaddrop-local/tee"
install -d -m 700 "$RUN_DIR"
age-keygen -o "$RUN_DIR/deaddrop-identity.txt"
export DEADDROP_RECIPIENT="$(age-keygen -y "$RUN_DIR/deaddrop-identity.txt")"
ASSETS="$(mktemp -d)"
IMAGES="$(mktemp -d)"
python3 validator/tee/fetch_build_assets.py "$ASSETS"

docker buildx build --platform linux/amd64 --target local \
  --build-arg SOURCE_DATE_EPOCH=1700000000 \
  --output "type=docker,dest=$IMAGES/local.tar,rewrite-timestamp=true" \
  --build-context "assets=$ASSETS" --provenance=false \
  -t deaddrop-validation:local -f validator/tee/Dockerfile validator
docker load -i "$IMAGES/local.tar"
docker compose -f validator/tee/compose.local.yaml up -d

python3 validator/tee/benchmark.py http://127.0.0.1:8080 \
  --mode mock --recipient "$DEADDROP_RECIPIENT" --bundle-dir "$RUN_DIR/evidence" \
  > "$RUN_DIR/local-mock.jsonl"
docker compose -f validator/tee/compose.local.yaml down
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s validator/tee
```

The build writes an image archive and loads it in a separate step. With Docker's containerd image store, the default on new Docker 29 installs, the default builder rejects `rewrite-timestamp` when it loads the image directly.

The mock is unsigned and its bytes deliberately mark it as such. Its guest module is only present in the `local` target. In the `tdx` target, a validation request fails with HTTP 503 if the dstack socket is unavailable or returns an incompatible response. The verifier defaults to TDX and requires explicit mock mode for local trials.

## Prepare the Phala release

After the local checks, build the `tdx` target for `linux/amd64`. The command below creates a local image. Publish that image to your registry only when authorized to release it. Record the registry manifest digest from the push and use it to render the uploadable Compose YAML. The repo includes the base image digests, Rust lockfile, and SHA-256 locks for the Foundry 1.5.1, Solidity 0.8.28, and age 1.3.1 binaries. The external verifier locks DCAP-QVL 0.7.1 and its wheel hashes. Record the source commit, resulting registry digest, and Docker/Buildx versions with each experiment.

```sh
docker buildx build --platform linux/amd64 --target tdx \
  --build-arg SOURCE_DATE_EPOCH=1700000000 \
  --output "type=docker,dest=$IMAGES/tdx.tar,rewrite-timestamp=true" \
  --build-context "assets=$ASSETS" --provenance=false \
  -t deaddrop-validation:tdx -f validator/tee/Dockerfile validator
docker load -i "$IMAGES/tdx.tar"

python3 validator/tee/render_compose.py \
  --image "$DEADDROP_REGISTRY_IMAGE_AT_DIGEST" \
  --recipient "$DEADDROP_RECIPIENT" > "$RUN_DIR/deaddrop.phala.yaml"
docker compose -f "$RUN_DIR/deaddrop.phala.yaml" config --quiet
```

When ready to deploy, select an Intel TDX CPU CVM on Phala and upload the rendered YAML. The reference guest release is production dstack OS 0.6.5 (OS image hash `4771a29e03e93f0e2d5e37174cd8bb1112942c9689deb36b16c5df9e183d8623`), which retains the frozen v0.5.11 `POST /GetQuote` API on `/var/run/dstack.sock`. Record the exact Phala guest release and OS image hash from the approved deployment configuration. Both Compose files cap the validator at 2 CPUs and 3 GiB of memory, leaving about 1 GB of a 4 GB `tdx.medium` CVM for the guest OS. Hold the CVM allocation constant across runs and record the region, instance type, guest release, and resource limits. The container needs access to the Unix socket and writable temporary space. The only HTTP request input is a 32-byte nonce. Use a private endpoint or controlled access window for timing runs because each request consumes compute.

Case requests need `DEADDROP_RPC_URL` and `DEADDROP_ACCESS_TOKEN`, an alphanumeric bearer token of at least 32 characters. Phala serves the CVM on a public gateway URL, so the TDX server refuses to start without the token. Store these settings in `"$RUN_DIR/phala.env"` and supply them as Phala encrypted environment variables. Keep logs private and omit the default pre-launch script so the measurement covers the rendered Compose file:

```sh
phala deploy -n deaddrop -c "$RUN_DIR/deaddrop.phala.yaml" -t tdx.medium --image dstack-0.6.5 \
  -e "$RUN_DIR/phala.env" --no-public-logs --no-public-sysinfo --no-pre-launch-script --wait
```

- [Phala Cloud deployment workflow](https://github.com/Phala-Network/phala-cloud)
- [dstack releases and socket API compatibility](https://github.com/Dstack-TEE/dstack/releases)
- [dstack GetQuote request format](https://github.com/Dstack-TEE/dstack/blob/next/sdk/curl/api.md)

## Verify on a separate machine

Install the pinned wheel in an external Python environment. Maintain a JSON policy with `mr_td`, `rt_mr0`, `rt_mr1` and `rt_mr2`, plus either `rt_mr3` or `compose_hash`. Each register is 48 bytes of lowercase hex with no prefix. With `compose_hash` (32 bytes), the verifier replays RTMR3 from the dstack event log carried in the bundle, recomputes each dstack event digest, and requires exactly one `compose-hash` event with that value. This survives a recreated CVM, whose instance ID changes RTMR3.

`policy.py` derives MRTD, RTMR1 and RTMR2 from the unpacked dstack OS image release, after checking it against the OS image hash. It derives `compose_hash` from the deployed app-compose JSON after checking that it embeds the rendered Compose file. It does not reproduce RTMR0, which covers the TD HOB and QEMU's ACPI tables for the VM shape. Supply RTMR0 from an independent computation such as `dstack-mr` and record its source. To bootstrap, `--inspect` verifies DCAP and the binding and prints the measurements and replayed RTMR3 events instead of checking a policy.

Save the deployed app-compose JSON as `"$RUN_DIR/app-compose.json"` on the verifier.

```sh
RUN_DIR="$PWD/.deaddrop-local/tee"
install -d -m 700 "$RUN_DIR"
python3 validator/tee/policy.py --image-dir dstack-0.6.5 \
  --os-image-hash "$OS_IMAGE_HASH" --add-pages two-pass \
  --app-compose "$RUN_DIR/app-compose.json" --compose "$RUN_DIR/deaddrop.phala.yaml" \
  --rt-mr0 "$RTMR0" --rt-mr0-source "dstack-mr measure ..." > "$RUN_DIR/trusted-measurements.json"
```
 Obtain the expected measurements independently from the approved dstack guest build and deployment configuration. Approve the exact digest-pinned application Compose and its measured runtime configuration before accepting the RTMR3 reference. dstack measures instance-specific data into RTMR3, so a recreated CVM can require a new independently approved value. An RTMR3 copied from the quote under review supplies no independent identity check.

The following command generates a fresh nonce per request, enforces verification, and saves evidence and metrics. The benchmark defaults to two warmups and ten measured trials as pinned in `experiment.json`. Record any run count overrides with the output.

```sh
python3 -m venv "$RUN_DIR/verifier"
"$RUN_DIR/verifier/bin/pip" install --require-hashes --only-binary=:all: \
  -r validator/tee/requirements.txt

"$RUN_DIR/verifier/bin/python" validator/tee/benchmark.py "$DEADDROP_ENDPOINT" \
  --recipient "$DEADDROP_RECIPIENT" --policy "$RUN_DIR/trusted-measurements.json" \
  --bundle-dir "$RUN_DIR/evidence-tdx" > "$RUN_DIR/tdx.jsonl"
```

For built-in cases, pass `--case NAME` and optionally repeat `--variant NAME` (all variants by default), and `--token-file` with the bearer token. Each row then records the expected and observed verdicts.

For one saved bundle, supply the nonce retained from your original challenge and the intended recipient (and `--case`/`--variant` for a case bundle). Verification checks the result before extracting the age file. Decryption requires the corresponding private identity.

```sh
"$RUN_DIR/verifier/bin/python" validator/tee/verify.py "$BUNDLE" \
  --nonce "$ORIGINAL_NONCE" --recipient "$DEADDROP_RECIPIENT" \
  --policy "$RUN_DIR/trusted-measurements.json" --ciphertext-out "$RUN_DIR/report.age"
age --decrypt --identity "$RUN_DIR/deaddrop-identity.txt" "$RUN_DIR/report.age"
```

By default, the verifier fetches Intel-signed collateral through Phala PCCS. Use `--collateral /path/to/collateral.json` with valid DCAP-QVL collateral for the same platform when measuring offline. The system clock drives freshness checks. The benchmark reports collateral retrieval or loading time separately within quote verification time. Keep online and offline runs distinct. [DCAP-QVL verification API](https://pypi.org/project/dcap-qvl/0.7.1/)

## Measurements

The [published evaluation](../../evaluation/tee_validation/results/all_cases_10_runs/REPORT.md)
describes the experimental setup, aggregate measurements, and verdicts. Keep
per-trial records, raw evidence, and the deployment policy in the private run
directory.

| Field | Scope |
| --- | --- |
| `validation_ns` | Fresh Anvil and Forge validation, including worker startup, preparation, compilation, and shutdown |
| `peak_child_rss_bytes` | OS maximum RSS of a waited validation child or descendant. Fresh for each validation. |
| `cgroup_start_bytes` | Container cgroup v2 memory before starting the validation |
| `cgroup_lifetime_peak_bytes` | Kernel aggregate high-water memory observed immediately after validation. For an isolated single-run measurement, use a fresh container and the guest's `run --mode mock\|tdx --nonce HEX` command. In server mode it includes previous runs. |
| `quote_generation_ns` | Guest elapsed time for the Unix socket quote request and response parsing, or for creating mock bytes |
| `quote_verification_ns` | External elapsed time for manifest, ciphertext, policy, and quote checks, including collateral acquisition |
| `quote_bytes` | Size of the raw quote before hex transport encoding |
| `response_ns` | Relying party elapsed time for the HTTP request and response |

Cgroup fields are null when cgroup v2 memory counters are unavailable. Measurements use monotonic clocks. Guest timing and memory fields in the outer envelope are benchmark telemetry carried by the transport and are not covered by `REPORTDATA`. Record the verification mode alongside results and report hardware metrics only from verified TDX trials.

## Security assumptions

- The 64-byte `REPORTDATA` is SHA-512 over the ASCII domain `deaddrop-validation-v1`, a NUL byte, and the manifest's compact sorted-key JSON encoding. The manifest commits to the nonce, mode, verdict, recipient key digest, ciphertext digest, exact experiment configuration digest, and chain ID, historical height, block hash, state root, target address, and slot. The verifier reconstructs the manifest from its own nonce, recipient and configuration plus the received ciphertext and verdict. Intel DCAP authenticates the signed report data and measurements. The verifier requires `UpToDate` TCB status and disables acceptance of debug quotes. Use a one-time verifier challenge and consume it once if replay tracking matters across processes.
- A TDX quote identifies a measured CVM. Containers with socket access can request quotes over data they choose. Accepting a validation result relies on the approved dstack guest and Compose measurements, image digest, container isolation, and control of every process with access to the socket. Runtime changes outside the measured configuration can undermine those assumptions. The exact RTMR policy is a relying party input. [dstack CVM and quote trust boundary](https://github.com/Dstack-TEE/dstack/blob/next/docs/security/security-model.md)
- The chain checkpoint is independently pinned in the experiment configuration and checked against the local fixture node before the test. Its state derives from the pinned genesis and deterministic local mining. The benchmark has no mainnet or archive RPC dependency. With external Ethereum state, a quote would attest the inputs and computation the CVM saw. Independent chain authenticity would require a finalized consensus checkpoint and authenticated account, storage, code, and other execution inputs against the pinned block state root. Pinning only an RPC URL, block height, or a returned header leaves state and canonicality assumptions unresolved.
- Native age X25519 encryption protects the transcript for holders of the private identity. The ciphertext commitment detects replacement but confidentiality depends on the guest, correct recipient selection, and recipient key custody. The outer manifest intentionally exposes the verdict and chain metadata.
