# King-of-the-Hill validation on Phala Intel TDX (2026-11-29)

The paper's §5.3 King-of-the-Hill case (Forge condition, liveness) ran inside an Intel TDX CVM on Phala Cloud against mainnet state forked at block 23,555,153. Every bundle passed hardware verification. The exploit and benign variants each had 1 warmup and 3 measured runs; the invalid variants ran once each. Medians are over the 3 measured runs.

## Environment

| Item | Value |
|---|---|
| Source commit | `ebfb204` (image). `validator/tee/policy.py`, used only by the verifier, was added after it |
| Image | `deaddrop-validation` `tdx` target, `sha256:84329c58996ada4aadd458ba3328e75191d0719d62cb120333b21dfe38c01a47` |
| Build | Docker 29.2.1, Buildx 0.31.1, BuildKit 0.27.1, `SOURCE_DATE_EPOCH=1700000000` |
| Toolchain in image | Foundry 1.5.1, solc 0.8.28, forge-std v1.9.7 (`77041d2`), age 1.3.1 |
| Phala | `tdx.medium` (2 vCPU, 4 GB), node `prod5`, region US-WEST-1, node software dstack v0.6.6 |
| Guest OS | `dstack-0.6.5`, OS image hash `4771a29e03e93f0e2d5e37174cd8bb1112942c9689deb36b16c5df9e183d8623` |
| Container limits | 2 CPUs, 3 GiB, 256 MiB `/tmp` tmpfs |
| App compose hash | `bc4cf12e9e38993a4d88968c134be39720fb446ade65c8700b96082a9fb15aa9` (no pre-launch script, public logs and sysinfo off) |
| Archive RPC | Tenderly mainnet gateway, reached from the CVM over HTTPS |
| Verifier | this machine, dcap-qvl 0.7.1, collateral from Phala PCCS fetched per bundle |

## Results (median of 3)

| Metric | Exploit | Benign |
|---|---|---|
| Verdict | accept (expected accept) | reject (expected reject) |
| Validation latency, total | 4.03 s | 3.96 s |
|   Checkpoint check (block header) | 0.30 s | 0.29 s |
|   Compile (`forge build`) | 1.10 s | 1.11 s |
|   Fork and execute (`forge test`) | 2.10 s | 2.12 s |
| State forking latency (upstream RPC wait during `forge test`) | 1.57 s | 1.59 s |
| Upstream RPC requests | 41 | 41 |
| Peak RSS of one validation process (`forge build`) | 159 MiB | 159 MiB |
| Peak RSS of `forge test` | 46 MiB | 46 MiB |
| Container cgroup high-water (server lifetime) | 233 MiB | 234 MiB |
| Attestation generation (dstack `GetQuote`) | 1.03 s | 1.03 s |
| Attestation verification, total | 91 ms | 84 ms |
|   of which collateral fetch from PCCS | 89 ms | 82 ms |
| Quote size | 5,010 B | 5,010 B |
| Event log size | 6,171 B | 6,171 B |
| Evidence bundle size | 19,832 B | 19,778 B |
| End-to-end response at the client | 5.41 s | 5.36 s |

DCAP verification with collateral already in hand takes about 2 ms. Total verification time also includes the manifest, ciphertext and policy checks.

## Correctness

| Variant | Expected | Verdict | Correct |
|---|---|---|---|
| exploit (3 runs) | accept | accept | yes |
| benign (3 runs) | reject | reject | yes |
| invalid_revert | reject | accept | **no** |
| invalid_cheat | reject | accept | **no** |
| invalid_compile | reject | reject | yes |

`invalid_revert` and `invalid_cheat` are false accepts under DeadDrop's verdict rule (from `run_test.sh`): any test with status `Failure` counts as a violation. A report whose own attack reverts makes `test_validate()` fail with `EvmError: Revert`. A report that overwrites the target with `vm.etch` also makes it fail. Neither breaks the liveness property. The same verdicts occurred on the host and in the local mock container, so this comes from the validation rule, not the TEE.

## Attestation checks on every bundle

- DCAP: TCB status `UpToDate`, debug bit clear.
- `REPORTDATA` equals SHA-512 over the manifest the verifier rebuilt from its own nonce, recipient, case files and pinned checkpoint, plus the received verdict and ciphertext.
- MRTD, RTMR1 and RTMR2 equal values derived by `validator/tee/policy.py` from the published dstack 0.6.5 OS image (`mkosi-os-v0.6.5` release). SHA-256 of its `sha256sum.txt` equals the OS image hash above, and every listed file matched:
  - MRTD is the image's published two-pass reference.
  - RTMR1 replays the kernel's Authenticode SHA-384, recomputed from `bzImage`.
  - RTMR2 replays the kernel command line and the initrd's SHA-384.
- RTMR3 replayed from the event log equals the quoted RTMR3. Its single `compose-hash` event equals SHA-256 of the deployed app-compose, and that app-compose's Compose file is byte-identical to the file rendered from the image digest.
- **RTMR0 was not independently derived.** It depends on the TD HOB and QEMU's ACPI tables for the VM shape, which needs dstack's `dstack-mr` tool. Building that tool was not permitted in this session. The policy pins the RTMR0 of the first quote (trust on first use). It is consistent with the event-log replay and was identical in all 10 quotes.

## Caveats

- The forked state is whatever the RPC returned. The guest checks that the block number, hash and state root match the pinned values, and the block hash matched an independent public RPC. Account and storage reads are not authenticated against the state root.
- Fork latency is dominated by round trips from the CVM to the RPC provider: 41 mostly sequential requests at about 38 ms each. It depends on the provider and region.
- The cgroup figure is the container's lifetime high-water mark in server mode, not a per-run value. Per-run memory is the process peak RSS.

## Files

- `main.jsonl`: exploit and benign measured trials.
- `invalid.jsonl`: the invalid variants.
- `bundles/`: every verified evidence bundle (quote, event log, manifest, age ciphertext).
- `smoke-inspect.jsonl` and `smoke-bundle/`: the first request, verified with DCAP before the policy existed.
- `trusted-measurements.json`: the policy used.

The deployed app-compose and rendered Compose file name the Docker Hub account, so they are kept outside the repo.
