# Three synthetic cases on Phala Intel TDX (2026-11-29)

The TempleDAO-, DFX- and Euler-style cases from `evaluation/tee_validation/cases/` ran inside an Intel TDX CVM on Phala Cloud. Each case had 1 warmup and 3 measured runs, and the tables give medians of the 3. Every bundle passed hardware verification.

**Scope.** These are not mainnet exploit reproductions:

- Each condition deploys its own small, correctly guarded contract in `setUp` and runs in Forge's local EVM (chain 31337). They need no chain state, so nothing is forked and no RPC is used.
- Each case has only a benign report, which the condition is expected to reject. No exploit report exists, so the accept path is not exercised.
- They don't follow the paper's condition shape (`test_validate` with `pre_inv`, `attack`, `post_inv`). Each has two independent tests, and the report is a library with an `execute` helper.

They measure compilation, execution, memory and attestation cost for small conditions. They say nothing about state forking.

## Environment

The environment matches the King-of-the-Hill run (`../phala_koth_2026-11-29/REPORT.md`) except for the following:

| Item | Value |
|---|---|
| Source commit | `133bc27` |
| Image | `sha256:ff4a415538d3a303d7d4b9a096783a24959ec64d92d7eaa65be135d772961307` |
| CVM | a new `tdx.medium` CVM on node `prod5` (US-WEST-1), `dstack-0.6.5` |
| App compose hash | `06243d70ba3f990a1bccdeb175afa65231d413d9342dbaeeef7ac36394723a67` |

## Results (median of 3)

| Metric | TempleDAO-style access control | DFX-style reentrancy guard | Euler-style collateral floor |
|---|---|---|---|
| Verdict | reject (expected reject) | reject (expected reject) | reject (expected reject) |
| Validation latency, total | 1.81 s | 1.83 s | 1.83 s |
|   Compile (`forge build`) | 1.21 s | 1.26 s | 1.24 s |
|   Execute (`forge test`, 2 tests, no fork) | 0.12 s | 0.13 s | 0.13 s |
| State forking latency | n/a (no fork) | n/a | n/a |
| Peak RSS of one validation process (`forge build`) | 157 MiB | 158 MiB | 157 MiB |
| Peak RSS of `forge test` | 42 MiB | 43 MiB | 42 MiB |
| Container cgroup high-water (server lifetime) | 227 MiB | 228 MiB | 228 MiB |
| Attestation generation (dstack `GetQuote`) | 1.03 s | 1.03 s | 1.03 s |
| Attestation verification, total | 106 ms | 133 ms | 105 ms |
|   of which collateral fetch from PCCS | 104 ms | 132 ms | 103 ms |
| Quote / event log / bundle size | 5,010 / 6,171 / 19,659 B | 5,010 / 6,171 / 19,626 B | 5,010 / 6,171 / 19,688 B |
| End-to-end response at the client | 3.22 s | 3.23 s | 3.23 s |

The total also includes about 0.5 s of process start-up and project preparation outside compile and execute. Compilation is dominated by forge-std's `Test.sol` and is almost the same for all three.

## Attestation checks on every bundle

These are the same checks as in the King-of-the-Hill run:

- DCAP returned `UpToDate` and the debug bit was clear.
- `REPORTDATA` binds the case, variant, input digests, verdict and ciphertext.
- MRTD, RTMR1 and RTMR2 were derived from the published dstack 0.6.5 image.
- RTMR3 was replayed from the event log against the compose hash above. That hash was derived from the deployed app-compose, whose Compose file is byte-identical to the rendered file.
- The policy reused the RTMR0 from the first King-of-the-Hill CVM, and every quote from this new CVM matched it. So RTMR0 is stable across CVMs of the same shape, but it is still not independently derived.

## Files

- `cases.jsonl`: the measured trials.
- `bundles/`: every verified evidence bundle.
- `trusted-measurements.json`: the policy used.
