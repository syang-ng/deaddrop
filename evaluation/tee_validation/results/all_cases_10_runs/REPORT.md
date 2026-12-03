# Five cases × 10 runs on Phala Intel TDX

All five cases and all 12 variants ran on one Phala Cloud `tdx.medium` CVM. Each variant had 10 measured runs. The exploit and benign variants also had 1 warmup run, which is not counted. Every fork starts cold. Values are mean ± sample standard deviation (n − 1) over the 10 runs. All 120 measured bundles passed hardware verification.

## Environment

| Item | Value |
|---|---|
| Toolchain | Foundry 1.5.1, solc 0.8.28, forge-std v1.9.7, age 1.3.1 |
| CVM | `tdx.medium` (2 vCPU, 4 GB), node software dstack v0.6.6 |
| Guest OS | `dstack-0.6.5` |
| App configuration | No pre-launch script. Public logs and system information disabled. |
| Container limits | 2 CPUs, 3 GiB, 256 MiB `/tmp` tmpfs |
| Archive RPC | Tenderly mainnet gateway, fork block 23,555,153 |
| Verifier | External client, dcap-qvl 0.7.1, collateral fetched from Phala PCCS for every bundle |
| Scheduling | One request at a time |

## Results (mean ± std, n = 10)

| Case | Variant | Validation (s) | State forking (s) | RPC requests | Peak RSS (MiB) | Quote gen. (ms) | Quote verif. (ms) | of which collateral (ms) | Response at client (s) |
|---|---|---|---|---|---|---|---|---|---|
| §5.2 asset security | exploit | 4.71 ± 0.15 | 2.75 ± 0.07 | 81 | 25.1 ± 0.3 | 1036 ± 20 | 108 ± 28 | 106 ± 28 | 6.13 ± 0.16 |
| | benign | 4.71 ± 0.15 | 2.74 ± 0.08 | 81 | 25.0 ± 0.3 | 1028 ± 19 | 103 ± 11 | 101 ± 11 | 6.12 ± 0.15 |
| §5.3 King-of-the-Hill | exploit | 4.13 ± 0.16 | 1.65 ± 0.08 | 41 | 158.9 ± 0.1 | 1037 ± 19 | 111 ± 31 | 109 ± 31 | 5.58 ± 0.20 |
| | benign | 4.10 ± 0.14 | 1.63 ± 0.10 | 41 | 158.8 ± 0.0 | 1037 ± 15 | 105 ± 19 | 104 ± 19 | 5.51 ± 0.13 |
| TempleDAO-style (synthetic) | benign | 1.71 ± 0.11 | no fork | – | 157.0 ± 0.0 | 1031 ± 16 | 104 ± 22 | 102 ± 22 | 3.12 ± 0.11 |
| DFX-style (synthetic) | benign | 1.68 ± 0.04 | no fork | – | 157.6 ± 0.0 | 1038 ± 19 | 100 ± 15 | 99 ± 15 | 3.09 ± 0.04 |
| Euler-style (synthetic) | benign | 1.73 ± 0.15 | no fork | – | 157.3 ± 0.0 | 1035 ± 25 | 98 ± 15 | 96 ± 15 | 3.14 ± 0.14 |

- **Validation** runs from the guest receiving the request to the verdict.
  - For Forge cases it covers the checkpoint check, `forge build` (1.1 s) and `forge test`.
  - For asset security it covers the checkpoint check, RPC health check, Anvil fork start-up (1.30 ± 0.10 s exploit), pre-state reads, the replay (0.42 s) and post-state reads.
- **State forking** is the wall time with at least one upstream RPC request in flight. For Forge it is measured during `forge test`, and for asset security from the fork's start to the post-state reads.
- **Peak RSS** is the largest single validation process: `forge build` for the Forge cases and Anvil for asset security. The guest's own Python workload process, which includes the RPC proxy, peaked at 33 MiB (KoTH) and 39–41 MiB (asset security). The container cgroup's high-water mark over the whole run was 243 MiB of the 3 GiB limit.
- **Quote verification** is almost entirely the collateral fetch from PCCS. The remaining checks, including DCAP signature verification, take 1.7–2.7 ms.
- **Sizes** were identical in every run. The quote is 5,010 B and the event log 6,171 B. The evidence bundle is 20,081 B for the asset exploit, 19,832 B for the KoTH exploit and 19,626–19,688 B for the synthetic cases.

## Correctness (10 runs per variant)

| Case | Variant | Expected | Verdicts |
|---|---|---|---|
| §5.2 asset security | exploit | accept | accept ×10 ✓ |
| | benign | reject | reject ×10 ✓ |
| | invalid_malformed | reject | reject ×10 ✓ (0.83 ± 0.07 s, no fork) |
| | invalid_future_block | reject | reject ×10 ✓ (1.07 ± 0.04 s, no fork) |
| §5.3 King-of-the-Hill | exploit | accept | accept ×10 ✓ |
| | benign | reject | reject ×10 ✓ |
| | invalid_revert | reject | **accept ×10 ✗** |
| | invalid_cheat | reject | **accept ×10 ✗** |
| | invalid_compile | reject | reject ×10 ✓ (0.99 ± 0.08 s) |
| TempleDAO-style | benign | reject | reject ×10 ✓ |
| DFX-style | benign | reject | reject ×10 ✓ |
| Euler-style | benign | reject | reject ×10 ✓ |

Verdicts were the same in all 10 runs of every variant. The two King-of-the-Hill false accepts arise from treating every failing Forge test as evidence that the invariant was violated. The earlier three-run pilot observed the same verdicts.

## Refused requests

In the first pass, 4 requests got HTTP 503 from the guest, which means it would not produce a verdict:

- One during the asset-security exploit's sixth measured run.
- Three during the King-of-the-Hill `invalid_revert`, `invalid_cheat` and `invalid_compile` trials.

The container stayed up. Later RPC requests from the verifier and the CVM succeeded. The guest refuses a verdict when any upstream RPC request fails. A transient upstream error was the likely cause, and the run lacked container logs to confirm it.

The benchmark stopped the affected variant on the first 503. The four variants were rerun in full with logged retries (`--retries 10`), and all rerun requests received a response. The statistics exclude six partial first-pass trials (five asset exploit runs and one `invalid_revert` run). Overall, 4 of 138 requests (2.9%) were refused, and all 134 answered requests passed verification. The answered requests are 120 measured runs, 8 warmups and the 6 partial first-pass trials.

## Attestation checks on every bundle

- DCAP returned `UpToDate` and the debug bit was clear.
- `REPORTDATA` binds the case, variant, input digests, pinned checkpoint, verdict and ciphertext.
- MRTD, RTMR1 and RTMR2 were derived by `validator/tee/policy.py` from the published dstack 0.6.5 image.
- RTMR3 was replayed from the event log against the approved Compose hash. That hash was derived from the app-compose after checking that it embedded the rendered Compose file.
- RTMR0 was pinned from an earlier CVM and matched on the experimental CVM. The evaluation relied on that pin for RTMR0.

## Caveats

- The three synthetic cases deploy their own contracts, fork nothing and have only benign reports. They measure compile, execute and attestation cost, not state forking or the accept path, and they don't reproduce the TempleDAO, DFX or Euler incidents.
- Forked state is not authenticated. The guest checks the pinned block number, hash and state root, but account and storage reads are trusted from the RPC provider.
- State forking time is mostly round trips from the CVM to the provider, so it depends on the provider and region.

## Reproduction

The [TEE reproduction guide](../../../../validator/tee/README.md) covers running
the benchmark and verifying evidence on a fresh deployment. [run.sh](run.sh)
records the first-pass cases and repetition counts.
