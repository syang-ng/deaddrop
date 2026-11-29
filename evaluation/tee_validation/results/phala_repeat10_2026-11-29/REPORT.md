# Five cases × 10 runs on Phala Intel TDX (2026-11-29)

All five cases and all 12 variants ran on one Phala Cloud `tdx.medium` CVM. Each variant had 10 measured runs. The exploit and benign variants also had 1 warmup run, which is not counted. Every fork starts cold. Values are mean ± sample standard deviation (n − 1) over the 10 runs. All 120 measured bundles passed hardware verification.

## Environment

| Item | Value |
|---|---|
| Source commit | `a233fa5`. The verifier-side `benchmark.py` retry option and `summarize.py` were added afterwards and are not in the image |
| Image | `sha256:20f1f6de7cc5112ea05ff8d7cf47c694837e05098427cdb9b3178bd650367a20` (Foundry 1.5.1, solc 0.8.28, forge-std v1.9.7, age 1.3.1) |
| CVM | `tdx.medium` (2 vCPU, 4 GB), node `prod5`, US-WEST-1, node software dstack v0.6.6, created 13:43 UTC |
| Guest OS | `dstack-0.6.5`, OS image hash `4771a29e03e93f0e2d5e37174cd8bb1112942c9689deb36b16c5df9e183d8623` |
| App compose hash | `35e0a52b396d3b3116d393498ee705e92d20d0c1d9258764e20faf04f3c4727a` (no pre-launch script, public logs and sysinfo off) |
| Container limits | 2 CPUs, 3 GiB, 256 MiB `/tmp` tmpfs |
| Archive RPC | Tenderly mainnet gateway, fork block 23,555,153 |
| Verifier | this machine, dcap-qvl 0.7.1, collateral fetched from Phala PCCS for every bundle |
| Run window | 13:44–13:55 UTC, sequential, one request at a time |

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

Every metric for every variant, including the invalid variants and each validation phase, is in `tables.md`. `summary.json` has the same data with min, max and median.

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

Verdicts were the same in all 10 runs of every variant. The two King-of-the-Hill false accepts are deterministic and come from DeadDrop's Forge verdict rule, under which any failing test counts as a violation (see `../phala_koth_2026-11-29/REPORT.md`).

## Refused requests

In the first pass, 4 requests got HTTP 503 from the guest, which means it would not produce a verdict:

- one at 13:45:43, during the asset-security exploit's 6th measured run
- three at 13:49:55–56, on the first King-of-the-Hill `invalid_revert`, `invalid_cheat` and `invalid_compile` requests after one successful `invalid_revert` run

The container had been up the whole time. Requests to the RPC from the verifier machine succeeded at 13:50, and later requests from the CVM did too. The guest refuses a verdict when any upstream RPC request fails, so these were most likely brief upstream errors seen from the CVM. The cause can't be confirmed because container logs are disabled.

The benchmark gave up on the first 503, so those four variants were rerun in full at 13:52–13:55 with logged retries (`--retries 10`), and no request was refused. The partial first-pass trials (5 asset exploit runs and 1 `invalid_revert` run) are kept in `aborted/` and are not in the statistics. Overall, 4 of 138 requests (2.9%) were refused, and none of the 134 answered requests failed verification. The answered requests are 120 measured runs, 8 warmups and the 6 aborted trials.

## Attestation checks on every bundle

- DCAP returned `UpToDate` and the debug bit was clear.
- `REPORTDATA` binds the case, variant, input digests, pinned checkpoint, verdict and ciphertext.
- MRTD, RTMR1 and RTMR2 were derived by `validator/tee/policy.py` from the published dstack 0.6.5 image.
- RTMR3 was replayed from the event log against the compose hash above. That hash was derived from the app-compose, after checking that it embeds the rendered Compose file.
- RTMR0 matched the value pinned from the first CVM of the day, as it did on the other two CVMs. It is not independently derived.

## Caveats

- The three synthetic cases deploy their own contracts, fork nothing and have only benign reports. They measure compile, execute and attestation cost, not state forking or the accept path, and they don't reproduce the TempleDAO, DFX or Euler incidents.
- Forked state is not authenticated. The guest checks the pinned block number, hash and state root, but account and storage reads are trusted from the RPC provider.
- State forking time is mostly round trips from the CVM to the provider, so it depends on the provider and region.

## Files

- `<case>.jsonl`: the 10 measured trials per variant.
- `tables.md`: mean ± std of every metric.
- `summary.json`: the same with min, max and median.
- `bundles/`: evidence bundles for all measured trials and the aborted first-pass trials.
- `aborted/`: the partial first-pass trials.
- `first-pass-errors.log`: the four refusals as the benchmark reported them.
- `run.sh`: the first-pass script.
- `trusted-measurements.json`: the policy used.
