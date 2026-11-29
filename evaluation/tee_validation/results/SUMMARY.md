# DeadDrop validation on Phala Intel TDX: all five cases (2026-11-29)

**For reporting, use `phala_repeat10_2026-11-29/REPORT.md`.** It has mean ± std over 10 runs of every variant on one CVM. The medians of 3 runs below come from the earlier per-case runs.

Every case ran inside a Phala Cloud `tdx.medium` CVM (2 vCPU, 4 GB, `dstack-0.6.5`, US-WEST-1). Every evidence bundle passed hardware verification:

- DCAP returned `UpToDate` and the debug bit was clear.
- `REPORTDATA` binds the verdict and inputs.
- MRTD, RTMR1 and RTMR2 were derived from the published OS image.
- RTMR3 was replayed against the approved compose hash.
- RTMR0 was pinned on first use. It is not independently derived.

The values below are medians of 3 measured runs after 1 warmup, and each fork starts cold. Per-case details are in each directory's `REPORT.md`.

| Case | Mode | Validation | State forking (RPC requests) | Peak RSS, one process | Quote gen. | Quote verif. (collateral) | Quote / bundle |
|---|---|---|---|---|---|---|---|
| §5.2 asset security, exploit | tx replay, mainnet fork | 4.61 s | 2.71 s (81) | 44 MiB guest workload, 25 MiB Anvil | 1.02 s | 113 ms (111 ms) | 5,010 B / 20.1 KB |
| §5.2 asset security, benign | tx replay, mainnet fork | 4.67 s | 2.66 s (81) | 40 MiB, 25 MiB Anvil | 1.05 s | 131 ms (128 ms) | 5,010 B / 20.1 KB |
| §5.3 King-of-the-Hill, exploit | Forge, mainnet fork | 4.03 s | 1.57 s (41) | 159 MiB (`forge build`) | 1.03 s | 91 ms (89 ms) | 5,010 B / 19.8 KB |
| §5.3 King-of-the-Hill, benign | Forge, mainnet fork | 3.96 s | 1.59 s (41) | 159 MiB | 1.03 s | 84 ms (82 ms) | 5,010 B / 19.8 KB |
| TempleDAO-style access control, benign | Forge, no fork (synthetic) | 1.81 s | none | 157 MiB | 1.03 s | 106 ms (104 ms) | 5,010 B / 19.7 KB |
| DFX-style reentrancy guard, benign | Forge, no fork (synthetic) | 1.83 s | none | 158 MiB | 1.03 s | 133 ms (132 ms) | 5,010 B / 19.6 KB |
| Euler-style collateral floor, benign | Forge, no fork (synthetic) | 1.83 s | none | 157 MiB | 1.03 s | 105 ms (103 ms) | 5,010 B / 19.7 KB |

The container's cgroup high-water mark never exceeded 234 MiB of the 3 GiB limit. Validation latency runs from the guest receiving the request to the verdict, before encryption and the quote. The client-side response time adds the quote and about 0.4 s of gateway and network time. The quote is 5,010 bytes and the dstack event log is 6,171 bytes in every case.

## Correctness

| Case | Variant | Expected | Verdict |
|---|---|---|---|
| §5.2 asset security | exploit | accept | accept ✓ |
| | benign | reject | reject ✓ |
| | invalid_malformed | reject | reject ✓ |
| | invalid_future_block | reject | reject ✓ |
| §5.3 King-of-the-Hill | exploit | accept | accept ✓ |
| | benign | reject | reject ✓ |
| | invalid_revert | reject | **accept ✗** |
| | invalid_cheat | reject | **accept ✗** |
| | invalid_compile | reject | reject ✓ |
| TempleDAO-style | benign | reject | reject ✓ |
| DFX-style | benign | reject | reject ✓ |
| Euler-style | benign | reject | reject ✓ |

The two King-of-the-Hill false accepts come from DeadDrop's Forge verdict rule: any failing test counts as a violation. A report whose own attack reverts, or that overwrites the target with a cheat code, makes the condition's test fail without breaking the property. The host and local runs gave the same verdicts.

## Caveats

- The three synthetic cases deploy their own correctly guarded contracts on Forge's local chain. They have only benign reports and fork nothing, so they measure compile, execute and attestation cost but not state forking or the accept path. They are not reproductions of the TempleDAO, DFX or Euler incidents.
- RTMR0 (the TD HOB and ACPI tables for the VM shape) is not independently derived. It needs dstack's `dstack-mr`, which was not built in this session. All quotes from both CVMs matched the same RTMR0.
- Forked state is not authenticated. The guest checks the block number, hash and state root against pinned values, and the block hash matched an independent public RPC. Account and storage reads are trusted from the RPC provider (Tenderly).
- State forking latency is mostly round trips from the CVM to the RPC provider, so it depends on the provider and region.
