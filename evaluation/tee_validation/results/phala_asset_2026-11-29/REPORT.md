# Asset-security validation on Phala Intel TDX (2026-11-29)

The paper's §5.2 asset-security case (transaction replay) ran inside an Intel TDX CVM on Phala Cloud. The fork is mainnet state at block 23,555,153. The exploit and benign variants each had 1 warmup and 3 measured runs, the invalid variants ran once each, and the tables give medians of the 3. Every bundle passed hardware verification.

## What runs

The guest follows `deadbug/submitter/src/tx_validation.rs` and `main.rs`:

1. Check RPC health.
2. Fork with Anvil at the report's block.
3. Sum the WETH, WBTC, DAI, USDC and USDT balances of `tx.to`.
4. Impersonate the sender and fund it with 0.01 ETH.
5. Set the block timestamp and replay the transaction.
6. Sum the balances again. If any balance decreased, the report is accepted.

Anvil forks through the guest's measuring proxy, so it never sees the upstream URL. Each run uses a fresh HOME and disables storage caching, so every fork starts cold.

`main.rs` never submits a report that is malformed, names a block that doesn't exist yet, gets an Anvil RPC error, or reverts. The guest rejects all of these. The guest also checks the report's block against the upstream head instead of letting Anvil fail, which keeps a future block apart from an RPC outage. An upstream failure produces no verdict.

## Environment

The environment matches the King-of-the-Hill run (`../phala_koth_2026-11-29/REPORT.md`) except for the following:

| Item | Value |
|---|---|
| Source commit | `a233fa5` |
| Image | `sha256:20f1f6de7cc5112ea05ff8d7cf47c694837e05098427cdb9b3178bd650367a20` |
| CVM | the `tdx.medium` CVM from the synthetic-case run, updated in place, on node `prod5` (US-WEST-1), `dstack-0.6.5` |
| App compose hash | `35e0a52b396d3b3116d393498ee705e92d20d0c1d9258764e20faf04f3c4727a` |

## Results (median of 3)

| Metric | Exploit | Benign |
|---|---|---|
| Verdict | accept (expected accept): WETH of `tx.to` fell by 1 wei | reject (expected reject): no balance changed |
| Validation latency, total | 4.61 s | 4.67 s |
|   Checkpoint check (block header) | 0.30 s | 0.30 s |
|   RPC health check | 0.28 s | 0.28 s |
|   Anvil fork start-up | 1.22 s | 1.27 s |
|   Pre-state balances (first state reads) | 1.90 s | 1.85 s |
|   Impersonate, fund, replay, receipt | 0.42 s | 0.42 s |
|   Post-state balances | 0.01 s | 0.01 s |
| State forking latency (upstream RPC wait from fork start to post-state) | 2.71 s | 2.66 s |
| Upstream RPC requests | 81 | 81 |
| Peak RSS of Anvil | 25 MiB | 25 MiB |
| Peak RSS of the guest workload (Python, including the proxy) | 44 MiB | 40 MiB |
| Container cgroup high-water (since the update) | 84 MiB | 85 MiB |
| Attestation generation (dstack `GetQuote`) | 1.02 s | 1.05 s |
| Attestation verification, total | 113 ms | 131 ms |
|   of which collateral fetch from PCCS | 111 ms | 128 ms |
| Quote / event log / bundle size | 5,010 / 6,171 / 20,080 B | 5,010 / 6,171 / 20,067 B |
| End-to-end response at the client | 6.02 s | 6.08 s |

Anvil rate-limits its upstream requests by default, as it does under `tx_validation.rs`, so the fork-state reads are mostly sequential. Each one also crosses the network from the CVM to the RPC provider.

## Correctness

| Variant | Expected | Verdict | Correct | Why |
|---|---|---|---|---|
| exploit (3 runs) | accept | accept | yes | WETH balance decreased |
| benign (3 runs) | reject | reject | yes | no balance decreased |
| invalid_malformed | reject | reject | yes | calldata is not hex, rejected before forking (0.78 s) |
| invalid_future_block | reject | reject | yes | block 999,999,999 is after the head, rejected before forking (1.05 s) |

## Attestation checks on every bundle

These are the same checks as in the King-of-the-Hill run:

- DCAP returned `UpToDate` and the debug bit was clear.
- `REPORTDATA` binds the case, variant, input digests, pinned checkpoint, verdict and ciphertext.
- MRTD, RTMR1 and RTMR2 were derived from the published dstack 0.6.5 image.
- RTMR3 was replayed from the event log against the compose hash above. That hash was derived from the app-compose, after checking that it embeds the rendered Compose file.
- RTMR0 matched the value pinned from the first King-of-the-Hill CVM. It is not independently derived.

## A local measurement artifact

On the 70-core build machine, a container limited with `--cpus 2` slows Anvil's fork start-up from about 0.7 s to 3–6 s. Anvil sizes its thread pool to the 70 visible cores, and the CPU quota then throttles those threads. With 2 dedicated CPUs (`--cpuset-cpus 0,1`), start-up is back to 0.76 s. The `tdx.medium` VM has 2 vCPUs, so the TDX numbers are not affected. Local measurements of this case under the Compose CPU quota overstate the start-up time.

## Files

- `main.jsonl`: exploit and benign measured trials.
- `invalid.jsonl`: the invalid variants.
- `bundles/`: every verified evidence bundle.
- `trusted-measurements.json`: the policy used.
