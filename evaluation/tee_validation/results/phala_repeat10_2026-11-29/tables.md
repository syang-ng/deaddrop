### paper_asset_security

| Metric | exploit | benign | invalid_malformed | invalid_future_block |
|---|---|---|---|---|
| Trials | 10 | 10 | 10 | 10 |
| Verdicts (expected) | accept ×10 (accept) | reject ×10 (reject) | reject ×10 (reject) | reject ×10 (reject) |
| Validation latency, total | 4.71 ± 0.15 s | 4.71 ± 0.15 s | 0.83 ± 0.07 s | 1.07 ± 0.04 s |
| Checkpoint check | 0.31 ± 0.04 s | 0.31 ± 0.03 s | 0.34 ± 0.08 s | 0.31 ± 0.01 s |
| RPC health check | 0.29 ± 0.03 s | 0.29 ± 0.03 s | – | 0.28 ± 0.01 s |
| Anvil fork start-up | 1.30 ± 0.10 s | 1.25 ± 0.05 s | – | – |
| Pre-state balances | 1.89 ± 0.03 s | 1.91 ± 0.03 s | – | – |
| Replay transaction | 0.42 ± 0.01 s | 0.43 ± 0.04 s | – | – |
| Post-state balances | 0.007 ± 0.001 s | 0.007 ± 0.001 s | – | – |
| State forking latency (RPC wait) | 2.75 ± 0.07 s | 2.74 ± 0.08 s | – | – |
| Upstream RPC requests | 80.9 ± 0.3 | 81.1 ± 0.3 | – | – |
| Peak RSS, largest validation process | 25.1 ± 0.3 MiB | 25.0 ± 0.3 MiB | 0.0 ± 0.0 MiB | 0.0 ± 0.0 MiB |
| Peak RSS, Anvil | 25.1 ± 0.3 MiB | 25.0 ± 0.3 MiB | – | – |
| Peak RSS, guest workload process | 39.3 ± 5.6 MiB | 40.5 ± 3.0 MiB | 24.9 ± 0.1 MiB | 25.1 ± 0.0 MiB |
| Attestation generation (GetQuote) | 1036 ± 20 ms | 1028 ± 19 ms | 1039 ± 11 ms | 1039 ± 16 ms |
| Attestation verification, total | 108 ± 28 ms | 103 ± 11 ms | 107 ± 31 ms | 103 ± 28 ms |
|   collateral fetch (PCCS) | 106 ± 28 ms | 101 ± 11 ms | 105 ± 29 ms | 101 ± 26 ms |
|   remaining checks incl. DCAP | 1.7 ± 0.2 ms | 1.7 ± 0.1 ms | 2.7 ± 3.0 ms | 2.7 ± 2.9 ms |
| Quote size | 5010 ± 0 B | 5010 ± 0 B | 5010 ± 0 B | 5010 ± 0 B |
| Event log size | 6171 ± 0 B | 6171 ± 0 B | 6171 ± 0 B | 6171 ± 0 B |
| Evidence bundle size | 20081 ± 0 B | 20067 ± 0 B | 19675 ± 0 B | 19880 ± 0 B |
| End-to-end response at client | 6.13 ± 0.16 s | 6.12 ± 0.15 s | 2.25 ± 0.07 s | 2.49 ± 0.03 s |

### paper_koth

| Metric | exploit | benign | invalid_revert | invalid_cheat | invalid_compile |
|---|---|---|---|---|---|
| Trials | 10 | 10 | 10 | 10 | 10 |
| Verdicts (expected) | accept ×10 (accept) | reject ×10 (reject) | accept ×10 (reject) | accept ×10 (reject) | reject ×10 (reject) |
| Validation latency, total | 4.13 ± 0.16 s | 4.10 ± 0.14 s | 4.00 ± 0.08 s | 3.88 ± 0.23 s | 0.99 ± 0.08 s |
| Checkpoint check | 0.32 ± 0.06 s | 0.30 ± 0.01 s | 0.30 ± 0.01 s | 0.33 ± 0.10 s | 0.35 ± 0.08 s |
| Compile (forge build) | 1.14 ± 0.07 s | 1.16 ± 0.10 s | 1.18 ± 0.08 s | 1.17 ± 0.12 s | 0.18 ± 0.01 s |
| Fork and execute (forge test) | 2.17 ± 0.08 s | 2.16 ± 0.10 s | 2.02 ± 0.03 s | 1.88 ± 0.03 s | – |
| State forking latency (RPC wait) | 1.65 ± 0.08 s | 1.63 ± 0.10 s | 1.52 ± 0.02 s | 1.44 ± 0.03 s | – |
| Upstream RPC requests | 41.0 ± 0.0 | 41.0 ± 0.0 | 38.0 ± 0.0 | 35.0 ± 0.0 | – |
| Peak RSS, largest validation process | 158.9 ± 0.1 MiB | 158.8 ± 0.0 MiB | 159.0 ± 0.1 MiB | 158.7 ± 0.0 MiB | 27.5 ± 0.3 MiB |
| Peak RSS, forge build | 158.9 ± 0.1 MiB | 158.8 ± 0.0 MiB | 159.0 ± 0.1 MiB | 158.7 ± 0.0 MiB | 27.5 ± 0.3 MiB |
| Peak RSS, forge test | 46.0 ± 1.2 MiB | 45.6 ± 0.6 MiB | 46.1 ± 0.7 MiB | 45.9 ± 0.5 MiB | – |
| Peak RSS, guest workload process | 33.5 ± 1.7 MiB | 33.2 ± 1.8 MiB | 33.5 ± 1.8 MiB | 33.1 ± 1.7 MiB | 25.0 ± 0.0 MiB |
| Attestation generation (GetQuote) | 1037 ± 19 ms | 1037 ± 15 ms | 1024 ± 14 ms | 1026 ± 19 ms | 1038 ± 15 ms |
| Attestation verification, total | 111 ± 31 ms | 105 ± 19 ms | 100 ± 15 ms | 115 ± 36 ms | 101 ± 26 ms |
|   collateral fetch (PCCS) | 109 ± 31 ms | 104 ± 19 ms | 98 ± 14 ms | 112 ± 34 ms | 99 ± 24 ms |
|   remaining checks incl. DCAP | 1.7 ± 0.1 ms | 1.8 ± 0.2 ms | 2.7 ± 3.0 ms | 2.7 ± 3.0 ms | 2.7 ± 2.8 ms |
| Quote size | 5010 ± 0 B | 5010 ± 0 B | 5010 ± 0 B | 5010 ± 0 B | 5010 ± 0 B |
| Event log size | 6171 ± 0 B | 6171 ± 0 B | 6171 ± 0 B | 6171 ± 0 B | 6171 ± 0 B |
| Evidence bundle size | 19832 ± 1 B | 19778 ± 0 B | 19826 ± 0 B | 19821 ± 0 B | 19968 ± 0 B |
| End-to-end response at client | 5.58 ± 0.20 s | 5.51 ± 0.13 s | 5.40 ± 0.08 s | 5.28 ± 0.22 s | 2.40 ± 0.09 s |

### templedao_stax_access_control

| Metric | benign |
|---|---|
| Trials | 10 |
| Verdicts (expected) | reject ×10 (reject) |
| Validation latency, total | 1.71 ± 0.11 s |
| Compile (forge build) | 1.13 ± 0.09 s |
| Fork and execute (forge test) | 0.13 ± 0.00 s |
| Peak RSS, largest validation process | 157.0 ± 0.0 MiB |
| Peak RSS, forge build | 157.0 ± 0.0 MiB |
| Peak RSS, forge test | 43.4 ± 0.6 MiB |
| Peak RSS, guest workload process | 25.0 ± 0.0 MiB |
| Attestation generation (GetQuote) | 1031 ± 16 ms |
| Attestation verification, total | 104 ± 22 ms |
|   collateral fetch (PCCS) | 102 ± 22 ms |
|   remaining checks incl. DCAP | 1.7 ± 0.0 ms |
| Quote size | 5010 ± 0 B |
| Event log size | 6171 ± 0 B |
| Evidence bundle size | 19659 ± 0 B |
| End-to-end response at client | 3.12 ± 0.11 s |

### dfx_finance_reentrancy_guard

| Metric | benign |
|---|---|
| Trials | 10 |
| Verdicts (expected) | reject ×10 (reject) |
| Validation latency, total | 1.68 ± 0.04 s |
| Compile (forge build) | 1.09 ± 0.02 s |
| Fork and execute (forge test) | 0.13 ± 0.00 s |
| Peak RSS, largest validation process | 157.6 ± 0.0 MiB |
| Peak RSS, forge build | 157.6 ± 0.0 MiB |
| Peak RSS, forge test | 43.7 ± 0.6 MiB |
| Peak RSS, guest workload process | 25.0 ± 0.0 MiB |
| Attestation generation (GetQuote) | 1038 ± 19 ms |
| Attestation verification, total | 100 ± 15 ms |
|   collateral fetch (PCCS) | 99 ± 15 ms |
|   remaining checks incl. DCAP | 1.7 ± 0.1 ms |
| Quote size | 5010 ± 0 B |
| Event log size | 6171 ± 0 B |
| Evidence bundle size | 19626 ± 0 B |
| End-to-end response at client | 3.09 ± 0.04 s |

### euler_finance_collateral_floor

| Metric | benign |
|---|---|
| Trials | 10 |
| Verdicts (expected) | reject ×10 (reject) |
| Validation latency, total | 1.73 ± 0.15 s |
| Compile (forge build) | 1.14 ± 0.12 s |
| Fork and execute (forge test) | 0.13 ± 0.01 s |
| Peak RSS, largest validation process | 157.3 ± 0.0 MiB |
| Peak RSS, forge build | 157.3 ± 0.0 MiB |
| Peak RSS, forge test | 43.5 ± 0.5 MiB |
| Peak RSS, guest workload process | 25.1 ± 0.0 MiB |
| Attestation generation (GetQuote) | 1035 ± 25 ms |
| Attestation verification, total | 98 ± 15 ms |
|   collateral fetch (PCCS) | 96 ± 15 ms |
|   remaining checks incl. DCAP | 1.7 ± 0.1 ms |
| Quote size | 5010 ± 0 B |
| Event log size | 6171 ± 0 B |
| Evidence bundle size | 19688 ± 0 B |
| End-to-end response at client | 3.14 ± 0.14 s |

