## Measured at N = 32,768, 1 core, native payload (612 slots per message)

| Metric | DeadDrop detection (E2) | Upstream OMR retrieval, k̄=50 | Upstream OMR retrieval, k̄=100 | Upstream OMR retrieval, k̄=200 |
|---|---|---|---|---|
| Runs, correct | 3, 3 | 1, 1 | 1, 1 | 1, 1 |
| Bucket ciphertexts for payloads | none | 1 | 2 | 4 |
| Detection: switching-key precompute + clues → packed PV (wall) | 245.7 s wall, 477.6 s CPU (3-thread precompute) | 356.7 s + 134.4 s | 348.1 s + 130.2 s | 344.6 s + 131.2 s |
| Retrieval: PV unpack (expansion) | none | 214.5 s | 213.4 s | 214.0 s |
| Retrieval: expanded PV → digest (payloads, index counters) | none | 110.0 s | 158.4 s | 250.2 s |
| Detector total CPU (upstream is single-threaded, so CPU ≈ wall) | 477.6 s | 936.4 s | 973.6 s | 1063.6 s |
| — of which retrieval | 0 | 445.2 s | 495.3 s | 587.9 s |
| Process CPU, whole run (setup + detector + receiver) | — | 950.7 s | 987.6 s | 1079.6 s |
| Digest download | 1.00 MiB | 0.54 MiB | 0.81 MiB | 1.35 MiB |
| Receiver decoding | 8 ms | 13 ms | 36 ms | 135 ms |
| Peak RSS (whole process) | 26.7 GiB (detector) | 27.0 GiB | 27.0 GiB | 27.0 GiB |

## Projection to larger payloads (k̄ = 50, N = 32,768; projection, not measured)

Linear fit over the measured points c = 1, 2, 4 bucket ciphertexts: each extra bucket ciphertext adds 42.8 s of detector time (the payload stage alone: 46.6 s) and 0.271 MiB of digest. Largest relative deviation from the line: detector 0.3%, payload stage 0.7%, digest 0.0%. Upstream supports only payloads up to 612 slots; larger sizes need code changes (chunked buckets, streamed payloads, receiver decoding).

| Payload | Bucket ciphertexts c(P) | Upstream detector (wall ≈ CPU) | Upstream digest | Payload memory per 32,768-message batch | DeadDrop detector | DeadDrop download, padded to k̄ = 50 | DeadDrop download, k = 1 |
|---|---|---|---|---|---|---|---|
| native (612 slots, 1.2 KB) | 1 | 934 s | 0.5 MiB | 0.15 GiB | 478 CPU-s (any size) | 1.06 MiB + oblivious-read cost | 1.00 MiB + oblivious-read cost |
| 1 KB | 1 | 934 s | 0.5 MiB | 0.15 GiB | 478 CPU-s (any size) | 1.05 MiB + oblivious-read cost | 1.00 MiB + oblivious-read cost |
| 10 KB | 9 | 1,276 s | 2.7 MiB | 1.25 GiB | 478 CPU-s (any size) | 1.49 MiB + oblivious-read cost | 1.01 MiB + oblivious-read cost |
| 100 KB | 83 | 4,442 s | 22.7 MiB | 12.50 GiB | 478 CPU-s (any size) | 5.88 MiB + oblivious-read cost | 1.10 MiB + oblivious-read cost |
| 1 MB | 848 | 37,163 s | 229.8 MiB | 128.00 GiB | 478 CPU-s (any size) | 51.00 MiB + oblivious-read cost | 2.00 MiB + oblivious-read cost |

