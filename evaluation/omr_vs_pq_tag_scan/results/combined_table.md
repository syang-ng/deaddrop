### N = 32,768 (median of 3 repetitions; correctness is exact recovery of the one pertinent index)

| Scheme | Assumption | Correct | Entry size | Download per poll | vs OMR | Receiver CPU, 1 thread | Receiver wall, 70 threads | Detector CPU | Total CPU | OMR extra CPU-s per MiB saved |
|---|---|---|---|---|---|---|---|---|---|---|
| OMR detection | lattice (srPKE + BFV) | 3/3 | 7,520 B | 1.00 MiB | 1× | 8.0 ms | — | 477.6 s | 477.6 s | — |
| X25519 tags (dalek) | classical | 3/3 | 48 B | 1.50 MiB | 1.5× | 2.04 s | 61.8 ms | none | 2.04 s | 951.3 |
| X25519 tags (AWS-LC) | classical | 3/3 | 48 B | 1.50 MiB | 1.5× | 979.1 ms | 29.2 ms | none | 979.1 ms | 953.4 |
| ML-KEM-512 tags | lattice (MLWE) | 3/3 | 784 B | 24.5 MiB | 24× | 571.3 ms | 18.8 ms | none | 571.3 ms | 20.3 |
| ML-KEM-768 tags | lattice (MLWE) | 3/3 | 1,104 B | 34.5 MiB | 34× | 862.7 ms | 26.5 ms | none | 862.7 ms | 14.2 |
| Local OMR clue scan | lattice (srPKE) | 3/3 | 7,520 B | 235.0 MiB | 235× | 62.0 ms | 5.9 ms | none | 62.0 ms | 2.0 |

### N = 131,072 (median of 3 repetitions; correctness is exact recovery of the one pertinent index)

| Scheme | Assumption | Correct | Entry size | Download per poll | vs OMR | Receiver CPU, 1 thread | Receiver wall, 70 threads | Detector CPU | Total CPU | OMR extra CPU-s per MiB saved |
|---|---|---|---|---|---|---|---|---|---|---|
| OMR detection | lattice (srPKE + BFV) | 3/3 | 7,520 B | 1.00 MiB | 1× | 8.0 ms | — | 862.0 s | 862.0 s | — |
| X25519 tags (dalek) | classical | 3/3 | 48 B | 6.00 MiB | 6.0× | 8.17 s | 234.5 ms | none | 8.17 s | 170.8 |
| X25519 tags (AWS-LC) | classical | 3/3 | 48 B | 6.00 MiB | 6.0× | 3.91 s | 104.6 ms | none | 3.91 s | 171.6 |
| ML-KEM-512 tags | lattice (MLWE) | 3/3 | 784 B | 98.0 MiB | 98× | 2.28 s | 67.2 ms | none | 2.28 s | 8.9 |
| ML-KEM-768 tags | lattice (MLWE) | 3/3 | 1,104 B | 138.0 MiB | 138× | 3.48 s | 97.0 ms | none | 3.48 s | 6.3 |
| Local OMR clue scan | lattice (srPKE) | 3/3 | 7,520 B | 940.0 MiB | 940× | 251.6 ms | 13.3 ms | none | 251.6 ms | 0.9 |

- **One-time setup.** OMR uploads 160.3 MiB of keys to the detector and needs about 27 GiB of detector memory per poll. Every tag scheme and the local clue scan upload nothing to the detector.
- **Download time (model).** At 10 Mbps: OMR 0.84 s per poll. For each tag scheme or local scan, the download per poll × 8 / 10⁷ s.
