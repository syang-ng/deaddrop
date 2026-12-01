| Metric | Local clue scan N=32,768 | OMR detection (E2) N=32,768 | Local clue scan N=131,072 | OMR detection (E2) N=131,072 |
|---|---|---|---|---|
| Correct repetitions (k = 1) | 3/3 | 3/3 | 3/3 | 3/3 |
| False positives (non-pertinent clues accepted) | 0 | 0 (exact sets) | 0 | 0 (exact sets) |
| Receiver CPU per poll, 1 thread | 62.0 ms (60.0 ms–71.6 ms) | 8.0 ms (8.0 ms–8.8 ms) | 251.6 ms (240.8 ms–266.9 ms) | 8.0 ms (8.0 ms–8.4 ms) |
| Receiver wall per poll, 70 threads (supplementary) | 5.9 ms (5.3 ms–6.0 ms) | — | 13.3 ms (13.1 ms–13.4 ms) | — |
| Detector CPU per poll | none | 477.6 s (473.4 s–478.0 s) | none | 862.0 s (861.7 s–863.7 s) |
| Detector wall per poll | none | 245.7 s (244.3 s–247.5 s) | none | 636.8 s (628.8 s–637.1 s) |
| Total CPU per poll (receiver + detector) | 62.0 ms | 477.6 s | 251.6 ms | 862.0 s |
| Download per poll | 235.0 MiB | 1.000 MiB | 940.0 MiB | 1.000 MiB |
| Download if clues were packed at 17 bits (model, 1996 B/clue) | 62.4 MiB | — | 249.5 MiB | — |
| Download time at 10 / 100 Mbps (model) | 197 s / 19.7 s | 0.84 s / 0.084 s | 789 s / 78.9 s | 0.84 s / 0.084 s |
| One-time upload to detector | 0 B | 160.3 MiB | 0 B | 160.3 MiB |
| One-time receiver key generation CPU | 36.8 ms (36.7 ms–36.9 ms) | 2.22 s (2.16 s–2.33 s) | 37.7 ms (36.8 ms–38.4 ms) | 2.02 s (2.01 s–2.03 s) |
| Peak RSS, receiver poll process | 244 MiB | 508 MiB | 950 MiB | 508 MiB |
| Peak RSS, detector poll process | — | 26.7 GiB | — | 27.1 GiB |
| Board storage per entry (same clue) | 7520 B | 7520 B | 7520 B | 7520 B |

Trade-off (medians): detector CPU OMR spends per MiB of receiver download it saves
- N=32,768, wire format: OMR downloads 235x less, saving 234.0 MiB per poll for 478 detector CPU-s = 2.04 CPU-s per MiB saved
- N=32,768, packed model: OMR downloads 62x less, saving 61.4 MiB per poll for 478 detector CPU-s = 7.78 CPU-s per MiB saved
- N=131,072, wire format: OMR downloads 940x less, saving 939.0 MiB per poll for 862 detector CPU-s = 0.92 CPU-s per MiB saved
- N=131,072, packed model: OMR downloads 249x less, saving 248.5 MiB per poll for 862 detector CPU-s = 3.47 CPU-s per MiB saved
