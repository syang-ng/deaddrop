| Metric | OMR N=32,768 | Tag Scan N=32,768 | OMR N=131,072 | Tag Scan N=131,072 |
|---|---|---|---|---|
| Correct repetitions (k = 1) | 3/3 | 3/3 | 3/3 | 3/3 |
| Receiver CPU per poll, 1 thread | 8.0 ms (8.0 ms–8.8 ms) | 2.04 s (2.03 s–2.08 s) | 8.0 ms (8.0 ms–8.4 ms) | 8.17 s (8.14 s–8.23 s) |
| Receiver wall per poll, 70 threads (supplementary) | — | 61.8 ms (61.1 ms–62.2 ms) | — | 234.5 ms (233.9 ms–235.2 ms) |
| Detector CPU per poll | 477.6 s (473.4 s–478.0 s) | none (static file) | 862.0 s (861.7 s–863.7 s) | none (static file) |
| Detector wall per poll | 245.7 s (244.3 s–247.5 s) | none | 636.8 s (628.8 s–637.1 s) | none |
| Total CPU per poll (median receiver + detector) | 477.6 s | 2.04 s | 862.0 s | 8.17 s |
| Download per poll | 1.000 MiB | 1.500 MiB | 1.000 MiB | 6.000 MiB |
| Download at 10 / 100 Mbps (model) | 0.84 s / 0.084 s | 1.26 s / 0.126 s | 0.84 s / 0.084 s | 5.03 s / 0.503 s |
| One-time upload to detector | 160.3 MiB | 0 B | 160.3 MiB | 0 B |
| One-time receiver key generation CPU | 2.22 s (2.16 s–2.33 s) | 41 µs (36 µs–45 µs) | 2.02 s (2.01 s–2.03 s) | 42 µs (34 µs–43 µs) |
| Peak RSS, receiver poll process | 508 MiB | 3 MiB | 508 MiB | 8 MiB |
| Peak RSS, detector poll process | 26.7 GiB | — | 27.1 GiB | — |
| Board storage per entry (serialized) | 7.34 KiB | 48 B | 7.34 KiB | 48 B |
| Board storage total | 235.0 MiB | 1.500 MiB | 940.0 MiB | 6.000 MiB |
| Sender metadata per report | 775 µs (717 µs–776 µs) | 82 µs (82 µs–82 µs) | 755 µs (727 µs–850 µs) | 81 µs (81 µs–82 µs) |

Trade-off (from medians): extra CPU OMR spends per MiB of receiver download it saves
- N=32,768: saves 0.500 MiB per poll; detector CPU 478 s; net extra CPU 476 s; 951 CPU-s per MiB saved
- N=131,072: saves 5.000 MiB per poll; detector CPU 862 s; net extra CPU 854 s; 171 CPU-s per MiB saved
