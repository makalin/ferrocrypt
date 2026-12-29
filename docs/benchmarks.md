# Benchmarks

Measured, not projected. One machine so far; Linux and Apple Silicon results are
still missing.

## AMD Ryzen 5 5500, 32 GB RAM, Windows 11 Pro

FerroCrypt 0.1.0, rustc 1.98.1, workspace release profile (thin LTO), default
target features, 2026-12-29. Criterion estimates.

| Operation | Payload | Time | Throughput |
|---|---:|---:|---:|
| `SealedBox::seal` | 1 MiB | 1.23 ms | 813 MiB/s |
| FCR1 encrypt, memory to memory | 64 MiB | 46.6 ms | 1.34 GiB/s |
| FCR1 decrypt, memory to memory | 64 MiB | 46.6 ms | 1.34 GiB/s |
| FCR1 encrypt, file to file | 64 MiB | 103 ms | 618 MiB/s |
| FCR1 decrypt, file to file | 64 MiB | 103 ms | 624 MiB/s |

File-to-file times include flushing to disk and the final rename. The storage
device was not recorded, and the input was in the page cache.

| Password stretching (`--kdf`) | Cost | Time |
|---|---|---:|
| `low` | 64 MiB × 2 | 61 ms |
| `standard` | 256 MiB × 3 | 372 ms |
| `strong` | 1 GiB × 4 | 2.09 s |

## Reproducing

```bash
cargo bench -p ferrocrypt-file -- --measurement-time 2 --warm-up-time 0.5
```

Close other programs first. When adding results, state the CPU, OS, toolchain
and storage.
