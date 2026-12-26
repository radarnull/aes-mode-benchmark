# AES Mode Benchmark

AES-CBC, AES-GCM and AES-CBC + HMAC-SHA256: an experimental comparison of correctness, tamper detection, end-to-end in-memory performance, and serialized packet overhead.

本项目为网络安全技术课程研究实验的配套代码与数据，使用真实运行记录而不是模拟性能数据。对比三种 AES-256 方案，其中 CBC+HMAC 使用独立密钥执行 Encrypt-then-MAC。

## Experiment design / 实验设计

| Scheme | Packet format | Authentication |
| --- | --- | --- |
| AES-CBC | 16-byte random IV + PKCS#7-padded ciphertext | None |
| AES-GCM | 12-byte random nonce + ciphertext + 16-byte tag | AEAD |
| AES-CBC + HMAC-SHA256 | 16-byte random IV + padded ciphertext + 32-byte HMAC | Encrypt-then-MAC |

- Correctness: 10 boundary and representative plaintext lengths per scheme; 30 checks.
- Tamper detection: IV/nonce, first ciphertext bit, truncation, and authentication tag where applicable.
- Benchmark: 1, 10, 100 KiB; 1, 10, 100 MiB. Two warmups and 30 measured repetitions per mode and size, with randomized mode order.
- Timing: `time.perf_counter_ns()`, including in-memory ciphertext construction, padding, nonce/IV generation and authentication; excluding payload/key generation, disk I/O, and plaintext comparison.
- Throughput: original plaintext size in MiB divided by median operation time in seconds.

## Reproduce / 复现实验

On Linux with Python 3 (tested on Debian 13, Python 3.13.5):

```bash
git clone https://github.com/radarnull/aes-mode-benchmark.git
cd aes-mode-benchmark
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
set -o pipefail
python run_experiments.py --repeats 30 | tee experiment.log
python plot_results.py
```

Re-running replaces the CSV files in `results/`, the figures and log. Preserve the committed measurements or use a separate clone if comparing runs.

## Measured results / 实测结果

Measured on 25 December 2026: Debian 13 VM, AMD Ryzen 7 7840HS, four logical CPUs and 3.8 GiB of RAM; cryptography 51.0.1 (OpenSSL backend 4.1.1). See [environment.json](results/environment.json) for the full configuration.

All 30 correctness checks passed. CBC returned altered plaintext after changes to the IV and the first ciphertext block. GCM and CBC+HMAC rejected the corresponding modifications and tag modifications. CBC rejected a truncated packet due to an invalid length, which is **not** evidence of authentication.

| 100 MiB plaintext | Median encryption (ms) | Median decryption (ms) | Encryption (MiB/s) | Decryption (MiB/s) |
| --- | ---: | ---: | ---: | ---: |
| AES-CBC | 173.496 | 92.718 | 576.38 | 1078.54 |
| AES-GCM | 73.893 | 73.234 | 1353.30 | 1365.49 |
| AES-CBC+HMAC | 246.376 | 168.789 | 405.88 | 592.46 |

GCM had the lowest median encryption latency at all six tested sizes, but CBC decrypted 100 KiB faster than GCM. These results characterize the tested VM, Python APIs and memory behavior, not a universal ranking of algorithms.

![Encryption and decryption throughput](figures/throughput.png)

For 1,024 bytes of plaintext, the total packet sizes were 1,056 B (CBC), 1,052 B (GCM), and 1,088 B (CBC+HMAC). CBC lacks integrated authentication, so comparing overhead alone is not an equivalent-security comparison.

![Measured packet overhead](figures/overhead.png)

## Repository contents / 文件目录

| File | Purpose |
| --- | --- |
| [aes_modes.py](aes_modes.py) | Encryption and decryption implementations |
| [run_experiments.py](run_experiments.py) | Correctness, tamper, overhead and performance tests |
| [plot_results.py](plot_results.py) | Regenerates charts from measured CSVs |
| [results/benchmark_raw.csv](results/benchmark_raw.csv) | All 1,080 measured timings (ns) |
| [results/benchmark_summary.csv](results/benchmark_summary.csv) | Median, mean, standard deviation, extrema and throughput |
| [results/correctness.csv](results/correctness.csv) | 30 correctness checks |
| [results/tamper.csv](results/tamper.csv) | Tamper-detection results |
| [results/overhead.csv](results/overhead.csv) | Packet size measurements and theoretical expectations |
| [experiment.log](experiment.log) | Original terminal output |
| [figures/](figures/) | Four charts generated from measured data |

## Limitations and safety / 局限性

This is an educational benchmark, not a production encryption protocol. GCM requires nonce uniqueness per key, and CBC should not be used without appropriate authentication. CBC+HMAC uses a separate MAC key and validates the MAC before decrypting. The timing includes Python/library and memory-copy overhead. Results are valid only for the measured configuration and may change across runs.

Privacy note: the published environment JSON omits the VM hostname; the runner also no longer records it. Original timing data, test records, logs and figures are otherwise unchanged.

## References

- [NIST FIPS 197: Advanced Encryption Standard](https://doi.org/10.6028/NIST.FIPS.197)
- [NIST SP 800-38A: Block cipher modes](https://doi.org/10.6028/NIST.SP.800-38A)
- [NIST SP 800-38D: GCM and GMAC](https://doi.org/10.6028/NIST.SP.800-38D)
- [RFC 5116: Authenticated Encryption](https://www.rfc-editor.org/rfc/rfc5116)
- [RFC 7366: Encrypt-then-MAC](https://www.rfc-editor.org/rfc/rfc7366)
