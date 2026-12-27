# Trit B-core (`Break Core`)

> **Take Control of Your Apple Silicon E-Cores & P-Cores — Lock-Free Dual-Rail Workload Engine (`E-Core Guard Rail → Zone 0 Zero-Skip → P-Core ARM64 JIT`).**

[![License: Dual AGPL-3.0 / Commercial](https://img.shields.io/badge/License-AGPL--3.0%20%7C%20Commercial-blue.svg)](./COMMERCIAL_LICENSE.md)
[![Apple Silicon M1-M4](https://img.shields.io/badge/Apple%20Silicon-M1%20%E2%80%A2%20M2%20%E2%80%A2%20M3%20%E2%80%A2%20M4-black.svg)](#quick-start)
[![C++17 Zero Dependencies](https://img.shields.io/badge/C%2B%2B17-Zero%20External%20Deps-brightgreen.svg)](#quick-start)
[![Platforms](https://img.shields.io/badge/Platform-macOS%20Apple%20Silicon%20%7C%20Linux%20x86__64%2FARM64-lightgrey.svg)](#quick-start)

![Trit B-core Apple Silicon M4 E-Core vs P-Core Live Measured Proof](./docs/e_core_p_core_proof.svg)

---

## Why `Trit B-core`?

Every Apple Silicon Mac (M1 / M2 / M3 / M4) has two fundamentally different kinds of CPU cores — **Efficiency Cores (E-Cores)** and **Performance Cores (P-Cores)** — yet most apps dump every task into the same generic thread pool and hope the OS guesses right.

**`Trit B-core`** puts you back in direct control of your Mac's cores by splitting workloads into a **Lock-Free Dual-Rail Pipeline**:
- **E-Cores (`QOS_CLASS_UTILITY`)** act as a low-power **Guard & Filter Rail (`-1`)** — validating, rate-limiting, and veto-cutting bad/PII inputs *before* they ever wake a Performance Core.
- **Zone 0 Lock-Free Ring (`0`)** instantly bypasses unchanged steady-state inputs (**Zero-Skip**), saving CPU cycles and battery.
- **P-Cores (`QOS_CLASS_USER_INTERACTIVE` + native ARM64 `MAP_JIT`)** stay 100% dedicated to **clean, heavy compute (`+1`)**.

Under the hood, `Trit B-core` uses a compact **3-Phase Balanced-Ternary (`Pure Base-3`, `-1 / 0 / +1`)** engine (`0° Guard → 120° Core → 240° Public`) packed into standard bytes (`0..242`), keeping memory footprint at `~5 MB` RSS with **zero external dependencies** — and automatically adapts to `1:1` CPU-pinned dual rails on Linux x86_64/ARM64.

```text
  Incoming Batch (C-ABI / Python / Swift / C++)
         │
         ▼
┌──────────────────────────────────────────────────────────┐
│  -1 RAIL : 0° GUARD LANES (E-Cores / Pinned Guard CPUs)  │
│  • Input range & taint airlock (PII / Secret VETO cut)   │
│  • Rejects tainted items BEFORE they ever touch P-Cores  │
└───────────────────────────┬──────────────────────────────┘
                            │  Lock-Free SPSC Ring (RING_CAP=64)
                            ▼
┌──────────────────────────────────────────────────────────┐
│   0 GATE : ZONE 0 ZERO-SKIP & VETO GATE                  │
│  • Steady-state unchanged input -> instant ZERO-SKIP     │
│  • Tainted input -> hardware VETO (-1), 0 compute wasted │
└───────────────────────────┬──────────────────────────────┘
                            │  Clean 120°/240° Payload Only
                            ▼
┌──────────────────────────────────────────────────────────┐
│  +1 RAIL : 120°/240° ACTION LANES (P-Cores + ARM64 JIT)  │
│  • Native ARM64 MAP_JIT (Apple Silicon) / C++17 VM       │
│  • Pure Base-3 (.TiTF: 5 trits/byte, strictly 0..242)    │
└──────────────────────────────────────────────────────────┘
```

### Key Properties
- **Runs on standard binary CPUs today** — packs 5 balanced trits (`3⁵ = 243` states, bytes `0..242`) into standard bytes; zero special hardware required.
- **Auto-Lane Detection** — automatically scales lanes (`hw_threads / 2`, capped at `4` dual-rail pairs): `4E+4P` with native ARM64 JIT on Apple Silicon (M1/M2/M3/M4), or `1:1` `pthread_setaffinity_np` CPU pinning on Linux.
- **Zero External Dependencies** — pure C++17 + standard `pthreads` (`0` Homebrew/OpenSSL/Boost runtime dependencies).
- **Tiny Footprint** — `< 5 MB` Peak RSS; sample 3-phase `.TiTF` binary (`examples/sample_s77.TiTF`) is just **48 bytes**.
- **Clean C-ABI (`v1` & `v2`)** — drop into C, C++, Python (`ctypes`), Swift, Rust, or Go in minutes.

---

## Quick Start

### Build & Run Unit Tests + Benchmark

```bash
git clone https://github.com/aeascript-dotcom/trit-bcore.git
cd trit-bcore

# Build libtit_bcore (.dylib on macOS / .so on Linux), unit tests, and benchmark
make all

# Run the full unit test suite (26 assertions on Apple Silicon / 24 on Linux)
make test

# Run the reproducible C-ABI benchmark on the included 48-byte .TiTF binary
make bench

# Run the header-only Generic C++17 E-Core / P-Core demo (no .TiTF needed)
make cpp-demo

# Run the zero-dependency Python ctypes demo
make python-demo
```

---

## Measured C-ABI Benchmark (Apple M4 · `4E+4P` JIT · `examples/sample_s77.TiTF` `48 B`)

| Scenario | Batch Size | Wall Time | Latency / Item | Veto / ZSkip | Bit-Exact Parity |
| :--- | ---: | ---: | ---: | :--- | :---: |
| **S1 Heavy Compute** (`no-zskip`) | `1,000` | `1.89 ms` | `1.89 µs` | `0` / `0` | `1000/1000` |
| **S2 PII 80% Veto Cut** (`0° Guard`) | `2,000` | `0.78 ms` | `0.39 µs` | `1,600` veto | `2000/2000` |
| **S3 Steady 99% Stream** (`Zone 0 Skip`) | `2,000` | `0.56 ms` | `0.28 µs` | `1,960` zskip | `2000/2000` |
| **S4 Stress Burst** (`no-zskip`) | `10,000` | `15.23 ms` | `1.52 µs` | `0` / `0` | `10000/10000` |
| **Python `ctypes` Demo** (`20% PII`) | `1,000` | `0.55 ms` | `0.55 µs` | `200` veto | `1000/1000` |

*Measured with `make bench` & `make python-demo` on macOS Apple M4 (`Peak RSS = 5.12 MB`, `QoS = 4E/4P`, `0` third-party dynamic libraries via `otool -L`).*

---

## Use with Your Own C++17 Functions (Header-Only · No `.TiTF` Needed)

Drop [`include/trit_bcore_generic.hpp`](./include/trit_bcore_generic.hpp) into any macOS or Linux C++17 project to split your own workloads directly across **E-Cores (`Guard`)** and **P-Cores (`Action`)**:

```cpp
#include "trit_bcore_generic.hpp"

// -1 Rail: runs on Apple Silicon E-Cores (QOS_CLASS_UTILITY)
auto guard_fn = [](const Request& req) {
    return req.has_pii ? trit::GuardVerdict::Veto : trit::GuardVerdict::Pass;
};

// +1 Rail: runs on Apple Silicon P-Cores (QOS_CLASS_USER_INTERACTIVE)
auto action_fn = [](const Request& req) {
    return heavy_compute(req.value);
};

trit::GenericDualRail<Request, uint64_t> engine(guard_fn, action_fn);
auto results = engine.execute_batch(requests, /*enable_zero_skip=*/true);
```

See [`examples/cpp_generic_demo.cpp`](./examples/cpp_generic_demo.cpp) (`make cpp-demo`).

---

## C-ABI & Python Usage

Include [`include/tit_bcore_c_api.h`](./include/tit_bcore_c_api.h) and link `-ltit_bcore`:

```c
#include "tit_bcore_c_api.h"

TitBCoreHandle* h = tit_bcore_create_from_titf_file("examples/sample_s77.TiTF", 0, 77);
tit_bcore_exec_batch_3p_v2(
    h, flat_port_vals, flat_tainted,
    count, num_ports, /*port_base=*/1,
    /*enable_zero_skip=*/1, /*max_steps=*/100000,
    out_values, out_statuses, out_halted, out_counts);
tit_bcore_destroy(h);
```

See [`examples/python_bcore_demo.py`](./examples/python_bcore_demo.py) for a complete Python `ctypes` example.

---

## Architecture & Repository Layout

```text
trit-bcore/
├── include/
│   ├── trit_bcore_generic.hpp  # Header-only Generic E-Core/P-Core C++17 engine
│   ├── tit_bcore_c_api.h       # Public C-ABI (v1 / v2)
│   ├── tit_dual_rail_m4.hpp    # Trit B-core lock-free Dual-Rail engine
│   ├── tit_jit_arm64.hpp       # Native ARM64 MAP_JIT backend (Apple Silicon)
│   ├── tit_vm.hpp              # 3-Phase Balanced-Ternary VM (0°/120°/240°)
│   ├── tit_titf.hpp            # Pure Base-3 .TiTF binary container reader
│   └── ...                     # Core ISA & B333T guard headers
├── src/
│   └── tit_bcore_c_api.cpp     # C-ABI implementation
├── tests/
│   └── test_tit_dual_rail_m4.cpp
├── bench/
│   └── bench_bcore.cpp         # Reproducible C-ABI benchmark
├── examples/
│   ├── sample_s77.TiTF         # 48-byte 3-Phase Pure Base-3 sample binary
│   └── python_bcore_demo.py    # Zero-dep Python ctypes example
├── LICENSE                     # GNU AGPL-3.0-only
├── COMMERCIAL_LICENSE.md       # Commercial / Enterprise licensing terms
├── NOTICE                      # Copyright & attribution notice
└── TRADEMARKS.md               # Trademark reservation policy
```

---

## Dual-License Model

`Trit B-core` is **dual-licensed** by **ALAB / Eddy**:

| Use Case | License | Cost |
| :--- | :--- | :--- |
| **Open-Source Projects (AGPL-3.0 compatible)** | [GNU AGPL-3.0](./LICENSE) | **Free** |
| **Personal Learning & Academic Research** | [GNU AGPL-3.0](./LICENSE) | **Free** |
| **Closed-Source / Proprietary Embedding, Commercial SaaS, OEM** | [Commercial License](./COMMERCIAL_LICENSE.md) | **Paid License** |

- **Developers, students, and researchers:** free to use, test, and study under AGPL-3.0.
- **Companies building closed-source software or SaaS:** contact `aeascript@gmail.com` (see [COMMERCIAL_LICENSE.md](./COMMERCIAL_LICENSE.md)) for a Commercial License.
- **Trademarks:** `Trit B-core`, `Break Core`, `B333T`, and `ALAB` are reserved trademarks of **ALAB / Eddy**. See [TRADEMARKS.md](./TRADEMARKS.md).

---

*Copyright (c) 2026 ALAB / Eddy. All rights reserved.*
