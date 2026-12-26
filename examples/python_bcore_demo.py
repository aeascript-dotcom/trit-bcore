#!/usr/bin/env python3
"""
TiT B-core Python ctypes Demo (Zero External Dependencies)
Copyright (c) 2026 ALAB / Eddy. Dual-Licensed: AGPL-3.0 OR Commercial.
"""

import ctypes
import platform
import time
from pathlib import Path


class TitBCoreStatsC(ctypes.Structure):
    _fields_ = [
        ("e_core_guard_runs", ctypes.c_uint64),
        ("p_core_action_runs", ctypes.c_uint64),
        ("zone0_veto_cuts", ctypes.c_uint64),
        ("zone0_zero_skips", ctypes.c_uint64),
        ("e_cores_qos_ok", ctypes.c_uint32),
        ("p_cores_qos_ok", ctypes.c_uint32),
    ]


def load_library() -> ctypes.CDLL:
    root = Path(__file__).resolve().parent.parent
    ext = "dylib" if platform.system() == "Darwin" else "so"
    lib_path = root / "bin" / f"libtit_bcore.{ext}"
    if not lib_path.exists():
        raise FileNotFoundError(f"Library not found: {lib_path} (run `make lib` first)")

    lib = ctypes.CDLL(str(lib_path))
    lib.tit_bcore_create_from_titf_file.argtypes = [
        ctypes.c_char_p, ctypes.c_uint8, ctypes.c_uint8
    ]
    lib.tit_bcore_create_from_titf_file.restype = ctypes.c_void_p

    lib.tit_bcore_destroy.argtypes = [ctypes.c_void_p]
    lib.tit_bcore_destroy.restype = None

    lib.tit_bcore_exec_batch_3p_v2.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_int32),
        ctypes.POINTER(ctypes.c_uint8),
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_uint8,
        ctypes.c_uint8,
        ctypes.c_uint64,
        ctypes.POINTER(ctypes.c_int32),
        ctypes.POINTER(ctypes.c_int8),
        ctypes.POINTER(ctypes.c_uint8),
        ctypes.POINTER(ctypes.c_uint32),
    ]
    lib.tit_bcore_exec_batch_3p_v2.restype = ctypes.c_int32

    lib.tit_bcore_get_stats.argtypes = [ctypes.c_void_p, ctypes.POINTER(TitBCoreStatsC)]
    lib.tit_bcore_get_stats.restype = ctypes.c_int32
    return lib


def main() -> None:
    lib = load_library()
    root = Path(__file__).resolve().parent.parent
    titf_path = root / "examples" / "sample_s77.TiTF"

    handle = lib.tit_bcore_create_from_titf_file(str(titf_path).encode("utf-8"), 0, 77)
    if not handle:
        raise RuntimeError(f"Failed to create TiT B-core handle from {titf_path}")

    try:
        n = 1000
        vals = (ctypes.c_int32 * (n * 2))()
        taints = (ctypes.c_uint8 * (n * 2))()
        for i in range(n):
            vals[i * 2] = 200 + (i % 500)
            vals[i * 2 + 1] = 100
            # Mark every 5th item as PII-tainted -> veto-cut at 0° Guard
            taints[i * 2] = 1 if (i % 5 == 0) else 0
            taints[i * 2 + 1] = 0

        out_vals = (ctypes.c_int32 * n)()
        out_stat = (ctypes.c_int8 * n)()
        out_halt = (ctypes.c_uint8 * n)()
        out_cnt = (ctypes.c_uint32 * n)()

        t0 = time.perf_counter()
        rc = lib.tit_bcore_exec_batch_3p_v2(
            handle, vals, taints, n, 2, 1, 0, 100000,
            out_vals, out_stat, out_halt, out_cnt,
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        assert rc == 0, f"Execution failed with rc={rc}"

        vetoes = sum(1 for i in range(n) if out_stat[i] == -1)
        ok_runs = sum(1 for i in range(n) if out_stat[i] == 1)

        stats = TitBCoreStatsC()
        lib.tit_bcore_get_stats(handle, ctypes.byref(stats))

        print(f"TiT B-core Python ctypes Demo — {n} items in {elapsed_ms:.2f} ms")
        print(f"  OK (+1 Action): {ok_runs} | VETO (-1 Guard): {vetoes}")
        print(f"  Sample clean item[1]: input=({vals[2]}, {vals[3]}) -> output={out_vals[1]} (status={out_stat[1]})")
        print(f"  Sample PII   item[0]: tainted=1 -> output={out_vals[0]} (status={out_stat[0]}, VETO)")
        print(f"  Engine Stats: E-Guard={stats.e_core_guard_runs}, P-Action={stats.p_core_action_runs}, VetoCuts={stats.zone0_veto_cuts}")
    finally:
        lib.tit_bcore_destroy(handle)


if __name__ == "__main__":
    main()
