"""Deterministic reconciliation of Table IX (table_cycles.tex) and Table XI
(table_admission.tex) from pinned pqm4 Cortex-M4 cycle counts (commit b1a9fd1),
Keysight N6705C trace durations, and RV64 stress-test CPU times.

Source of pqm4 clean counts:
  https://github.com/mupq/pqm4/blob/b1a9fd1ffcbb9dfd683083f2062725528ed907b1/benchmarks.md
Standard library only.
"""

from __future__ import annotations

import json
import math
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import analyse_energy_logs as ael  # noqa: E402

# Verbatim mean cycle counts (keygen, encaps/sign, decaps/verify) from pqm4 clean at b1a9fd1
PQM4_CLEAN: dict[str, tuple[int, int, int]] = {
    "kyber512":   (595_793, 700_605, 888_653),
    "kyber768":   (988_722, 1_138_225, 1_387_984),
    "kyber1024":  (1_536_343, 1_708_071, 2_020_327),
    "dilithium2": (1_874_405, 7_925_955, 2_063_096),
    "dilithium3": (3_205_533, 12_359_056, 3_377_305),
    "dilithium5": (5_341_863, 15_579_513, 5_610_203),
    "sha2-128s":  (1_007_731_522, 7_657_558_168, 7_471_794),
    "sha2-192s":  (1_509_654_951, 15_452_089_990, 13_494_855),
    "sha2-256s":  (1_001_040_810, 14_326_202_444, 19_637_153),
    "shake-128s": (3_231_401_965, 24_553_696_412, 24_366_771),
    "shake-192s": (4_793_551_013, 43_114_327_277, 35_026_412),
    "shake-256s": (3_201_898_694, 38_175_697_620, 52_912_174),
}

# Stress-test client user+sys CPU times (ms) from Table VII (tables/table12.tex)
STRESS_CPU_MS: dict[str, float] = {
    "kyber512":   1.83 + 0.74,
    "kyber768":   2.29 + 0.77,
    "kyber1024":  2.87 + 0.98,
    "dilithium2": 7.22 + 0.90,
    "dilithium3": 11.50 + 1.13,
    "dilithium5": 14.00 + 1.36,
    "sha2-128s":  11416.68 + 9.92,
    "sha2-192s":  26123.06 + 31.03,
    "sha2-256s":  24835.22 + 32.71,
    "shake-128s": 24937.65 + 21.49,
    "shake-192s": 43346.48 + 38.70,
    "shake-256s": 37764.38 + 34.10,
}

# Standardized FIPS 203/204/205 byte lengths
KEM_PK = {"kyber512": 800, "kyber768": 1184, "kyber1024": 1568}
KEM_CT = {"kyber512": 768, "kyber768": 1088, "kyber1024": 1568}
DSA_SIG = {"dilithium2": 2420, "dilithium3": 3309, "dilithium5": 4627}
SLH_SIG = {"128s": 7856, "192s": 16224, "256s": 29792}


def main() -> None:
    notes = ael.read_notes()
    rows = [ael.analyse(n, notes[n]) for n in ael.ORDER]
    rows = [ael.with_idle(r, rows) for r in rows]
    by_name = dict(zip(ael.ORDER, rows))

    print("=== TABLE IX (table_cycles.tex) VERIFICATION ===")
    for name in ael.ORDER:
        r = by_name[name]
        k, op2, op3 = PQM4_CLEAN[name]
        m4_tot = k + op2 + op3
        rv_iter_ms = 1000.0 * r["integrated_duration_s"] / r["ntest_reported"]
        rv_mcyc = rv_iter_ms  # at 1.0 GHz, 1 ms = 1 M cycles
        m4_mcyc = m4_tot / 1e6
        ratio = rv_mcyc / m4_mcyc
        # Stress client runs decapsulation (op3) for ML-KEM, signing (op2) for ML-DSA/SLH-DSA
        share = (op3 / m4_tot) if name.startswith("kyber") else (op2 / m4_tot)
        pred_ms = rv_iter_ms * share
        excess_ms = STRESS_CPU_MS[name] - pred_ms
        rel_diff_pct = (excess_ms / pred_ms) * 100.0
        print(
            f"  {r['parameter']:18s}: RV64={rv_mcyc:8.2f}M  M4={m4_mcyc:8.2f}M  "
            f"ratio={ratio:.4f} ({ratio:.2f})  share={share:.4f}  "
            f"pred={pred_ms:8.2f}ms  excess={excess_ms:7.2f}ms ({rel_diff_pct:5.2f}%)"
        )

    print("\n=== TABLE XI (table_admission.tex) VERIFICATION ===")
    pairs = [("L1/2", "kyber512", "dilithium2"), ("L3", "kyber768", "dilithium3"), ("L5", "kyber1024", "dilithium5")]
    for lvl, kname, dname in pairs:
        kr, dr = by_name[kname], by_name[dname]
        kk, ke, kd = PQM4_CLEAN[kname]
        dk, ds, dv = PQM4_CLEAN[dname]
        # Device side of 3-flight handshake: ML-KEM (keygen + decaps) + ML-DSA (sign + verify)
        k_share = (kk + kd) / (kk + ke + kd)
        d_share = (ds + dv) / (dk + ds + dv)
        k_cpu = (1000.0 * kr["integrated_duration_s"] / kr["ntest_reported"]) * k_share
        d_cpu = (1000.0 * dr["integrated_duration_s"] / dr["ntest_reported"]) * d_share
        k_eng = kr["incremental_energy_per_iteration_mJ"] * k_share
        d_eng = dr["incremental_energy_per_iteration_mJ"] * d_share
        tot_cpu = k_cpu + d_cpu
        tot_eng = k_eng + d_eng
        dsa_pct = (d_eng / tot_eng) * 100.0
        f1 = KEM_PK[kname] + DSA_SIG[dname] + 8
        f2 = KEM_CT[kname] + DSA_SIG[dname]
        f3 = 28
        wire = f1 + f2 + f3
        fr = math.ceil(f1 / 127) + math.ceil(f2 / 127) + math.ceil(f3 / 127)
        air_framed = fr * 127 * 8 / 250_000.0
        air_piggy = (fr - 1) * 127 * 8 / 250_000.0
        r_cpu = 1000.0 / tot_cpu
        print(
            f"  Session {lvl:4s}: CPU={tot_cpu:5.2f}ms  E={tot_eng:4.2f}mJ (DSA={dsa_pct:.1f}%)  "
            f"Wire={wire/1000:.2f}kB  Fr={fr}  Air_fr={air_framed:.3f}s (piggy={air_piggy:.3f}s)  r_CPU={r_cpu:.1f}/s"
        )

    # Gateway ML-DSA-65 signing
    dr3 = by_name["dilithium3"]
    dp3 = dr3["power_mean_W"] - dr3["idle_power_W"]
    dk, ds, dv = PQM4_CLEAN["dilithium3"]
    sign_pred = (1000.0 * dr3["integrated_duration_s"] / dr3["ntest_reported"]) * (ds / (dk + ds + dv))
    sign_meas = STRESS_CPU_MS["dilithium3"]
    fr_sig = math.ceil(DSA_SIG["dilithium3"] / 127)
    print(
        f"  GW sign L3  : CPU={sign_pred:.2f}--{sign_meas:.2f}ms  "
        f"E={sign_pred*dp3:.2f}--{sign_meas*dp3:.2f}mJ  Wire={DSA_SIG['dilithium3']/1000:.2f}kB  "
        f"Fr={fr_sig}  Air_fr={fr_sig*127*8/250_000:.3f}s  r_CPU={1000/sign_meas:.1f}--{1000/sign_pred:.1f}/s"
    )

    # SLH-DSA verification shares (showing why <0.2% is not extrapolated)
    print("\n=== SLH-DSA VERIFY SHARE CHECK (PQm4) ===")
    for name in [n for n in ael.ORDER if n.startswith(("sha2-", "shake-"))]:
        k, s, v = PQM4_CLEAN[name]
        v_pct = 100.0 * v / (k + s + v)
        print(f"  {by_name[name]['parameter']:18s}: verify share = {v_pct:.3f}%")


if __name__ == "__main__":
    main()
