"""Generate the PGFPlots power-trace and energy figure from the raw .dlog files.

Reads the twelve binary .dlog files in data/ through scripts/analyse_energy_logs.py
(Python standard library only), prints the single-run uncertainty components, and
writes the LaTeX figure source (default: analysis/fig_power_traces.tex).
"""

from __future__ import annotations

import argparse
import math
import statistics
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import analyse_energy_logs as ael  # noqa: E402


def compute_uncertainty_budget() -> tuple[list[dict], dict[str, dict]]:
    """Compute per-configuration capture-level uncertainty components from raw .dlog files."""
    notes = ael.read_notes()
    rows = [ael.analyse(n, notes[n]) for n in ael.ORDER]
    rows = [ael.with_idle(r, rows) for r in rows]

    pre_shift_idles = [
        r["tail_mean_power_W"]
        for r in rows
        if r["tail_mean_power_W"] is not None and r["tail_mean_power_W"] < 0.625
    ]
    idle_sd_W = statistics.stdev(pre_shift_idles)

    details: dict[str, dict] = {}
    for name, r in zip(ael.ORDER, rows):
        path = ael.DATA / f"{name}.dlog"
        root_xml, pairs, _ = ael.decode(path)
        dt = float(root_xml.findtext("frame/tint"))
        pwr = [v * i for v, i in pairs]
        t_end = r["integrated_duration_s"]
        dp = r["power_mean_W"] - r["idle_power_W"]

        n_act = min(len(pwr), int(t_end / dt))
        seg_len = n_act // 10
        seg_means = [math.fsum(pwr[k * seg_len:(k + 1) * seg_len]) / seg_len for k in range(10)]
        seg_se_W = statistics.stdev(seg_means) / math.sqrt(10)
        rel_seg_se = seg_se_W / dp

        rel_idle = idle_sd_W / dp

        e_nom = r["incremental_energy_per_iteration_mJ"]
        rel_win = 0.0
        if r["completion_captured"]:
            coverage = len(pwr) * dt
            run = min(r["note_active_duration_s"], coverage)
            active = statistics.median(ael.block_means(pwr, dt, ael.LEVEL_BLOCK_S, 1.0, run - 2.0)[0])
            tail_lvl = statistics.median(ael.block_means(pwr, dt, ael.LEVEL_BLOCK_S, coverage - ael.TAIL_LEVEL_S)[0])
            fine, width = ael.block_means(pwr, dt, ael.EDGE_BLOCK_S)
            start_k = int(max(0.0, run - ael.SEARCH_BEFORE_NOTE_S) / width)
            alts = []
            for frac in (0.3, 0.5, 0.7):
                thr = tail_lvl + frac * (active - tail_lvl)
                for hold_s in (0.25, 0.5, 1.0):
                    hold = max(1, round(hold_s / width))
                    edge_alt = None
                    for k in range(start_k, len(fine) - hold + 1):
                        if fine[k] < thr and math.fsum(fine[k:k + hold]) / hold < thr:
                            edge_alt = k * width
                            break
                    if edge_alt is None:
                        continue
                    for settle_s in (0.1, 0.25, 0.5):
                        if coverage - edge_alt - settle_s < ael.MIN_TAIL_S:
                            continue
                        first = int((edge_alt + settle_s) / dt)
                        idle_alt = math.fsum(pwr[first:]) / (len(pwr) - first)
                        full = min(int(edge_alt / dt), len(pwr))
                        e_win_alt = math.fsum(pwr[:full]) * dt + (edge_alt - full * dt) * pwr[min(full, len(pwr) - 1)]
                        e_inc_alt = 1000.0 * (e_win_alt - idle_alt * edge_alt) / r["ntest_reported"]
                        alts.append(abs(e_inc_alt - e_nom) / e_nom)
            if alts:
                rel_win = max(alts)

        rel_total = math.sqrt(rel_win ** 2 + rel_seg_se ** 2 + rel_idle ** 2)
        details[name] = {
            "parameter": r["parameter"],
            "dP_W": dp,
            "idle_sd_W": idle_sd_W,
            "rel_win_pct": rel_win * 100.0,
            "rel_seg_se_pct": rel_seg_se * 100.0,
            "rel_idle_pct": rel_idle * 100.0,
            "rel_total_pct": rel_total * 100.0,
            "e_iter_mJ": e_nom,
            "open_run": not r["completion_captured"],
        }
    return rows, details


def downsample_trace(name: str, bin_s: float = 0.5) -> list[tuple[float, float]]:
    """Bin-average power trace across full capture, preserving the final tail bin."""
    path = ael.DATA / f"{name}.dlog"
    root_xml, pairs, _ = ael.decode(path)
    dt = float(root_xml.findtext("frame/tint"))
    pwr = [v * i for v, i in pairs]
    step = max(1, int(round(bin_s / dt)))
    pts = []
    for k in range(0, len(pwr), step):
        chunk = pwr[k:k + step]
        if len(chunk) < max(5, step // 4):
            break
        t_mid = (k + 0.5 * len(chunk)) * dt
        pts.append((t_mid, math.fsum(chunk) / len(chunk)))
    return pts


def format_coords(pts: list[tuple[float, float]]) -> str:
    return " ".join(f"({t:.2f},{p:.3f})" for t, p in pts)


def write_figure(rows: list[dict], details: dict[str, dict], out: Path) -> Path:
    # Panel (a): representative traces including SHA2-256s (4.34 s clean post-shift idle tail at 0.634 W)
    # and SHAKE-128s (showing both +0.027 W idle shift and +0.03-0.04 W higher Keccak compute increment + 0.640 W tail!)
    tr_kem = downsample_trace("kyber768", bin_s=0.5)
    tr_dsa = downsample_trace("dilithium3", bin_s=0.5)
    tr_sha2 = downsample_trace("sha2-128s", bin_s=0.75)
    tr_shake = downsample_trace("shake-128s", bin_s=0.5)

    # Panel (b): separate completed runs (with symmetric capture-level error bars) from
    # truncated 30 s lower bounds (K512†, D44†) marked without misleading symmetric error bars.
    short_keys = ["K512", "K768", "K1024", "D44", "D65", "D87", "S2-128", "S2-192", "S2-256", "SK-128", "SK-192", "SK-256"]
    comp_coords = []
    bound_coords = []
    for key, name in zip(short_keys, ael.ORDER):
        d = details[name]
        val = d["e_iter_mJ"]
        if d["open_run"]:
            bound_coords.append(f"({key},{val:.4g})")
        else:
            err = val * (d["rel_total_pct"] / 100.0)
            comp_coords.append(f"({key},{val:.4g}) +- (0,{err:.3g})")

    comp_str = " ".join(comp_coords)
    bound_str = " ".join(bound_coords)

    tex = rf"""\begin{{figure*}}[t]
\centering
\begin{{tikzpicture}}
\begin{{axis}}[
    name=panelA,
    width=0.435\textwidth,
    height=4.05cm,
    xlabel={{Recording time (s)}},
    ylabel={{Board-input power (W)}},
    xmin=0, xmax=87,
    ymin=0.565, ymax=0.815,
    xtick={{0,15,30,45,60,75}},
    ytick={{0.60,0.65,0.70,0.75,0.80}},
    ymajorgrids=true,
    xmajorgrids=true,
    grid style={{dashed, gray!30}},
    tick label style={{font=\scriptsize}},
    label style={{font=\scriptsize}},
    title={{(a) Representative Keysight N6705C board-input traces}},
    title style={{font=\scriptsize\bfseries, yshift=-3pt}},
    legend style={{font=\fontsize{{6.2pt}}{{7.2pt}}\selectfont, at={{(axis cs:47.2,0.573)}}, anchor=south west, draw=gray!40, fill=white, fill opacity=0.95, cells={{anchor=west}}, row sep=-1pt, inner sep=1.2pt}},
    legend image post style={{xscale=0.55}},
]
\addplot[PQCBlue, line width=0.75pt, mark=none] coordinates {{{format_coords(tr_kem)}}};
\addlegendentry{{K768 (27.0\,s)}}
\addplot[PQCGreen, line width=0.75pt, densely dashed, mark=none] coordinates {{{format_coords(tr_dsa)}}};
\addlegendentry{{D65 (24.9\,s)}}
\addplot[PQCOrange, line width=0.75pt, mark=none] coordinates {{{format_coords(tr_sha2)}}};
\addlegendentry{{S2-128 (38.2\,s)}}
\addplot[PQCPurple, line width=0.75pt, mark=none] coordinates {{{format_coords(tr_shake)}}};
\addlegendentry{{SK-128 (83.6\,s)}}
\draw[PQCGray, dotted, thick] (axis cs:0,0.610) -- (axis cs:43,0.610);
\draw[PQCPurple!80, dotted, thick] (axis cs:79,0.640) -- (axis cs:86,0.640);
\node[font=\fontsize{{6.2pt}}{{7.2pt}}\selectfont, text=PQCGray, fill=white, inner sep=0.5pt, anchor=north west] at (axis cs:0.8,0.601) {{Idle ($\approx$0.61\,W)}};
\node[font=\fontsize{{6.2pt}}{{7.2pt}}\selectfont, text=PQCPurple!85!black, fill=white, inner sep=0.8pt, anchor=east] (pshift) at (axis cs:77.5,0.728) {{Post-shift tail ($\approx$0.64\,W)}};
\draw[-{{Latex[length=3.5pt]}}, PQCPurple!85!black, thin] (pshift.east) -- (axis cs:84.2,0.644);
\end{{axis}}
\begin{{axis}}[
    name=panelB,
    at={{($(panelA.east)+(1.40cm,0)$)}},
    anchor=west,
    ybar,
    ymode=log,
    log origin=infty,
    bar shift=0pt,
    area legend,
    width=0.435\textwidth,
    height=4.05cm,
    bar width=5.5pt,
    ylabel={{Energy / iter. (mJ, log)}},
    symbolic x coords={{K512,K768,K1024,D44,D65,D87,S2-128,S2-192,S2-256,SK-128,SK-192,SK-256}},
    xticklabels={{K512$^{{\dagger}}$,K768,K1024,D44$^{{\dagger}}$,D65,D87,S2-128,S2-192,S2-256,SK-128,SK-192,SK-256}},
    xtick={{K512,K768,K1024,D44,D65,D87,S2-128,S2-192,S2-256,SK-128,SK-192,SK-256}},
    enlarge x limits=0.07,
    xtick pos=bottom,
    ymin=0.1, ymax=15000,
    ytick={{0.1,1,10,100,1000,10000}},
    ymajorgrids=true,
    grid style={{dashed, gray!30}},
    xticklabel style={{rotate=42, anchor=east, font=\fontsize{{6.2pt}}{{7.2pt}}\selectfont}},
    tick label style={{font=\scriptsize}},
    label style={{font=\scriptsize}},
    legend style={{font=\fontsize{{6.2pt}}{{7.2pt}}\selectfont, at={{(0.02,0.97)}}, anchor=north west, draw=gray!40, fill=white, fill opacity=0.95, cells={{anchor=west}}, row sep=-1pt}},
    title={{(b) Active energy per iteration above idle}},
    title style={{font=\scriptsize\bfseries, yshift=-3pt}},
]
\addplot+[
    fill=PQCTeal!78,
    draw=PQCTeal!95!black,
    error bars/.cd,
    y dir=both,
    y explicit,
    error bar style={{line width=0.5pt, black}},
    error mark options={{mark size=1.2pt, line width=0.5pt}}
] coordinates {{{comp_str}}};
\addlegendentry{{Completed ($\pm$3.1--4.8\%)}}
\addplot+[
    fill=PQCOrange!55,
    draw=PQCOrange!90!black,
    densely dashed
] coordinates {{{bound_str}}};
\addlegendentry{{30\,s bound ($\ge$)}}
\end{{axis}}
\end{{tikzpicture}}
\caption{{Measured Keysight N6705C board-input power traces and active energy on Lichee RV Nano W (K~=~ML-KEM, D~=~ML-DSA, S2~=~SLH-DSA-SHA2, SK~=~SLH-DSA-SHAKE). (a)~Binned 0.5--0.75~s power traces showing falling-edge times, pre-shift idle ($\approx$0.61~W), and the post-shift 0.64~W tail of SK-128. (b)~Net active energy per iteration above idle with 3.1--4.8\% single-run error bars ($^{{\dagger}}$30~s lower bounds).}}
\label{{fig:power_traces}}
\end{{figure*}}
"""
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(tex, encoding="utf-8")
    return out


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate the PGFPlots power-trace figure.")
    parser.add_argument(
        "--output",
        type=Path,
        default=ROOT / "analysis/fig_power_traces.tex",
        help="Path to write the generated LaTeX figure (default: analysis/fig_power_traces.tex).",
    )
    args = parser.parse_args()
    rows, details = compute_uncertainty_budget()
    out = write_figure(rows, details, args.output)
    try:
        shown = out.relative_to(ROOT)
    except ValueError:
        shown = out
    print(f"Wrote {shown}")
    for name in ael.ORDER:
        d = details[name]
        print(
            f"  {d['parameter']:18s}: e={d['e_iter_mJ']:8.3f} mJ | "
            f"win={d['rel_win_pct']:4.2f}% segSE={d['rel_seg_se_pct']:4.2f}% "
            f"idle={d['rel_idle_pct']:4.2f}% -> quad={d['rel_total_pct']:4.2f}%"
        )


if __name__ == "__main__":
    main()
