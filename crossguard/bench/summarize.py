#!/usr/bin/env python3
"""Summarise results_<tool>.csv files (from run_experiment.sh) into results_summary.csv and charts.
Usage: python3 bench/summarize.py [dir]   (needs pandas and matplotlib; reads only real measured CSVs)"""
import sys, glob, os
import pandas as pd
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt
d = sys.argv[1] if len(sys.argv) > 1 else "."
frames = [pd.read_csv(f) for f in sorted(glob.glob(os.path.join(d, "results_*.csv")))]
if not frames: sys.exit("no results_*.csv found")
df = pd.concat(frames)
det = df[df.status == "detected"]
rows = []
for tool, g in df.groupby("tool"):
    x = det[det.tool == tool].latency_s
    rows.append({"tool": tool, "runs": len(g), "missed": int((g.status != "detected").sum()),
                 "median_s": x.median(), "mean_s": x.mean(), "std_s": x.std(), "min_s": x.min(), "max_s": x.max()})
s = pd.DataFrame(rows); s.to_csv(os.path.join(d, "results_summary.csv"), index=False); print(s.to_string(index=False))
fig, ax = plt.subplots(figsize=(6, 4))
tools = [t for t in s.tool]; ax.boxplot([det[det.tool == t].latency_s.values for t in tools]); ax.set_xticklabels(tools)
ax.set_ylabel("time to block (s)"); ax.set_title("SSH brute force: detection latency"); fig.tight_layout()
fig.savefig(os.path.join(d, "latency_boxplot.png"), dpi=200)
