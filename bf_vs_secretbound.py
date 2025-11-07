import time
import csv
import numpy as np
import matplotlib.pyplot as plt
from math import floor
import json
import os

try:
    from toy_kyber import keygen, brute_force_recover_secret
except Exception as e:
    print("Could not import from toy_kyber_with_attack_run.py — make sure the file is in the same folder.")
    raise

def measure_bf_time(params, secret_bound, trials=3):
    """Run brute-force recovery trials for a given secret_bound and return average time and std."""
    times = []
    tried_counts = []
    for t in range(trials):
        # generate fresh pk/sk
        p = dict(params)
        p["secret_bound"] = secret_bound
        pk, sk = keygen(p)
        t0 = time.time()
        res = brute_force_recover_secret(pk, p, secret_bound=secret_bound)
        t1 = time.time()
        times.append(res["time"] if res and "time" in res else (t1 - t0))
        tried_counts.append(res.get("tried", res.get("candidates", None)))
    return {
        "secret_bound": secret_bound,
        "trials": trials,
        "mean_time_s": float(np.mean(times)),
        "std_time_s": float(np.std(times)),
        "mean_tries": int(np.mean([x for x in tried_counts if x is not None])),
        "std_tries": int(np.std([x for x in tried_counts if x is not None]))
    }

def sweep_secret_bounds(params, secret_bounds, trials=3, out_csv="bf_vs_secretbound.csv"):
    rows = []
    for sb in secret_bounds:
        print(f"Measuring secret_bound={sb} ...")
        row = measure_bf_time(params, sb, trials=trials)
        rows.append(row)
        print(f"  mean_time={row['mean_time_s']:.3f}s ± {row['std_time_s']:.3f}s, mean_tries={row['mean_tries']}")
    # write CSV
    keys = ["secret_bound","trials","mean_time_s","std_time_s","mean_tries","std_tries"]
    with open(out_csv, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=keys)
        writer.writeheader()
        for r in rows:
            writer.writerow({k: r[k] for k in keys})
    print("Saved CSV to", out_csv)
    return rows

def plot_results(rows, out_png="bf_vs_secretbound.png", logy=True):
    sbs = [r["secret_bound"] for r in rows]
    means = [r["mean_time_s"] for r in rows]
    stds = [r["std_time_s"] for r in rows]

    plt.figure(figsize=(7,4))
    if logy:
        plt.yscale("log")
    plt.errorbar(sbs, means, yerr=stds, marker='o', capsize=5)
    plt.xlabel("secret_bound (S)")
    plt.ylabel("Brute-force time (s) [log scale]" if logy else "Brute-force time (s)")
    plt.title("Brute-force recovery time vs secret_bound (averaged)")
    plt.grid(True, which="both", ls="--", alpha=0.6)
    plt.tight_layout()
    plt.savefig(out_png)
    print("Saved plot to", out_png)
    plt.show()

if __name__ == "__main__":
    # === Configuration ===
    params = {"q": 12289, "n": 6, "secret_bound": 3, "error_bound": 1}  # baseline params (n fixed)
    secret_bounds = [1, 2, 3, 4, 5]     # vary these
    trials_per_setting = 4              # average across runs
    out_csv = "bf_vs_secretbound.csv"
    out_png = "bf_vs_secretbound.png"

    rows = sweep_secret_bounds(params, secret_bounds, trials=trials_per_setting, out_csv=out_csv)
    plot_results(rows, out_png=out_png, logy=True)
