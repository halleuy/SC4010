import glob
import json
import numpy as np
import matplotlib.pyplot as plt

# === Load all result files ===
attempt_files = sorted(glob.glob("attempt_*.json"))
success_files = sorted(glob.glob("successful_run_*.json"))

def load_attempt(fn):
    """Read a single attempt JSON and extract key fields."""
    with open(fn) as f:
        data = json.load(f)
    attack = data.get("attack", {})
    decaps = data.get("decaps", {})
    encaps = data.get("encaps", {})

    # True if shared_dec == shared_enc
    success = decaps.get("shared_dec") == encaps.get("shared_enc")

    return {
        "attempt": data.get("attempt"),
        "success": success,
        "attack_found": attack.get("s_recovered") is not None,
        "attack_tried": attack.get("tried"),
        "attack_time": attack.get("time_s"),
    }

# === Load all attempts ===
records = [load_attempt(f) for f in attempt_files]

# === Compute summary stats ===
total_attempts = len(records)
successes = [r for r in records if r["success"]]
attack_times = [r["attack_time"] for r in records if r["attack_time"] is not None]

print("=== Summary ===")
print(f"Total attempts: {total_attempts}")
print(f"Successful decaps (shared match): {len(successes)}")
print(f"Success rate: {len(successes)/total_attempts*100:.2f}%")

if attack_times:
    print(f"Avg attack time: {np.mean(attack_times):.2f}s")
    print(f"Median attack time: {np.median(attack_times):.2f}s")
    print(f"Min/Max attack time: {min(attack_times):.2f}s / {max(attack_times):.2f}s")

# === Show distribution of 'tried' values (if recorded) ===
tried_vals = [r["attack_tried"] for r in records if r["attack_tried"] is not None]
if tried_vals:
    print(f"Avg #tries: {np.mean(tried_vals):,.0f}")
    print(f"Median #tries: {np.median(tried_vals):,.0f}")
    print(f"Min/Max #tries: {min(tried_vals):,} / {max(tried_vals):,}")

# === Load successful runs ===
if success_files:
    print("\n=== Successful Runs (Summary) ===")
    for fn in success_files:
        with open(fn) as f:
            d = json.load(f)
        attempt = d.get("attempt")
        attack_time = d.get("attack", {}).get("time_s")
        msg_enc = d.get("encaps", {}).get("msg_enc")
        msg_dec = d.get("decaps", {}).get("msg_dec")
        print(f"Run {fn}: attempt={attempt}, msg_enc={msg_enc}, msg_dec={msg_dec}, attack_time={attack_time:.2f}s")

plt.hist(attack_times, bins=10)
plt.xlabel("Attack Time (s)")
plt.ylabel("Frequency")
plt.title("Distribution of Brute-force Attack Times")
plt.show()

plt.hist(tried_vals, bins=10)
plt.xlabel("Tries Before Success")
plt.ylabel("Frequency")
plt.title("Distribution of Brute-force Attempts")
plt.show()