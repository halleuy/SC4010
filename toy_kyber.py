#!/usr/bin/env python3
from __future__ import annotations
import numpy as np
import hashlib
import itertools
import time
import argparse
import sys

# ---- Parameters (toy values) ---- #
DEFAULT_PARAMS = {
    "q": 12289,          # modulus
    "n": 8,              # vector dimension
    "secret_bound": 3,   # secrets in [-bound, bound]
    "error_bound": 2,    # errors in [-error_bound, error_bound]
}

# ---- Helpers ---- #
def fresh_rng():
    """Return a fresh numpy RNG seeded from OS entropy each call."""
    return np.random.default_rng()

def mod_q(x, q):
    return np.mod(x, q)

def arr_to_str(a):
    return "[" + ", ".join(str(int(x)) for x in a) + "]"

# Simple mapping between byte <-> field element (interval mapping)
def encode_nibble_to_field(nibble, q):
    return int((nibble % 16) * q // 16)

def decode_field_to_nibble(value, q):
    v = int(value % q)
    est = int(round(v * 16.0 / q)) % 16
    return est

def hash_shared(msg_byte, u: np.ndarray, v):
    return hashlib.sha256(bytes([msg_byte]) + u.tobytes() + int(v).to_bytes(4, "little")).hexdigest()

# ---- Sampling helpers ---- #
def sample_matrix(n, q, rng):
    return rng.integers(0, q, size=(n, n))

def sample_small_vector(n, bound, rng):
    return rng.integers(-bound, bound+1, size=n)

# ---- KeyGen / Encaps / Decaps ---- #
def keygen(params=DEFAULT_PARAMS):
    q = params["q"]; n = params["n"]; sb = params["secret_bound"]; eb = params["error_bound"]
    rng = fresh_rng()
    A = sample_matrix(n, q, rng)
    s = sample_small_vector(n, sb, rng)
    e = sample_small_vector(n, eb, rng)
    b = mod_q(A.dot(s) + e, q)
    pk = {"A": A, "b": b, "params": params}
    sk = {"s": s, "A": A, "params": params}
    return pk, sk

def encapsulate(pk, params=DEFAULT_PARAMS):
    q = params["q"]; n = params["n"]; sb = params["secret_bound"]; eb = params["error_bound"]
    rng = fresh_rng()
    A = pk["A"]; b = pk["b"]
    r = sample_small_vector(n, sb, rng)
    e1 = sample_small_vector(n, eb, rng)
    encoded_msg = int(rng.integers(0, 16))  # choose a random byte to encode as shared source
    encoded_field = encode_nibble_to_field(encoded_msg, q)
    e2 = int(rng.integers(-eb, eb+1))
    u = mod_q(A.dot(r) + e1, q)
    v = int(mod_q(b.dot(r) + e2 + encoded_field, q))
    shared = hash_shared(encoded_msg, u, v)
    ct = {"u": u, "v": v}
    return ct, shared, encoded_msg, r

def decapsulate(ct, sk, params=DEFAULT_PARAMS):
    q = params["q"]
    u = ct["u"]; v = int(ct["v"])
    s = np.array(sk["s"], dtype=int)
    inner = int(mod_q(s.dot(u), q))  # s^T * u mod q (approx s^T*(A*r) + small)
    recovered_field = int(mod_q(v - inner, q))
    msg_byte = decode_field_to_nibble(recovered_field, q)
    shared = hash_shared(msg_byte, u, v)
    return shared, msg_byte, recovered_field

# ---- Brute-force secret recovery (toy) ---- #
def brute_force_recover_secret(pk, params=DEFAULT_PARAMS, secret_bound=None):
    if secret_bound is None:
        secret_bound = params["secret_bound"]
    q = params["q"]; n = params["n"]; max_e = params["error_bound"]
    A = pk["A"]; b = pk["b"]
    values = list(range(-secret_bound, secret_bound+1))
    start = time.time()
    tried = 0
    for cand in itertools.product(values, repeat=n):
        tried += 1
        s_c = np.array(cand, dtype=int)
        lhs = mod_q(A.dot(s_c), q)
        # compute centered difference
        diff = np.mod(b - lhs + q//2, q) - q//2
        if np.all(np.abs(diff) <= max_e):
            return {"s": s_c, "tried": tried, "time": time.time()-start, "diff": diff}
    return {"s": None, "tried": tried, "time": time.time()-start}

if __name__ == "__main__":
    import time, json, os

    max_attempts = 100           # maximum attempts before giving up
    use_attack = True            # set True to run brute-force attack each attempt
    attempt = 0
    success = False

    while attempt < max_attempts:
        attempt += 1
        print(f"\n=== Attempt {attempt} ===")

        # --- KeyGen (fresh each attempt) --- #
        pk, sk = keygen()    # pk: {"A","b","params"}, sk: {"s","A","params"}
        params = pk["params"]
        q = params["q"]

        # Print KeyGen values
        print("\n[KeyGen]")
        print("A (first rows):")
        for row in pk["A"][:min(6, pk["A"].shape[0])]:
            print(" ", list(map(int, row)))
        print("b:", list(map(int, pk["b"])))
        print("s (secret):", list(map(int, sk["s"])))

        # --- Encapsulate ---
        ct, shared_enc, msg_enc, r = encapsulate(pk, params)
        print("\n[Encapsulate]")
        print("u (cipher component, first entries):", list(map(int, ct["u"])))
        print("v:", int(ct["v"]))
        print("ephemeral r:", list(map(int, r)))
        print("encoded message (sent):", int(msg_enc))
        print("shared (enc, hex[:64]):", shared_enc[:64], "...")

        # --- Attack or direct decapsulation ---
        attack_info = None
        if use_attack:
            print("\n[Attack] Running brute-force recovery...")
            t0 = time.time()
            attack_res = brute_force_recover_secret(pk, params)
            t_elapsed = time.time() - t0
            if attack_res["s"] is not None:
                print("[Attack] recovered s:", list(map(int, attack_res["s"])))
                print("[Attack] tried:", attack_res.get("tried", attack_res.get("candidates", "N/A")))
                print("[Attack] time(s):", t_elapsed)
                attack_info = {
                    "s_recovered": list(map(int, attack_res["s"])),
                    "tried": attack_res.get("tried", attack_res.get("candidates", None)),
                    "time_s": t_elapsed
                }
                sk_for_decaps = {"s": attack_res["s"], "A": pk["A"], "params": params}
            else:
                print("[Attack] no candidate recovered this run. tried:", attack_res.get("tried", attack_res.get("candidates", None)))
                attack_info = {
                    "s_recovered": None,
                    "tried": attack_res.get("tried", attack_res.get("candidates", None)),
                    "time_s": t_elapsed
                }
                # skip decapsulation with recovered s; decaps with true sk below if desired
                sk_for_decaps = sk
        else:
            sk_for_decaps = sk

        # --- Decapsulate with chosen secret (true or recovered) ---
        try:
            shared_dec, msg_dec, recovered_field = decapsulate(ct, sk_for_decaps, params)
        except Exception as e:
            print("[Decapsulate] error:", e)
            shared_dec, msg_dec, recovered_field = None, None, None

        print("\n[Decapsulate]")
        if sk_for_decaps is sk:
            print("Using real secret (sk).")
        else:
            print("Using attacker secret (s_recovered).")
        print("recovered_field (mod q):", recovered_field)
        print("decoded message (from recovered_field):", msg_dec)
        print("shared (dec, hex[:64]):", (shared_dec[:64] if isinstance(shared_dec, str) else str(shared_dec)) , "...")
        print("shared match?:", shared_enc == shared_dec)

        # --- Save attempt details to a small JSON for quick inspection (optional per attempt) ---
        attempt_record = {
            "attempt": attempt,
            "params": params,
            "keygen": {
                "A": pk["A"].tolist(),
                "b": pk["b"].tolist(),
                "s_true": sk["s"].tolist()
            },
            "encaps": {
                "u": ct["u"].tolist(),
                "v": int(ct["v"]),
                "r": list(map(int, r)),
                "msg_enc": int(msg_enc),
                "shared_enc": shared_enc
            },
            "decaps": {
                "shared_dec": shared_dec,
                "msg_dec": int(msg_dec) if msg_dec is not None else None,
                "recovered_field": int(recovered_field) if recovered_field is not None else None
            },
            "attack": attack_info
        }

        # if success, write full JSON and break
        if shared_enc == shared_dec:
            print("\n✅ Success! Matching shared keys found on attempt", attempt)
            success = True
            timestamp = int(time.time())
            fname = f"successful_run_{timestamp}.json"
            try:
                with open(fname, "w") as f:
                    json.dump(attempt_record, f, indent=2)
                print("Saved full test vector to:", fname)
            except Exception as e:
                print("Could not save test vector:", e)
            # break

        # optionally save last attempt record (debugging)
        debug_fname = f"attempt_{attempt}.json"
        try:
            with open(debug_fname, "w") as f:
                json.dump(attempt_record, f, indent=2)
        except Exception:
            pass

        # small pause to avoid noisy flooding
        time.sleep(0.05)

    if not success:
        print("\n⚠️ No successful match found after", max_attempts, "attempts.")
        print("You can adjust parameters (increase q, reduce error_bound) or set use_attack=False to try decaps with real sk.")