import numpy as np
import hashlib

# =========================================
# ========== Toy Kyber Parameters =========
# =========================================
DEFAULT_PARAMS = {
    "n": 4,              # polynomial dimension (very small toy value)
    "q": 97,             # modulus (should be prime)
    "secret_bound": 3,   # bound for secret coefficients
    "error_bound": 1,    # bound for error coefficients
}

# =========================================
# =========== Helper Functions ============
# =========================================

def mod_q(x, q):
    """Ensure values are reduced modulo q in [0, q)."""
    return np.mod(x, q)

def hash_shared(msg, u, v):
    """Simplified hash to derive shared secret."""
    h = hashlib.sha256()
    h.update(str(msg).encode())
    h.update(str(u).encode())
    h.update(str(v).encode())
    return h.hexdigest()

def sample_matrix(n, q, rng):
    """Sample random n×n matrix A with entries mod q."""
    return rng.integers(0, q, size=(n, n))

def sample_small_vector(n, bound, rng):
    """Sample small noise or secret vector with coefficients in [-bound, bound]."""
    return rng.integers(-bound, bound + 1, size=n)

# =========================================
# =========== Key Generation ==============
# =========================================

def keygen(params=DEFAULT_PARAMS):
    """Generate public and secret keys for toy Kyber."""
    q = params["q"]; n = params["n"]
    sb = params["secret_bound"]; eb = params["error_bound"]

    # fresh RNG each run (ensures new randomness every time)
    rng = np.random.default_rng()

    A = sample_matrix(n, q, rng)
    s = sample_small_vector(n, sb, rng)
    e = sample_small_vector(n, eb, rng)

    # b = A*s + e (mod q)
    b = mod_q(A.dot(s) + e, q)

    pk = {"A": A, "b": b, "params": params}
    sk = {"s": s, "A": A, "params": params}
    return pk, sk

# =========================================
# =========== Encapsulation ===============
# =========================================

def encapsulate(pk, params=DEFAULT_PARAMS):
    """Encapsulate: derive ciphertext and shared secret from pk."""
    q = params["q"]; n = params["n"]
    sb = params["secret_bound"]; eb = params["error_bound"]
    rng = np.random.default_rng()

    A = pk["A"]; b = pk["b"]

    # Sample ephemeral secret + error
    r = sample_small_vector(n, sb, rng)
    e1 = sample_small_vector(n, eb, rng)
    e2 = rng.integers(0, eb + 1)

    # Compute ciphertext components
    u = mod_q(A.T.dot(r) + e1, q)
    v = mod_q(np.dot(b, r) + e2, q)

    # Simplified "message"
    msg_byte = rng.integers(0, 256)

    shared = hash_shared(msg_byte, u, v)
    ct = {"u": u, "v": v}
    return ct, shared, msg_byte, r

# =========================================
# =========== Decapsulation ===============
# =========================================

def decapsulate(ct, sk, params=DEFAULT_PARAMS):
    """Decapsulate: recover shared secret (simplified toy version)."""
    q = params["q"]
    u = ct["u"]; v = ct["v"]; s = sk["s"]

    # Try to reconstruct approximate message
    v_est = np.dot(u, s)
    msg_byte = int(np.sum(v - v_est) % 256)

    shared = hash_shared(msg_byte, u, v)
    return shared, msg_byte, v_est

# =========================================
# =========== Demonstration ===============
# =========================================

def main():
    print("=== Toy Kyber Demo (randomized each run) ===\n")

    # Key generation
    pk, sk = keygen()
    print("[KeyGen] Public key (A, b):")
    print("A =", pk["A"])
    print("b =", pk["b"], "\n")

    # Encapsulation
    ct, shared_enc, msg_byte, r = encapsulate(pk)
    print("[Encapsulate] Ciphertext (u, v):")
    print("u =", ct["u"])
    print("v =", ct["v"])
    print("Ephemeral r =", r)
    print("Original message byte =", msg_byte)
    print("Shared key (encaps):", shared_enc[:32], "...\n")

    # Decapsulation
    shared_dec, msg_byte_dec, v_est = decapsulate(ct, sk)
    print("[Decapsulate] Estimated v:", v_est)
    print("Recovered message byte =", msg_byte_dec)
    print("Shared key (decaps):", shared_dec[:32], "...\n")

    # Check if shared secrets match
    print("[Result] Shared keys match?:", shared_enc == shared_dec)

# =========================================
# =========== Run the demo ================
# =========================================

if __name__ == "__main__":
    main()
