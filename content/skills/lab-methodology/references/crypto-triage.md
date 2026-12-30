# Crypto Challenge Triage — RSA, PRNG, ECC, Symmetric

Method for CTF/lab crypto: **identify the primitive and the broken assumption → plant the same weakness in a toy → prove your solver recovers the planted flag → run it on the challenge.** Web TLS and padding-oracle testing of real applications is `skill_load('web-crypto')`; source-side review of token/crypto misuse is `skill_load('code-audit-methodology')`.

## 0. Gates and disclosure

- A wordlist, mask or brute-force attempt at a password, key passphrase or hash (hashcat, john, an `openssl` loop, `stegseek`) is the `crack` gate, the operator's alone in every mode, `ctf` included, but for hashcat or john with a word list the rules of engagement name: read the challenge text, filenames, metadata and source first and put what you checked in `tried` (`rules/core.md` §2).
- Algebraic and statistical attacks (gcd, Fermat, lattice reduction, PRNG state recovery, nonce-reuse algebra) are analysis and need no gate.
- An external factoring database (factordb) sends the modulus off-box: acceptable for a public CTF challenge, not for a modulus that came from a client system.

## 1. Observation → suspect → attack

| You see | Suspect | Attack | Tool |
|---|---|---|---|
| RSA, small `n` (≲ 256 bits) | Weak modulus | Factor | `sympy.factorint`, `msieve`, `yafu`, `ecm`; cado-nfs beyond ~400 bits |
| RSA, `e = 3` (or small `e`), no padding, short message | `m^e < n`: no modular wrap | Integer `e`-th root of `c` | Python integer root; `gmpy2.iroot` |
| Same message to several recipients, small `e` | Håstad broadcast | CRT over the moduli, then `e`-th root | Python/sage |
| Two moduli from the same generator | Shared prime | `gcd(n1, n2)` | Python `math.gcd` (batch GCD for many keys) |
| Same `n`, two coprime `e`, same message | Common modulus | Extended Euclid on the exponents | Python |
| `p` and `q` close | Fermat factoring | Search `a = ceil(sqrt(n))` upward | Python |
| Large `e` (about as large as `n`) | Small private exponent | Wiener (`d < n^(1/4)/3`); Boneh-Durfee beyond | RsaCtfTool, sage |
| Leaked `dp`/`dq`, partial bits of `p`, known message prefix | Partial-key / Coppersmith | Lattice / `small_roots` | sage, fpylll |
| Many attacks to try on a public key | Unknown flaw | Run the tool's battery | `RsaCtfTool --publickey key.pem --private`, `--attack <name>` |
| Python `random` output, `getrandbits`, "random token" | MT19937 | 624 consecutive 32-bit outputs give the state | `randcrack`, or invert tempering (toy below) |
| Time-derived seed (`int(time.time())`) | Small seed space | Brute the seed window | Python loop (a seed window is not a password: no `crack` gate) |
| Linear congruential outputs (`x' = a*x + c mod m`) | LCG | Recover `a`, `c` from three outputs | Python (toy below); `java.util.Random` is a 48-bit LCG |
| JS `Math.random`, xorshift128+ | Linear PRNG | State recovery with an SMT solver | `z3` |
| ECDSA, two signatures with the same `r` | Nonce reuse | `k = (z1-z2)/(s1-s2) mod n`, `d = (s1*k-z1)/r mod n` | Python (toy below) |
| ECDSA, nonces biased or partially leaked | Hidden number problem | Lattice (LLL/BKZ) | sage, fpylll |
| ECC, server multiplies *your* point | Invalid-curve / small-subgroup | Points of small order, CRT the residues | sage |
| Curve with `#E = p` (anomalous) or smooth `#E` | Weak group | Smart's attack / Pohlig-Hellman | sage `E.order()`, `discrete_log` |
| AES blocks repeat in ciphertext | ECB | Block-wise oracle, cut-and-paste | `od`, Python |
| Server decrypts what you send and reveals padding validity | CBC padding oracle | Byte-at-a-time | `skill_ref('web-crypto', 'primitives')` |
| Same key and nonce reused (CTR, GCM, stream) | Keystream reuse | `c1 ^ c2 = p1 ^ p2`, crib-drag | Python, `xortool` |
| Repeating-key XOR | Key length by index of coincidence | Per-column frequency | `xortool` |
| `H(secret ‖ message)` MAC | Length extension (MD5/SHA-1/SHA-256/SHA-512) | Forge append | `hashpump`, `hash_extender`; HMAC is not vulnerable |

Identify unknown ciphertext first: length, alphabet, entropy, repeated blocks, block size multiples (`xxd`, `ent`, CyberChef's magic). Many "crypto" challenges are encodings or classical ciphers (base-N chains, Vigenère, XOR with a short key).

## 2. Known-positive toys (stdlib only)

One script, each function plants the weakness, breaks it and asserts the planted value comes back. If a toy fails in your environment, fix the environment before blaming the challenge.

```python
import random
from math import gcd, isqrt
b2i = lambda b: int.from_bytes(b, "big")
i2b = lambda i: i.to_bytes((i.bit_length() + 7) // 8, "big")

def iroot(n, k):                                  # integer k-th root by bisection
    lo, hi = 0, 1 << (n.bit_length() // k + 1)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        lo, hi = (mid, hi) if mid ** k <= n else (lo, mid - 1)
    return lo

def is_prime(n, k=20):                            # Miller-Rabin
    if n < 4: return n in (2, 3)
    if n % 2 == 0: return False
    d, s = n - 1, 0
    while d % 2 == 0: d, s = d // 2, s + 1
    for _ in range(k):
        x = pow(random.randrange(2, n - 1), d, n)
        if x in (1, n - 1): continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1: break
        else: return False
    return True

def prime(bits):
    x = random.getrandbits(bits) | (1 << (bits - 1)) | 1
    while not is_prime(x): x += 2
    return x

flag = b"flag{toy_rsa_ok}"
random.seed(1)

# 1. small e, no padding: m^e < n, so the e-th root of c is m
p, q = prime(512), prime(512); n = p * q
c = pow(b2i(flag), 3, n)
assert i2b(iroot(c, 3)) == flag

# 2. shared prime: gcd of two moduli
p2 = prime(512)
assert gcd(p * q, p * p2) == p

# 3. Fermat: p and q close
p3 = prime(512); q3 = p3 + 2
while not is_prime(q3): q3 += 2
N = p3 * q3; a = isqrt(N) + 1
while isqrt(a * a - N) ** 2 != a * a - N: a += 1
assert {a - isqrt(a * a - N), a + isqrt(a * a - N)} == {p3, q3}

# 4. Wiener: d < n^(1/4)/3, recovered from the continued fraction of e/n
P, Q = prime(512), prime(512); n4 = P * Q; phi = (P - 1) * (Q - 1)
while True:
    d = random.getrandbits(250) | 1
    if gcd(d, phi) == 1: break
e = pow(d, -1, phi)
def convergents(num, den):
    h0, h1, k0, k1 = 0, 1, 1, 0
    while den:
        a = num // den; num, den = den, num - a * den
        h0, h1, k0, k1 = h1, a * h1 + h0, k1, a * k1 + k0
        yield h1, k1
found = None
for k, dd in convergents(e, n4):
    if k and (e * dd - 1) % k == 0:
        s = n4 - (e * dd - 1) // k + 1; disc = s * s - 4 * n4
        if disc >= 0 and isqrt(disc) ** 2 == disc: found = dd; break
assert found == d

# 5. MT19937: 624 consecutive getrandbits(32) outputs reveal the state
def untemper(y):
    y ^= y >> 18; y ^= (y << 15) & 0xEFC60000
    t = y
    for _ in range(4): t = y ^ ((t << 7) & 0x9D2C5680)
    y, t = t, t
    for _ in range(2): t = y ^ (t >> 11)
    return t
victim = random.Random(0xC0FFEE); seen = [victim.getrandbits(32) for _ in range(624)]
clone = random.Random(); clone.setstate((3, tuple(untemper(o) for o in seen) + (624,), None))
assert [clone.getrandbits(32) for _ in range(5)] == [victim.getrandbits(32) for _ in range(5)]

# 6. LCG with known modulus: three outputs give a and c
m, a_, c_ = 2**31 - 1, 48271, 12345; x = [987654321]
for _ in range(3): x.append((a_ * x[-1] + c_) % m)
a2 = (x[2] - x[1]) * pow(x[1] - x[0], -1, m) % m
assert (a2, (x[1] - a2 * x[0]) % m) == (a_, c_)

# 7. ECDSA nonce reuse: the algebra needs only r, s1, s2, z1, z2 (r is shared because k is)
n_ec = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141   # secp256k1 group order
d, k, r, z1, z2 = (random.randrange(1, n_ec) for _ in range(5))
s1 = pow(k, -1, n_ec) * (z1 + r * d) % n_ec; s2 = pow(k, -1, n_ec) * (z2 + r * d) % n_ec
k2 = (z1 - z2) * pow(s1 - s2, -1, n_ec) % n_ec
assert (s1 * k2 - z1) * pow(r, -1, n_ec) % n_ec == d
print("all toys recovered the planted values")
```

Item 7 checks the formulas; with a real challenge, take `r, s1, s2` from the signatures and `z1, z2` as the message hashes (truncated to the group order's bit length), and confirm the recovered `d` by regenerating the public key.

ECB detection (no script needed): repeated 16-byte blocks in a ciphertext from a repeated-plaintext message.

```bash
head -c 48 /dev/zero | openssl enc -aes-128-ecb -K 000102030405060708090a0b0c0d0e0f | od -An -tx1 -w16 -v | sort | uniq -d | wc -l   # 1 repeated block: ECB
```

## 3. Challenge loop

1. Parse the artefacts: `openssl rsa -pubin -in key.pem -text -noout`, `openssl asn1parse -in file`, source if supplied (`n`, `e`, nonce handling, `random` vs `secrets`).
2. Pick the row of the table the *source* points to; with no source, run the tool battery (`RsaCtfTool`), then manual rows.
3. Run the matching toy, then the identical function on the challenge values; check the result by re-encrypting or re-signing.
4. Stop rule: authenticated encryption (AEAD), a 2048-bit well-formed key with proper padding and a CSPRNG has no cheap attack; record that the primitive held and look at the *protocol* (reuse, oracle, key handling) instead.

## Completion

The weakness class is named with the evidence for it (a table row and the line of source or value that shows it), the toy for that class passed, the recovered value verifies independently, and any wordlist-style step went through the `crack` gate.
