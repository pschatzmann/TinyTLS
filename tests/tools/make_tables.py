#!/usr/bin/env python3
"""Prints the constant tables of sha512.h and ed25519.h.

The values are computed from their definitions (FIPS 180-4 and RFC 8032), so the
tables in the headers can be reproduced:  python3 tests/tools/make_tables.py
"""
from math import isqrt

# --- SHA-512: fractional parts of the cube and square roots of the first primes
primes = [n for n in range(2, 410) if all(n % d for d in range(2, isqrt(n) + 1))]


def cube_root(n):
    lo, hi = 0, 1 << (n.bit_length() // 3 + 1)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        lo, hi = (mid, hi) if mid ** 3 <= n else (lo, mid - 1)
    return lo


def words64(values):
    out = [f"0x{v:016x}ULL" for v in values]
    return ",\n".join("        " + ", ".join(out[i:i + 4]) for i in range(0, len(out), 4))


M64 = (1 << 64) - 1
print("SHA-512 iv\n" + words64([isqrt(p << 128) & M64 for p in primes[:8]]))
print("SHA-512 k\n" + words64([cube_root(p << 192) & M64 for p in primes[:80]]))

# --- Ed25519
P = 2 ** 255 - 19
D = -121665 * pow(121666, P - 2, P) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)


def add(a, b):
    (x1, y1), (x2, y2) = a, b
    t = D * x1 * x2 * y1 * y2
    return ((x1 * y2 + x2 * y1) * pow(1 + t, P - 2, P) % P,
            (y1 * y2 + x1 * x2) * pow(1 - t, P - 2, P) % P)


by = 4 * pow(5, P - 2, P) % P
xx = (by * by - 1) * pow(D * by * by + 1, P - 2, P) % P
bx = pow(xx, (P + 3) // 8, P)
if bx * bx % P != xx:
    bx = bx * SQRT_M1 % P
if bx & 1:
    bx = P - bx


def limbs(v):
    return "{" + ", ".join(f"0x{(v >> (16 * i)) & 0xffff:04x}" for i in range(16)) + "}"


print("d\n" + limbs(D))
print("2d\n" + limbs(2 * D % P))
print("sqrt(-1)\n" + limbs(SQRT_M1))

teeth = [(bx, by)]
for _ in range(3):
    q = teeth[-1]
    for _ in range(64):
        q = add(q, q)
    teeth.append(q)
print("comb table: y + x, y - x, 2dxy of the sum of the selected 2^(64 j) B")
for digit in range(16):
    q = (0, 1)
    for j in range(4):
        if digit >> j & 1:
            q = add(q, teeth[j])
    x, y = q
    print("        {" + ",\n         ".join(limbs(v) for v in ((y + x) % P, (y - x) % P, 2 * D * x * y % P)) + "},")
