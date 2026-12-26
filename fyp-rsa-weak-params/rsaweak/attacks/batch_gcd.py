"""Attack 3: batch GCD (Bernstein's product and remainder trees).

If two moduli share a prime, gcd(N1, N2) reveals it instantly. Checking all
pairs of m moduli takes m(m-1)/2 GCDs. Product and remainder trees (used by
Heninger et al., "Mining Your Ps and Qs", 2012) find, for every N_i,
gcd(N_i, product of all the other N_j) with far fewer operations:

    P = N_1 * N_2 * ... * N_m           (product tree)
    z_i = P mod N_i^2                   (remainder tree)
    g_i = gcd(N_i, z_i / N_i)

g_i > 1 means N_i shares a prime with some other modulus.

Why z_i / N_i works: z_i = P mod N_i^2 is a multiple of N_i (both P and N_i^2
are), and z_i / N_i = (P / N_i) mod N_i, so its gcd with N_i equals
gcd(N_i, P / N_i).

Arithmetic backends
-------------------
The trees are only quasi-linear if big-integer multiplication and division
are fast. CPython multiplies with Karatsuba (about n^1.58 for n-bit numbers)
but divides by schoolbook long division (n^2). The top levels of the
remainder tree divide numbers of millions of bits, so with the built-in %
the whole method becomes quadratic in the number of keys, like the pairwise
method, just with a smaller constant. Three backends are provided:

  "builtin"  Python's own %            (quadratic in practice)
  "fast"     newton_mod below: division done with multiplications only,
             so it inherits Karatsuba's n^1.58   (default, standard library)
  "gmpy2"    GMP integers, which use FFT multiplication (quasi-linear);
             optional, needs `pip install gmpy2`
"""

from __future__ import annotations

import time
from typing import Dict, List, Tuple

from ..numtheory import gcd

try:  # optional dependency, only used by backend="gmpy2"
    import gmpy2
    HAVE_GMPY2 = True
except ImportError:  # pragma: no cover
    gmpy2 = None
    HAVE_GMPY2 = False

# Below this divisor size (in bits) the built-in % is faster than Newton.
NEWTON_THRESHOLD = 30_000


# ---------------------------------------------------------------------------
# Division by multiplication (Newton's method for the reciprocal)
# ---------------------------------------------------------------------------


def reciprocal(y: int) -> int:
    """Return r = floor(2^(2n) / y) exactly, where n = y.bit_length().

    Newton's iteration r <- r + r(2^(2n) - y r) / 2^(2n) doubles the number of
    correct bits each step. Here it is written recursively: get the
    reciprocal of the top half of y, scale it up, then take one Newton step.
    The cost is a constant number of n-bit multiplications, so O(M(n)).
    """
    n = y.bit_length()
    if n <= NEWTON_THRESHOLD:
        return (1 << (2 * n)) // y
    m = n // 2 + 64                      # bits kept for the recursive call
    yh = y >> (n - m)                    # top m bits of y
    r = reciprocal(yh) << (n - m)        # about 2^(2n) / y, m correct bits
    e = (1 << (2 * n)) - y * r           # error term
    r += (r * e) >> (2 * n)              # one Newton step: about 2m >= n bits
    e = (1 << (2 * n)) - y * r
    while e < 0:                         # final exact correction (a few steps)
        r -= 1
        e += y
    while e >= y:
        r += 1
        e -= y
    return r


def _barrett(x: int, y: int, r: int, n: int) -> int:
    """x mod y for 0 <= x < 2^(2n), given r = reciprocal(y)."""
    q = ((x >> n) * r) >> n              # estimate of x // y, at most a few too small
    rem = x - q * y
    while rem >= y:
        rem -= y
    while rem < 0:                       # not expected, kept for safety
        rem += y
    return rem


def newton_mod(x: int, y: int) -> int:
    """x mod y (x >= 0, y > 0), using only multiplications when y is big."""
    n = y.bit_length()
    if n <= NEWTON_THRESHOLD or x.bit_length() <= n:
        return x % y
    r = reciprocal(y)
    # Reduce from the top, 2n bits at a time, until x fits in 2n bits.
    while x.bit_length() > 2 * n:
        k = x.bit_length() - 2 * n
        x = (_barrett(x >> k, y, r, n) << k) | (x & ((1 << k) - 1))
    return _barrett(x, y, r, n)


# ---------------------------------------------------------------------------
# Trees
# ---------------------------------------------------------------------------


def product_tree(xs: List[int]) -> List[List[int]]:
    """Level 0 is the input; each level multiplies neighbours; the last level is [P]."""
    tree = [list(xs)]
    while len(tree[-1]) > 1:
        level = tree[-1]
        tree.append([level[i] * level[i + 1] if i + 1 < len(level) else level[i]
                     for i in range(0, len(level), 2)])
    return tree


def batch_gcd(moduli: List[int], backend: str = "fast") -> List[int]:
    """Return g_i = gcd(N_i, prod_{j != i} N_j) for every modulus."""
    if backend == "gmpy2":
        if not HAVE_GMPY2:
            raise RuntimeError("backend 'gmpy2' needs `pip install gmpy2`")
        mods = [gmpy2.mpz(n) for n in moduli]
        mod, g = (lambda a, b: a % b), gmpy2.gcd
    elif backend == "fast":
        mods, mod, g = list(moduli), newton_mod, gcd
    elif backend == "builtin":
        mods, mod, g = list(moduli), (lambda a, b: a % b), gcd
    else:
        raise ValueError(f"unknown backend {backend!r}")

    tree = product_tree(mods)
    rems = tree.pop()
    while tree:
        level = tree.pop()
        rems = [mod(rems[i // 2], x * x) for i, x in enumerate(level)]
    return [int(g(r // n, n)) for r, n in zip(rems, mods)]


def pairwise_gcd(moduli: List[int]) -> List[int]:
    """Naive O(m^2) baseline, for comparison in the benchmarks."""
    out = [1] * len(moduli)
    for i in range(len(moduli)):
        for j in range(i + 1, len(moduli)):
            g = gcd(moduli[i], moduli[j])
            if g > 1:
                out[i] = out[i] if out[i] > 1 else g
                out[j] = out[j] if out[j] > 1 else g
    return out


def factors_from_gcds(moduli: List[int], gcds: List[int]) -> Dict[int, Tuple[int, int]]:
    """Turn batch_gcd output into {index: (p, q)} for every modulus it exposes."""
    found = {}
    for i, (n, g) in enumerate(zip(moduli, gcds)):
        if 1 < g < n:
            found[i] = (g, n // g)
        # g == n means both primes are shared; resolve with pairwise gcds.
        elif g == n:
            for j, m in enumerate(moduli):
                if j != i:
                    h = gcd(n, m)
                    if 1 < h < n:
                        found[i] = (h, n // h)
                        break
    return found


def factor_shared(moduli: List[int], backend: str = "fast") -> Tuple[Dict[int, Tuple[int, int]], float]:
    """Factor every modulus that shares a prime with another one.

    Returns ({index: (p, q)}, seconds).
    """
    start = time.perf_counter()
    found = factors_from_gcds(moduli, batch_gcd(moduli, backend))
    return found, time.perf_counter() - start
