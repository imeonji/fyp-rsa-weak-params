"""Benchmark batch GCD against the pairwise baseline as the number of keys grows.

Keysets are built from blocks of 64 keys. Each block comes from
keygen.shared_prime_keyset with one pair sharing a prime, so 2 keys in every
64 (3.1%) are vulnerable. Block j uses its own seed, so the keyset of m keys
is always the first m/64 blocks: every size is a prefix of the next, and the
run is reproducible.

Key generation dominates the cost in pure Python (a 1024-bit prime takes
about 0.4 s), so generated blocks are cached in benchmarks/.cache/ and built
in parallel. Delete that folder to regenerate from scratch.

For each keyset size the script times:
  pairwise   all m(m-1)/2 gcds (only up to --pairwise-max keys; above that the
             time is extrapolated from the largest measured size as c * m^2)
  batch      product/remainder tree with Python's built-in % (up to --builtin-max)
  batch_fast the same tree, with the Newton-reciprocal remainder for big operands
  batch_gmp  the same tree on gmpy2 integers, if gmpy2 is installed

and checks that every method flags exactly the planted vulnerable keys.

Usage:
    python -m benchmarks.bench_batch_gcd --bits 1024 --sizes 64 128 256 512 1024
    python -m benchmarks.bench_batch_gcd --bits 1024 --make-keys 4096   # cache only
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import random
import time
from multiprocessing import Pool

from rsaweak.attacks.batch_gcd import HAVE_GMPY2, batch_gcd, factors_from_gcds, pairwise_gcd
from rsaweak.keygen import shared_prime_keyset
from rsaweak.rsa import verify_factors

BLOCK = 64
CACHE = os.path.join(os.path.dirname(__file__), ".cache")


def _make_block(args):
    bits, seed, j = args
    rng = random.Random(seed * 1_000_003 + j)
    keys = shared_prime_keyset(BLOCK, bits, shared_pairs=1, rng=rng)
    return [[k.n, k.p, k.q, k.label == "shared-prime"] for k in keys]


def load_keys(bits: int, count: int, seed: int, workers: int):
    """Return [(n, p, q, vulnerable)] for the first `count` keys (multiple of 64)."""
    os.makedirs(CACHE, exist_ok=True)
    path = os.path.join(CACHE, f"keys_{bits}_{seed}.json")
    blocks = []
    if os.path.exists(path):
        with open(path) as f:
            blocks = json.load(f)
    need = -(-count // BLOCK)
    if len(blocks) < need:
        todo = [(bits, seed, j) for j in range(len(blocks), need)]
        t = time.perf_counter()
        with Pool(workers) as pool:
            for block in pool.imap(_make_block, todo):
                blocks.append(block)
                if len(blocks) % 8 == 0 or len(blocks) == need:
                    with open(path, "w") as f:
                        json.dump(blocks, f)
                    print(f"  keys: {len(blocks) * BLOCK} of {need * BLOCK} "
                          f"({time.perf_counter() - t:.0f} s)", flush=True)
    keys = [k for b in blocks[:need] for k in b]
    return keys[:count]


def timed(fn, *args):
    t = time.perf_counter()
    out = fn(*args)
    return out, time.perf_counter() - t


def run(bits, sizes, seed, pairwise_max, builtin_max, workers, out):
    keys = load_keys(bits, max(sizes), seed, workers)
    rows = []
    c_pair = None
    for m in sizes:
        sub = keys[:m]
        moduli = [k[0] for k in sub]
        expected = [k[3] for k in sub]

        flags = {}
        t_batch = ""
        if m <= builtin_max:
            g, t_batch = timed(batch_gcd, moduli, "builtin")
            flags["batch"] = [x > 1 for x in g]
        g_fast, t_fast = timed(batch_gcd, moduli, "fast")
        flags["batch_fast"] = [x > 1 for x in g_fast]
        t_gmp = ""
        if HAVE_GMPY2:
            g, t_gmp = timed(batch_gcd, moduli, "gmpy2")
            flags["batch_gmp"] = [x > 1 for x in g]
        if m <= pairwise_max:
            g, t_pair = timed(pairwise_gcd, moduli)
            flags["pairwise"] = [x > 1 for x in g]
            c_pair = t_pair / (m * (m - 1) / 2)
            pair_kind = "measured"
        else:
            t_pair = c_pair * m * (m - 1) / 2
            pair_kind = "extrapolated"

        correct = all(f == expected for f in flags.values())
        found = factors_from_gcds(moduli, g_fast)
        correct = correct and set(found) == {i for i, v in enumerate(expected) if v}
        correct = correct and all(verify_factors(moduli[i], p, q) for i, (p, q) in found.items())

        row = dict(
            bits=bits, keys=m, vulnerable=sum(expected), found=len(found),
            pairwise_s=round(t_pair, 4), pairwise_kind=pair_kind,
            batch_s=round(t_batch, 4) if t_batch != "" else "", batch_fast_s=round(t_fast, 4),
            batch_gmp_s=round(t_gmp, 4) if t_gmp != "" else "",
            speedup_fast=round(t_pair / t_fast, 1), correct=correct,
        )
        rows.append(row)
        print(row, flush=True)

    os.makedirs(os.path.dirname(out) or ".", exist_ok=True)
    with open(out, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    print("wrote", out)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--bits", type=int, default=1024)
    ap.add_argument("--sizes", type=int, nargs="+", default=[64, 128, 256, 512, 1024, 2048, 4096])
    ap.add_argument("--seed", type=int, default=2026)
    ap.add_argument("--pairwise-max", type=int, default=1024)
    ap.add_argument("--builtin-max", type=int, default=4096,
                    help="largest keyset timed with the built-in % backend (it is quadratic)")
    ap.add_argument("--workers", type=int, default=os.cpu_count() or 1)
    ap.add_argument("--make-keys", type=int, default=0, help="only build the key cache up to this many keys")
    ap.add_argument("--out", default=None)
    a = ap.parse_args()
    if a.make_keys:
        load_keys(a.bits, a.make_keys, a.seed, a.workers)
    else:
        run(a.bits, sorted(a.sizes), a.seed, a.pairwise_max, a.builtin_max, a.workers,
            a.out or f"results/batch_gcd_{a.bits}.csv")
