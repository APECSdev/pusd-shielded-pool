#!/usr/bin/env python3
"""PQAI generation-2 Q100 parameter sweep (the GENERATION-2-DESIGN sec. 1.2 protocol).
Searches (m, log_blowup, num_queries) for sets whose RAW round terms (no PoW) all clear
CLASSICAL_TARGET bits, so the Grover-halved quantum view holds ~TARGET/2. M1 only (the
deployed statement). Digest width swept separately: the h=40 (5-element) digest term.
Standard library only; imports params8/bytes8 exactly as the calculator does."""
import math, sys, os
from dataclasses import replace
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "soundness"))
import params8 as p8
import bytes8 as b8
lg = math.log2

TARGET_CLASSICAL = 200.0   # so quantum ~= 100 under the CMS-style halving
DIGEST_BYTES = [32, 40]    # 4-element (deployed) and 5-element (the widening)

rows = []
t = b8.M1[0]
for m in range(5, 25):
    for lb in (9, 10, 11):
        if 3 <= m and m < 2 ** lb / 2:  # ADK needs 3 <= m < k/2
            for Q in (24, 32, 40, 48, 56, 64):
                s = replace(b8.Z128, log_blowup=lb, Q=Q)
                try:
                    r = p8.rounds([t], replace(s, batch_pow=0, commit_pow=0, query_pow=0, ood_pow=0, lookup_pow=0), m)
                except Exception as e:
                    continue
                raw_min = min(r.values())
                if raw_min >= TARGET_CLASSICAL:
                    # the byte model at this shape (expected proof bytes, ZK cap-5 class)
                    try:
                        size = None
                    except Exception:
                        size = None
                    rows.append((m, lb, Q, raw_min, {k: round(v, 1) for k, v in r.items()}, size))
print(f"raw >= {TARGET_CLASSICAL} candidates (classical, before PoW/digest):")
for m, lb, Q, mn, r, size in sorted(rows, key=lambda x: (x[5] is None, x[5] or 0)):
    print(f"  m={m:2d} lb={lb} Q={Q:2d}  raw_min={mn:6.1f}  {r}  bytes={size}")
if not rows:
    print("  NONE — the target needs structural changes beyond (m, lb, Q); report and stop.")
