#!/usr/bin/env python3
"""Q100 sweep, pass 2: target the FULL classical lambda_IOP >= 200 (raw + PoW), the
Grover-halved quantum view being ~= lambda_IOP/2 per the SPEC 4.5 indicative model.
Sweep m x log_blowup x Q; keep the deployed PoW sites; report every candidate >= 200
plus the current deployed set as the baseline."""
import math, sys, os
from dataclasses import replace
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE); sys.path.insert(0, os.path.join(HERE, "..", "soundness"))
import params8 as p8, bytes8 as b8

t = b8.M1[0]
def full(s, m):
    return p8.soundness([t], s, m=m) if hasattr(p8, "soundness") else None

base = p8.rounds([t], b8.Z128, 5)
print("deployed Z128 (m=5, lb=9, Q=24, PoW as built):")
lam = min(base.values())
print("  lambda_IOP", round(lam, 2), {k: round(v, 2) for k, v in base.items()})

print("\ncandidates with lambda_IOP >= 200 (full rounds, best-m shown per shape):")
best = None
rows = []
for m in range(5, 33):
    for lb in (9, 10, 11, 12):
        for Q in (24, 32, 40, 48, 56, 64, 80, 96):
            if not (3 <= m < 2 ** lb / 2):
                continue
            s = replace(b8.Z128, log_blowup=lb, Q=Q)
            r = p8.rounds([t], s, m)
            lam = min(r.values())
            if lam >= 200.0:
                rows.append((m, lb, Q, lam, {k: round(v, 1) for k, v in r.items()}))
                if best is None or (m, lb, Q) < (best[0], best[1], best[2]):
                    best = (m, lb, Q)
for m, lb, Q, lam, r in rows[:20]:
    print(f"  m={m:2d} lb={lb} Q={Q:2d}  lambda={lam:6.1f}  {r}")
if not rows:
    print("  NONE in the box (m<=32, lb<=12, Q<=96).")
