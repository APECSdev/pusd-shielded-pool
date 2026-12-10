import math, sys, os
from dataclasses import replace
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE); sys.path.insert(0, os.path.join(HERE, "..", "soundness"))
import params8 as p8, bytes8 as b8
t = b8.M1[0]
for (m, lb, Q) in [(5, 9, 24), (12, 11, 48), (24, 12, 96), (32, 12, 96), (32, 13, 96), (48, 13, 128)]:
    if not (3 <= m < 2 ** lb / 2):
        print(f"m={m} lb={lb}: ADK constraint fails"); continue
    s = replace(b8.Z128, log_blowup=lb, Q=Q)
    try:
        r = p8.rounds([t], s, m)
        print(f"m={m:2d} lb={lb} Q={Q:3d}: lambda={min(r.values()):6.1f}  " + " ".join(f"{k}={v:6.1f}" for k, v in r.items()))
    except Exception as e:
        print(f"m={m} lb={lb} Q={Q}: {e}")
print()
print("fold/query formulas:")
import inspect
print(inspect.getsource(p8.term_folds))
print(inspect.getsource(p8.term_query))
