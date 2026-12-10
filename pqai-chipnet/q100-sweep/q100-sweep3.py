import math, sys, os
from dataclasses import replace
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE); sys.path.insert(0, os.path.join(HERE, "..", "soundness"))
import params8 as p8, bytes8 as b8
t = b8.M1[0]
print("vary max_log_arity (the fold schedule) at the deployed shape (m=5, lb=9, Q=24):")
for ar in (1, 2, 3):
    for lfpl in (8,):
        s = replace(b8.Z128, max_log_arity=ar, log_final_poly_len=lfpl)
        try:
            r = p8.rounds([t], s, 5)
            print(f"  max_log_arity={ar}: lambda={min(r.values()):6.1f}  " + " ".join(f"{k}={v:6.1f}" for k, v in r.items()))
        except Exception as e:
            print(f"  max_log_arity={ar}: {type(e).__name__} {e}")
print()
print("finer folds + more queries + bigger m, corners:")
for (m, lb, Q, ar) in [(5, 9, 24, 1), (5, 9, 64, 1), (8, 9, 64, 1), (8, 10, 64, 1), (12, 9, 96, 1), (16, 9, 128, 1), (8, 9, 64, 2), (12, 9, 96, 2)]:
    s = replace(b8.Z128, log_blowup=lb, Q=Q, max_log_arity=ar)
    try:
        r = p8.rounds([t], s, m)
        print(f"  m={m:2d} lb={lb} Q={Q:3d} ar={ar}: lambda={min(r.values()):6.1f}  " + " ".join(f"{k}={v:6.1f}" for k, v in r.items()))
    except Exception as e:
        print(f"  m={m} lb={lb} Q={Q} ar={ar}: {type(e).__name__} {e}")
