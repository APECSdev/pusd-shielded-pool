#!/usr/bin/env python3
# oracle_bls_poseidon.py — the Task-4 oracle suite.
#
# 1. CROSS-LANGUAGE: the JS port (poseidon-bls12381.mjs) must reproduce the
#    Python implementation on random inputs (BLS, t=3, t=5 and t=7 — t=7 is
#    the multi-asset note arity, Poseidon(6)).
# 2. CIRCUIT ORACLE: the compiled circom witness accepts (in, out) pairs ONLY
#    when out equals the in-circuit Poseidon — validating the Python
#    transcription against the circomlib template itself, on BOTH curves
#    (BLS12-381 with our constants; BN254 with circomlib's published ones).
# 3. ZH LADDER: JS zeroLadder(20) == the regenerated Python ladder.
#
# Writes oracle_bls_poseidon.log (the committed review evidence).

import json
import os
import secrets
import subprocess
import sys

BLS_P = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001
BN_P = 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001
R_F = 8

VPS = "/root/bls-test"
LOG = []


def log(s):
    print(s)
    LOG.append(s)


# ---- python permutations (re-imported from derive_sp.py logic) ---------------
def mk_optimized(C, S, Mst, Pst, R_P, p):
    t = len(Mst)

    def sbox(x):
        return pow(x, 5, p)

    def mix(M, v):
        return [sum(M[j][i] * v[j] for j in range(t)) % p for i in range(t)]

    w = 2 * t - 1

    def perm(inputs):
        y = [((0 if j == 0 else inputs[j - 1]) + C[j]) % p for j in range(t)]
        for r in range(R_F // 2 - 1):
            sig = [sbox(x) for x in y]
            y = mix(Mst, [(sig[j] + C[(r + 1) * t + j]) % p for j in range(t)])
        sig = [sbox(x) for x in y]
        st = mix(Pst, [(sig[j] + C[(R_F // 2) * t + j]) % p for j in range(t)])
        for r in range(R_P):
            v = (sbox(st[0]) + C[(R_F // 2 + 1) * t + r]) % p
            ins = [v] + st[1:]
            out0 = sum(S[w * r + i] * ins[i] for i in range(t)) % p
            st = [out0] + [(st[i] + v * S[w * r + t + i - 1]) % p for i in range(1, t)]
        for r in range(R_F // 2 - 1):
            sig = [sbox(x) for x in st]
            st = mix(Mst, [(sig[j] + C[(R_F // 2 + 1) * t + R_P + r * t + j]) % p
                           for j in range(t)])
        sig = [sbox(x) for x in st]
        return sum(Mst[j][0] * sig[j] for j in range(t)) % p

    return perm


HERE = os.path.dirname(os.path.abspath(__file__))


def load_tables():
    with open(os.path.join(HERE, "derived_constants_bls12381.json")) as f:
        bls = json.load(f)
    with open(os.path.join(HERE, "circomlib_constants.json")) as f:
        cl = json.load(f)
    return bls, cl


def transpose(M):
    return [list(r) for r in zip(*M)]


def run(cmd, cwd=VPS, check=True):
    r = subprocess.run(cmd, cwd=cwd, shell=True,
                       capture_output=True, text=True)
    if check and r.returncode != 0:
        log("COMMAND FAILED: %s" % cmd)
        log(r.stdout[-2000:])
        log(r.stderr[-2000:])
        sys.exit(1)
    return r


def wtns_ok(wasm, injson):
    """wtns calculate succeeds iff the witness satisfies the circuit."""
    r = run("node_modules/.bin/snarkjs wtns calculate %s %s /tmp/w.wtns" % (wasm, injson),
            check=False)
    return r.returncode == 0


def main():
    bls, cl = load_tables()

    # build the python perms
    perm = {}
    for t, RP in ((3, 57), (5, 60), (7, 63)):
        d = bls[str(t)]
        perm[("bls", t)] = mk_optimized([int(x) for x in d["C"]], [int(x) for x in d["S"]],
                                        [[int(x) for x in r] for r in d["M_stored"]],
                                        [[int(x) for x in r] for r in d["P_stored"]], RP, BLS_P)
        perm[("bn", t)] = mk_optimized([int(x) for x in cl["C"][str(t)]],
                                       [int(x) for x in cl["S"][str(t)]],
                                       cl["M"][str(t)], cl["P"][str(t)], RP, BN_P)

    # ---- 1. the circuit oracles (both curves, t=3, t=5, t=7) ---------------
    os.makedirs("/tmp/poracle", exist_ok=True)
    for curve, p in (("bls", BLS_P), ("bn", BN_P)):
        for t in (3, 5, 7):
            nin = t - 1
            ok = 0
            for trial in range(10):
                inputs = [secrets.randbelow(p) for _ in range(nin)]
                h = perm[(curve, t)](inputs)
                obj = {"in": [str(x) for x in inputs], "out": str(h)}
                with open("/tmp/poracle/in.json", "w") as f:
                    json.dump(obj, f)
                wasm = "build_oracle/%s_t%d/p2c_t%d_js/p2c_t%d.wasm" % (curve, t, t, t)
                if wtns_ok(wasm, "/tmp/poracle/in.json"):
                    ok += 1
                else:
                    break
            log("CIRCUIT ORACLE %s t=%d: %d/10 witness accepts (python hash == in-circuit poseidon)"
                % (curve, t, ok))
            if ok != 10:
                log("ORACLE FAILED")
                sys.exit(1)

    # negative control: a wrong hash must FAIL the witness (t=3 AND the t=7
    # target arity, both curves)
    for curve, p in (("bls", BLS_P), ("bn", BN_P)):
        t = 3
        inputs = [secrets.randbelow(p) for _ in range(2)]
        h = (perm[(curve, t)](inputs) + 1) % p
        obj = {"in": [str(x) for x in inputs], "out": str(h)}
        with open("/tmp/poracle/in.json", "w") as f:
            json.dump(obj, f)
        bad_ok = wtns_ok("build_oracle/%s_t3/p2c_t3_js/p2c_t3.wasm" % curve,
                         "/tmp/poracle/in.json")
        log("NEGATIVE CONTROL %s t=3 (out+1): witness %s (expected: rejected)"
            % (curve, "REJECTED" if not bad_ok else "ACCEPTED — BAD"))
        if bad_ok:
            sys.exit(1)
    for curve, p in (("bls", BLS_P), ("bn", BN_P)):
        t = 7
        inputs = [secrets.randbelow(p) for _ in range(6)]
        h = (perm[(curve, t)](inputs) + 1) % p
        obj = {"in": [str(x) for x in inputs], "out": str(h)}
        with open("/tmp/poracle/in.json", "w") as f:
            json.dump(obj, f)
        bad_ok = wtns_ok("build_oracle/%s_t7/p2c_t7_js/p2c_t7.wasm" % curve,
                         "/tmp/poracle/in.json")
        log("NEGATIVE CONTROL %s t=7 (out+1): witness %s (expected: rejected)"
            % (curve, "REJECTED" if not bad_ok else "ACCEPTED — BAD"))
        if bad_ok:
            sys.exit(1)

    # ---- 2. cross-language: JS vs Python (BLS, t=3, t=5, t=7) ---------------
    vectors = []
    for t in (3, 5, 7):
        for _ in range(50):
            inputs = [secrets.randbelow(BLS_P) for _ in range(t - 1)]
            vectors.append({"t": t,
                            "in": [str(x) for x in inputs],
                            "pyOut": str(perm[("bls", t)](inputs))})
    with open("/tmp/poracle/vectors.json", "w") as f:
        json.dump(vectors, f)
    r = run("node bls12-381/js_oracle.mjs /tmp/poracle/vectors.json")
    log(r.stdout.strip())
    if "0/150" not in r.stdout:
        log("JS ORACLE FAILED")
        sys.exit(1)

    # ---- 3. zh ladder: JS zeroLadder == python ladder -----------------------
    r = run("node bls12-381/js_oracle.mjs --zh")
    with open(os.path.join(HERE, "zh_bls12381.json")) as f:
        py_zh = json.load(f)
    js_zh = json.loads(r.stdout.strip().splitlines()[-1])
    ok = [str(a) == str(b) for a, b in zip(py_zh, js_zh)]
    log("ZH LADDER: JS == Python for all %d entries: %s" % (len(ok), all(ok)))
    if not all(ok):
        sys.exit(1)

    log("TASK 4 ORACLES ALL PASSED.")
    with open(os.path.join(HERE, "oracle_bls_poseidon.log"), "w") as f:
        f.write("\n".join(LOG) + "\n")


if __name__ == "__main__":
    main()
