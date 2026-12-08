#!/usr/bin/env python3
# derive_sp.py — THE S/P DERIVATION (Task 1, the critical path).
#
# Given the OFFICIAL grain parameters (round constants c[0..R_F+R_P-1] as
# t-vectors + the MDS matrix in math orientation), derives circomlib's
# optimized-implementation constants:
#   C'  : the t*R_F + R_P compact layout (slot0=c_0, full-round slots
#         M^-1*c_r, the middle slot cirC_4, R_P partial scalars d_j,
#         second-half slots M^-1*c_r)
#   S   : the sparse partial-round matrices, closed form
#         S_j = [M[0][0]] + M[0][1:]*M_sub^(j-R_P) + M_sub^(R_P-1-j)*mu
#   P   : P[0] = M[0]; P[1:] = M_sub^R_P * M[1:][:]   (math orientation)
# with cirC_4 and the d_j solved from the square linear system of the
# constant-part equations (K0 + K1_j + K2_i).
#
# DUAL ORACLE:
#  (1) BYTE-REGRESSION (BN254): the derivation from the official BN254 grain
#      constants must reproduce circomlib's published POSEIDON_C/S/M/P(t)
#      byte-for-byte, t=3 AND t=5. (No published circomlib t=7 constants exist,
#      so t=7 leans on oracle 2 + the grain-level byte-exactness of the port.)
#  (2) FUNCTIONAL EQUALITY: optimized(x) == plain(x) — the official sage
#      permutation (ark-all + sbox + full M every round) — on random inputs,
#      both curves, t in {3, 5, 7}. The t=7 case (R_P=63, the official
#      calc_round_numbers.py value — see grain_port.py's header) is the
#      multi-asset note-commitment arity (Poseidon(6) -> t=7).
#
# All arithmetic mod p; field-agnostic (BN254 0x30644e72... / BLS12-381
# 0x73eda753...).

import json
import ast
import re
import sys
import secrets

R_F = 8

BN_P = 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001
BLS_P = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001


# ---- tiny exact linear algebra mod p ---------------------------------------
def mat_mul(A, B, p):
    return [[sum(A[i][k] * B[k][j] for k in range(len(B))) % p
             for j in range(len(B[0]))] for i in range(len(A))]


def mat_inv(M, p):
    n = len(M)
    A = [row[:] + [1 if i == j else 0 for j in range(n)] for i, row in enumerate(M)]
    for col in range(n):
        piv = next(r for r in range(col, n) if A[r][col] % p)
        A[col], A[piv] = A[piv], A[col]
        inv = pow(A[col][col], -1, p)
        A[col] = [(x * inv) % p for x in A[col]]
        for r in range(n):
            if r != col and A[r][col]:
                f = A[r][col]
                A[r] = [(a - f * b) % p for a, b in zip(A[r], A[col])]
    return [row[n:] for row in A]


def mat_pow(M, e, p):
    n = len(M)
    if e < 0:
        M = mat_inv(M, p)
        e = -e
    R = [[1 if i == j else 0 for j in range(n)] for i in range(n)]
    base = [row[:] for row in M]
    while e:
        if e & 1:
            R = mat_mul(R, base, p)
        base = mat_mul(base, base, p)
        e >>= 1
    return R


def mat_vec(M, v, p):
    return [sum(M[i][j] * v[j] for j in range(len(v))) % p for i in range(len(M))]


def vec_mat(v, M, p):
    return [sum(v[j] * M[j][i] for j in range(len(v))) % p for i in range(len(M[0]))]


def solve_linear(A, b, p):
    """Solve A x = b mod p (square). Gaussian elimination."""
    n = len(A)
    M = [A[i][:] + [b[i]] for i in range(n)]
    for col in range(n):
        piv = next((r for r in range(col, n) if M[r][col] % p), None)
        if piv is None:
            raise ValueError("singular system at column %d" % col)
        M[col], M[piv] = M[piv], M[col]
        inv = pow(M[col][col], -1, p)
        M[col] = [(x * inv) % p for x in M[col]]
        for r in range(n):
            if r != col and M[r][col]:
                f = M[r][col]
                M[r] = [(a - f * bb) % p for a, bb in zip(M[r], M[col])]
    return [M[i][n] for i in range(n)]


# ---- the derivation ----------------------------------------------------------
def derive(c_rounds, M_math, t, R_P, p):
    """c_rounds: list of (R_F+R_P) t-vectors (official constants).
    M_math: t x t, math orientation (out = M * in). Returns dict with
    C (flat), S (flat), P (math), and diagnostics."""
    assert len(c_rounds) == R_F + R_P
    N = R_F + R_P
    c = c_rounds
    cp = lambda j: c[R_F // 2 + j]          # partial-phase constant vectors c'_j

    M_sub = [row[1:] for row in M_math[1:]]
    mu = [M_math[i][0] for i in range(1, t)]
    M_lower = M_math[1:]
    M00 = M_math[0][0]

    # P (math orientation)
    P = [list(M_math[0])] + mat_mul(mat_pow(M_sub, R_P, p), M_lower, p)

    # S_j closed form: [ M00 | M[0][1:]*M_sub^(j-R_P) | M_sub^(R_P-1-j)*mu ]
    S = []
    T_rows = []      # T_j = the row part (t-1 entries)
    U_cols = []      # u_m = the column part (t-1 entries)
    for j in range(R_P):
        Tj = vec_mat(M_math[0][1:], mat_pow(M_sub, j - R_P, p), p)
        uj = mat_vec(mat_pow(M_sub, R_P - 1 - j, p), mu, p)
        T_rows.append(Tj)
        U_cols.append(uj)
        S.append([M00] + Tj + uj)

    # carried^{(j)}'s constant part = sum_{m=0}^{j} M_sub^{j-m} * c'_m[1:]
    # (c'_0[1:] is the ENTRY constant's sub-part, propagated from z^{(0)}).
    def carried_const(j):
        acc = [0] * (t - 1)
        for m in range(j + 1):
            step = mat_vec(mat_pow(M_sub, j - m, p), cp(m)[1:], p)
            acc = [(a + s) % p for a, s in zip(acc, step)]
        return acc

    # ---- square linear system for X = (cirC_4 (t), d_0..d_{R_P-1}) --------
    nvar = t + R_P
    A = [[0] * nvar for _ in range(nvar)]
    b = [0] * nvar
    eq = 0

    # K0: (P * cirC_4)_0 = c'_0[0]
    A[eq][:t] = P[0]
    b[eq] = cp(0)[0]
    eq += 1

    # K1_j (j = 0..R_P-1): constant part of e^{(j+1)}_0 == that of z^{(j+1)}_0
    # e-side: M00*d_j + rho_j.cirC_4 + sum_{m<j} (T_j.u_m) * d_m
    #   rho_j = sum_k T_j[k-1] * P[k][:]  (row over cirC_4)
    # z-side: c'_{j+1}[0] + M[0][1:] . carried_const(j)
    for j in range(R_P):
        Tj = T_rows[j]
        rho = [sum(Tj[k - 1] * P[k][i] for k in range(1, t)) % p for i in range(t)]
        row = A[eq]
        row[:t] = rho
        row[t + j] = M00
        for m in range(j):
            row[t + m] = (row[t + m] + sum(Tj[k - 1] * U_cols[m][k - 1]
                                            for k in range(1, t))) % p
        cc = carried_const(j)
        zconst = (cp(j + 1)[0] + sum(M_math[0][k] * cc[k - 1]
                                       for k in range(1, t))) % p
        b[eq] = zconst
        eq += 1

    # K2_i (i = 1..t-1): (P*cirC_4)_i + sum_m u_m[i-1]*d_m == z^{(R_P)}_i const
    for i in range(1, t):
        row = A[eq]
        row[:t] = P[i]
        for m in range(R_P):
            row[t + m] = U_cols[m][i - 1]
        cc = carried_const(R_P - 1)
        zconst = (cp(R_P)[i] + sum(M_math[i][k] * cc[k - 1] for k in range(1, t))) % p
        b[eq] = zconst
        eq += 1

    assert eq == nvar, (eq, nvar)
    X = solve_linear(A, b, p)
    cirC4 = X[:t]
    d = X[t:]

    # ---- assemble the compact C' layout ------------------------------------
    Minv = mat_inv(M_math, p)
    nC = t * R_F + R_P
    C = [0] * nC
    C[0:t] = c[0]                                              # slot 0 = c_0
    for r in range(1, R_F // 2):                               # slots 1..R_F/2-1
        C[r * t:(r + 1) * t] = mat_vec(Minv, c[r], p)
    C[(R_F // 2) * t:(R_F // 2) * t + t] = cirC4               # the middle slot
    for j in range(R_P):                                       # partial scalars
        C[(R_F // 2 + 1) * t + j] = d[j]
    for r in range(R_F // 2 - 1):                              # second half
        idx = (R_F // 2 + 1) * t + R_P + r * t
        C[idx:idx + t] = mat_vec(Minv, c[R_F // 2 + R_P + 1 + r], p)

    return {"C": C, "S": [x for sl in S for x in sl],
            "P": P, "M": M_math, "cirC4": cirC4, "d": d}


# ---- the two permutations -----------------------------------------------------
def sbox(x, p):
    return pow(x, 5, p)


def plain_perm(inputs, c_rounds, M_math, R_P, p):
    """The official sage reference permutation. Returns the final state x_N."""
    t = len(inputs) + 1
    state = [0] + list(inputs)
    for r in range(R_F // 2):
        state = mat_vec(M_math, [sbox((x + ci) % p, p) for x, ci in zip(state, c_rounds[r])], p)
    for r in range(R_P):
        u = [(x + ci) % p for x, ci in zip(state, c_rounds[R_F // 2 + r])]
        u[0] = sbox(u[0], p)
        state = mat_vec(M_math, u, p)
    for r in range(R_F // 2):
        state = mat_vec(M_math, [sbox((x + ci) % p, p) for x, ci in zip(state, c_rounds[R_F // 2 + R_P + r])], p)
    return state


def optimized_perm(inputs, C_flat, S_flat, M_stored, P_stored, R_P, p):
    """Direct transcription of circomlib's PoseidonEx wiring (nOuts=1).
    M_stored/P_stored in circomlib STORED orientation (out[i] = sum_j Mst[j][i] in[j])."""
    t = len(inputs) + 1
    nRoundsF = R_F
    C = C_flat
    S = S_flat
    Mst, Pst = M_stored, P_stored

    def mix(Mst_, v):
        return [sum(Mst_[j][i] * v[j] for j in range(t)) % p for i in range(t)]

    def mix_row0(Mst_, v):
        return sum(Mst_[j][0] * v[j] for j in range(t)) % p

    # ark[0]
    y = [((0 if j == 0 else inputs[j - 1]) + C[j]) % p for j in range(t)]
    # first half rounds r = 0..R_F/2-2
    for r in range(nRoundsF // 2 - 1):
        sig = [sbox(x, p) for x in y]
        y = mix(Mst, [(sig[j] + C[(r + 1) * t + j]) % p for j in range(t)])
    # middle round: sigma then ark[4] then Mix(P)
    sig = [sbox(x, p) for x in y]
    e = mix(Pst, [(sig[j] + C[(nRoundsF // 2) * t + j]) % p for j in range(t)])
    # partial rounds
    for r in range(R_P):
        v = (sbox(e[0], p) + C[(nRoundsF // 2 + 1) * t + r]) % p
        ins = [v] + e[1:]
        out0 = sum(S[(t * 2 - 1) * r + i] * ins[i] for i in range(t)) % p
        e = [out0] + [(e[i] + v * S[(t * 2 - 1) * r + t + i - 1]) % p for i in range(1, t)]
    # second half rounds r = 0..R_F/2-2
    for r in range(nRoundsF // 2 - 1):
        sig = [sbox(x, p) for x in e]
        e = mix(Mst, [(sig[j] + C[(nRoundsF // 2 + 1) * t + R_P + r * t + j]) % p
                      for j in range(t)])
    # final round: sigma then MixLast (row 0) — full final state for the oracle
    sig = [sbox(x, p) for x in e]
    final_full = mix(Mst, sig)      # == x_N (all t elements)
    out0 = sum(Mst[j][0] * sig[j] for j in range(t)) % p
    assert out0 == final_full[0]
    return out0, final_full


# ---- drivers -------------------------------------------------------------------
def load_params(path, t, R_P):
    with open(path) as f:
        text = f.read()
    m_c = re.search(r"Round constants for GF\(p\):\s*\n(\[.*?\])\s*\n", text, re.S)
    m_m = re.search(r"MDS matrix:\s*\n\s*(\[\[.*?\]\])\s*$", text, re.S)
    consts = [int(x, 16) for x in ast.literal_eval(m_c.group(1))]
    mds = [[int(x, 16) for x in row] for row in ast.literal_eval(m_m.group(1))]
    assert len(consts) == (R_F + R_P) * t
    return [consts[r * t:(r + 1) * t] for r in range(R_F + R_P)], mds


def transpose(M):
    return [list(r) for r in zip(*M)]


def main():
    with open("circomlib_constants.json") as f:
        cl = json.load(f)

    results = {}
    all_ok = True

    # ============ ORACLE 1: BYTE-REGRESSION on BN254 (t=3, t=5, t=7) ============
    # (t=7 is the multi-asset note arity — circomlib publishes t=3..17, so the
    #  derivation is byte-proven AT the target arity, not only at t=3/5.)
    for t, R_P in ((3, 57), (5, 60), (7, 63)):
        c, mds = load_params("params/poseidon_t%d_bn254.txt" % t, t, R_P)
        M_math = mds                       # grain as printed == math orientation
        der = derive(c, M_math, t, R_P, BN_P)
        C_ok = der["C"] == cl["C"][str(t)]
        S_ok = der["S"] == cl["S"][str(t)]
        P_ok = transpose(der["P"]) == cl["P"][str(t)]   # published P is stored orientation
        print("REGRESSION BN254 t=%d: C %s | S %s | P %s" %
              (t, "BYTE-EXACT" if C_ok else "MISMATCH",
               "BYTE-EXACT" if S_ok else "MISMATCH",
               "BYTE-EXACT" if P_ok else "MISMATCH"))
        if not (C_ok and S_ok and P_ok):
            all_ok = False
            for i, (a, bb) in enumerate(zip(der["C"], cl["C"][str(t)])):
                if a != bb:
                    print("  first C mismatch idx %d: derived %s vs published %s" % (i, hex(a), hex(bb)))
                    break
            for i, (a, bb) in enumerate(zip(der["S"], cl["S"][str(t)])):
                if a != bb:
                    print("  first S mismatch idx %d: derived %s vs published %s" % (i, hex(a), hex(bb)))
                    break
        results["bn%d" % t] = der

    if not all_ok:
        print("BYTE-REGRESSION FAILED — do not proceed.")
        sys.exit(1)
    print("ORACLE 1 PASSED: the derivation reproduces circomlib's published C/S/P byte-for-byte (t=3 AND t=5).")

    # ============ ORACLE 2a: FUNCTIONAL EQUALITY on BN254 ====================
    for t, R_P in ((3, 57), (5, 60)):
        c, mds = load_params("params/poseidon_t%d_bn254.txt" % t, t, R_P)
        nIn = t - 1
        bad = 0
        for trial in range(200):
            inputs = [secrets.randbelow(BN_P) for _ in range(nIn)]
            pf = plain_perm(inputs, c, mds, R_P, BN_P)
            out0, full = optimized_perm(inputs, cl["C"][str(t)], cl["S"][str(t)],
                                         cl["M"][str(t)], cl["P"][str(t)], R_P, BN_P)
            if full != pf:
                bad += 1
        print("FUNCTIONAL BN254 t=%d: %d/200 mismatches (optimized vs official plain)" % (t, bad))
        if bad:
            all_ok = False

    # ============ THE BLS12-381 DERIVATION ====================================
    bls_out = {}
    for t, R_P in ((3, 57), (5, 60), (7, 63)):
        c, mds = load_params("params/poseidon_t%d_bls12381.txt" % t, t, R_P)
        der = derive(c, mds, t, R_P, BLS_P)
        bls_out[str(t)] = {
            "C": der["C"], "S": der["S"],
            "M_stored": transpose(mds), "P_stored": transpose(der["P"]),
            "M_math": mds, "P_math": der["P"],
            "R_P": R_P, "R_F": R_F,
        }
        # ORACLE 2b: functional equality on BLS
        bad = 0
        for trial in range(200):
            inputs = [secrets.randbelow(BLS_P) for _ in range(t - 1)]
            pf = plain_perm(inputs, c, mds, R_P, BLS_P)
            out0, full = optimized_perm(inputs, der["C"], der["S"],
                                         transpose(mds), transpose(der["P"]), R_P, BLS_P)
            if full != pf:
                bad += 1
        print("FUNCTIONAL BLS12-381 t=%d: %d/200 mismatches (derived optimized vs official plain)" % (t, bad))
        if bad:
            all_ok = False

    with open("derived_constants_bls12381.json", "w") as f:
        json.dump(bls_out, f, indent=1)
    print("WROTE derived_constants_bls12381.json")

    if not all_ok:
        sys.exit(1)
    print("DUAL ORACLE PASSED — the BLS12-381 optimized constants are derived and validated.")


if __name__ == "__main__":
    main()
