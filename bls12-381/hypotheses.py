#!/usr/bin/env python3
# hypotheses.py — structural recon before the full S/P derivation.
# Tests my K-system closed forms against circomlib's published BN254 arrays:
#   M orientation, P structure, S rows/columns, C layout slots.
import json
import ast
import re
from math import ceil

BN_P = 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001
R_F = 8


def mat_mul(A, B, p):
    return [[sum(A[i][k] * B[k][j] for k in range(len(B))) % p for j in range(len(B[0]))] for i in range(len(A))]


def mat_pow(M, e, p):
    n = len(M)
    if e < 0:
        # inverse via adjugate (small matrices)
        M = mat_inv(M, p)
        e = -e
    R = [[1 if i == j else 0 for j in range(n)] for i in range(n)]
    base = M
    while e:
        if e & 1:
            R = mat_mul(R, base, p)
        base = mat_mul(base, base, p)
        e >>= 1
    return R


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


def mat_vec(M, v, p):
    return [sum(M[i][j] * v[j] for j in range(len(v))) % p for i in range(len(M))]


def vec_mat(v, M, p):
    # row vector times matrix: out[i] = sum_j v[j]*M[j][i]
    return [sum(v[j] * M[j][i] for j in range(len(v))) % p for i in range(len(M[0]))]


def load_bn_params(t):
    with open("params/poseidon_t%d_bn254.txt" % t) as f:
        text = f.read()
    m_c = re.search(r"Round constants for GF\(p\):\s*\n(\[.*?\])\s*\n", text, re.S)
    m_m = re.search(r"MDS matrix:\s*\n\s*(\[\[.*?\]\])\s*$", text, re.S)
    consts = [int(x, 16) for x in ast.literal_eval(m_c.group(1))]
    mds = [[int(x, 16) for x in row] for row in ast.literal_eval(m_m.group(1))]
    return consts, mds


def transpose(M):
    return [list(r) for r in zip(*M)]


def main():
    with open("circomlib_constants.json") as f:
        cl = json.load(f)

    for t, R_P in ((3, 57), (5, 60)):
        print("=" * 60)
        print("t = %d, R_F = 8, R_P = %d" % (t, R_P))
        consts, G = load_bn_params(t)
        c = [consts[r * t:(r + 1) * t] for r in range(R_F + R_P)]
        Mst = cl["M"][str(t)]           # circomlib stored
        Pst = cl["P"][str(t)]
        Cst = cl["C"][str(t)]
        Sst = cl["S"][str(t)]

        # 1) M orientation
        if Mst == G:
            print("M: circomlib stored == grain MDS as printed")
            orient = "direct"
        elif Mst == transpose(G):
            print("M: circomlib stored == TRANSPOSE of grain MDS")
            orient = "transposed"
        else:
            print("M: NEITHER direct NOR transposed match!")
            orient = None
        M_math = transpose(Mst)  # effective math matrix (out = M_math * in)

        # 2) P structure:  P_math[0] = M_math[0]; P_math[1:] = M_sub^R_P * M_lower
        M_sub = [row[1:] for row in M_math[1:]]
        mu = [M_math[i][0] for i in range(1, t)]
        M_lower = M_math[1:]
        P_pred = [list(M_math[0])]
        blk = mat_mul(mat_pow(M_sub, R_P, BN_P), M_lower, BN_P)
        P_pred += blk
        P_math = transpose(Pst)
        print("P: %s" % ("MATCHES closed form" if P_math == P_pred else "MISMATCH"))
        if P_math != P_pred:
            print("  pred row0 :", [hex(x) for x in P_pred[0]])
            print("  real row0 :", [hex(x) for x in P_math[0]])

        # 3) S structure
        w = 2 * t - 1
        s_ok_row0 = s_ok_cols = s_ok_T = True
        for j in range(R_P):
            sl = Sst[j * w:(j + 1) * w]
            if sl[0] != M_math[0][0]:
                s_ok_row0 = False
            cols_pred = [x for x in mat_vec(mat_pow(M_sub, R_P - 1 - j, BN_P), mu, BN_P)]
            if sl[t:] != cols_pred:
                s_ok_cols = False
            T_pred = [x for x in vec_mat(M_math[0][1:], mat_pow(M_sub, j - R_P, BN_P), BN_P)]
            if sl[1:t] != T_pred:
                s_ok_T = False
        print("S: row0(slot0)==M00 %s | columns %s | rows(neg powers) %s" %
              (s_ok_row0, s_ok_cols, s_ok_T))

        # if negative powers failed, try positive-power variant for the rows
        if not s_ok_T:
            s_ok_T2 = True
            for j in range(R_P):
                sl = Sst[j * w:(j + 1) * w]
                T_pred2 = [x for x in vec_mat(M_math[0][1:], mat_pow(M_sub, j, BN_P), BN_P)]
                if sl[1:t] != T_pred2:
                    s_ok_T2 = False
                    break
            print("S: rows with POSITIVE powers M_sub^j:", "MATCH" if s_ok_T2 else "no")

        # 4) C layout slots
        Minv = mat_inv(M_math, BN_P)
        slot0 = Cst[0:t]
        print("C slot0 == c_0:", slot0 == c[0])
        ok_first = True
        for r in range(1, R_F // 2):
            if Cst[r * t:(r + 1) * t] != mat_vec(Minv, c[r], BN_P):
                ok_first = False
        print("C first-half slots == M^-1 c_r:", ok_first)
        ok_2nd = True
        for r in range(R_F // 2 - 1):
            idx = (R_F // 2 + 1) * t + R_P + r * t
            if Cst[idx:idx + t] != mat_vec(Minv, c[R_F // 2 + R_P + 1 + r], BN_P):
                ok_2nd = False
        print("C second-half slots == M^-1 c_r:", ok_2nd)


if __name__ == "__main__":
    main()
