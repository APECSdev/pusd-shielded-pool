#!/usr/bin/env python3
# grain_port.py — pure-Python port of the OFFICIAL hadeshash grain generator
# Source of record: extgit.isec.tugraz.at/krypto/hadeshash code/generate_parameters_grain.sage
# (the sagemath-docker copy at /root/bls-test/generate_parameters_grain.sage, 2026-12-07).
#
# ORACLE: this port must reproduce the official BLS12-381 parameters
# (params/poseidon_t{3,5,7}_bls12381.txt — the sagemath-docker official runs)
# BYTE-FOR-BYTE, then it is trusted to regenerate the official BN254 constants
# for the S/P byte-regression (the script header documents the exact BN254
# invocations: n=254, t=3 R_P=57 / t=5 R_P=60 over 0x30644e72...).
#
# t=7 (the multi-asset note commitment Poseidon(6): circomlib's Poseidon(n)
# uses t=n+1, so 6 inputs -> t=7): R_P=63 per the OFFICIAL calc_round_numbers.py
# (n=255, t=7, alpha=5, M=128, security_margin=True -> raw R_P=57 -> rounded up
# to the closest multiple of t = 63 = 7x9 — the validated rule: the same script
# reproduces the documented t=3->57 and t=5->60; 63 == circomlib's hardcoded
# N_ROUNDS_P[t-2] for t=7, so the verbatim-template discipline holds).
#
# GF(p) only (FIELD=1, SBOX=0, alpha=5) — the Poseidon production cases.

import sys
from math import ceil


class Grain:
    """The 80-bit Grain LFSR from the official script, exactly as preparsed."""

    def __init__(self, init_sequence):
        assert len(init_sequence) == 80
        self.seq = list(init_sequence)
        # 160 warm-up clockings, output discarded
        for _ in range(160):
            self._clock()

    def _clock(self):
        s = self.seq
        new_bit = s[62] ^ s[51] ^ s[38] ^ s[23] ^ s[13] ^ s[0]
        s.pop(0)
        s.append(new_bit)
        return new_bit

    def next_bit(self):
        # clock; while the bit is 0, clock twice; final clock yields the bit
        new_bit = self._clock()
        while new_bit == 0:
            self._clock()
            new_bit = self._clock()
        new_bit = self._clock()
        return new_bit

    def random_bits(self, num_bits):
        # most-significant-first (the official script's reversed() is commented out)
        bits = [self.next_bit() for _ in range(num_bits)]
        return int("".join(str(b) for b in bits), 2)


def _zfill_bits(x, width):
    return [int(c) for c in bin(x)[2:].zfill(width)]


def init_sequence(field, sbox, n, t, R_F, R_P):
    seq = (_zfill_bits(field, 2) + _zfill_bits(sbox, 4) +
           _zfill_bits(n, 12) + _zfill_bits(t, 12) +
           _zfill_bits(R_F, 10) + _zfill_bits(R_P, 10) +
           [1] * 30)
    assert len(seq) == 80
    return seq


def generate_constants_and_mds(field, sbox, n, t, R_F, R_P, prime):
    """Round constants first (rejection: >= prime -> fresh n bits), then the
    Cauchy MDS from 2t stream values reduced mod p (duplicate check on the
    reduced values; whole-sample retry if any xs[i]+ys[j] == 0)."""
    assert field == 1 and sbox == 0
    g = Grain(init_sequence(field, sbox, n, t, R_F, R_P))
    consts = []
    for _ in range((R_F + R_P) * t):
        r = g.random_bits(n)
        while r >= prime:
            r = g.random_bits(n)
        consts.append(r)
    mds = None
    while True:
        rand_list = [g.random_bits(n) % prime for _ in range(2 * t)]
        while len(rand_list) != len(set(rand_list)):
            rand_list = [g.random_bits(n) % prime for _ in range(2 * t)]
        xs, ys = rand_list[:t], rand_list[t:]
        M = [[0] * t for _ in range(t)]
        flag = True
        for i in range(t):
            for j in range(t):
                d = (xs[i] + ys[j]) % prime
                if d == 0:
                    flag = False
                else:
                    M[i][j] = pow(d, -1, prime)
        if flag:
            mds = M
            break
    return consts, mds


def format_hex(entry, n):
    # the official print format: "{0:#0{1}x}".format(entry, ceil(n/4)+2)
    return "0x" + "{:x}".format(entry).zfill(ceil(n / 4))


# ---- the four documented production invocations ----------------------------
BLS_P = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001
BN_P = 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001

CASES = {
    # name: (field, sbox, n, t, R_F, R_P, prime)
    "bls_t3": (1, 0, 255, 3, 8, 57, BLS_P),
    "bls_t5": (1, 0, 255, 5, 8, 60, BLS_P),
    "bls_t7": (1, 0, 255, 7, 8, 63, BLS_P),
    "bn_t3":  (1, 0, 254, 3, 8, 57, BN_P),
    "bn_t5":  (1, 0, 254, 5, 8, 60, BN_P),
    "bn_t7":  (1, 0, 254, 7, 8, 63, BN_P),
}


def run_case(name):
    field, sbox, n, t, R_F, R_P, prime = CASES[name]
    consts, mds = generate_constants_and_mds(field, sbox, n, t, R_F, R_P, prime)
    return n, t, consts, mds


def main():
    # 1) ORACLE: byte-for-byte against the official BLS params files
    import ast, re
    ok = True
    for name, tnum in (("bls_t3", 3), ("bls_t5", 5), ("bls_t7", 7)):
        path = "params/poseidon_t%d_bls12381.txt" % tnum
        with open(path) as f:
            text = f.read()
        m_c = re.search(r"Round constants for GF\(p\):\s*\n(\[.*?\])\s*\n", text, re.S)
        m_m = re.search(r"MDS matrix:\s*\n\s*(\[\[.*?\]\])\s*$", text, re.S)
        ref_consts = [int(x, 16) for x in ast.literal_eval(m_c.group(1))]
        ref_mds = [[int(x, 16) for x in row] for row in ast.literal_eval(m_m.group(1))]
        n, t, consts, mds = run_case(name)
        consts_fmt = ["0x" + "{:x}".format(c).zfill(ceil(n / 4)) for c in consts]
        ref_fmt = m_c.group(1)[1:-1].replace("'", "").replace(" ", "").split(",")
        match_c = consts_fmt == [s.strip() for s in ref_fmt]
        match_m = mds == ref_mds
        print("ORACLE %s: %d constants %s | MDS %s" %
              (name, len(consts), "BYTE-EXACT" if match_c else "MISMATCH", "EXACT" if match_m else "MISMATCH"))
        if not (match_c and match_m):
            ok = False
            for i, (a, b) in enumerate(zip(consts_fmt, [s.strip() for s in ref_fmt])):
                if a != b:
                    print("  first C mismatch at %d: %s vs %s" % (i, a, b))
                    break
    if not ok:
        sys.exit(1)
    print("GRAIN PORT VALIDATED — official BLS parameters reproduced byte-for-byte.")

    # 2) generate the official BN254 constants (for the S/P byte-regression)
    for name, tnum in (("bn_t3", 3), ("bn_t5", 5), ("bn_t7", 7)):
        n, t, consts, mds = run_case(name)
        out = "params/poseidon_t%d_bn254.txt" % tnum
        with open(out, "w") as f:
            f.write("Number of round constants: %d\n" % len(consts))
            f.write("Round constants for GF(p):\n")
            f.write(str(["0x" + "{:x}".format(c).zfill(ceil(n / 4)) for c in consts]) + "\n")
            f.write("n: %d\nt: %d\nN: %d\n" % (n, t, n * t))
            f.write("MDS matrix:\n")
            f.write(str([["0x" + "{:x}".format(e).zfill(ceil(n / 4)) for e in row] for row in mds]) + "\n")
        print("WROTE %s (%d constants)" % (out, len(consts)))


if __name__ == "__main__":
    main()
