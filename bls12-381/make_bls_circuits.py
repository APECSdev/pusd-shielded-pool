#!/usr/bin/env python3
# make_bls_circuits.py — Task 2 + Task 3 file generation.
#
# Emits, in circuits/:
#   poseidon_bls12381_constants.circom  — the derived C/S/M/P in circomlib's
#                                         exact function format (t=3, t=5)
#   poseidon_bls12381.circom            — circomlib's poseidon.circom VERBATIM
#                                         except the include line
#   note_bls12381.circom                — note.circom with the poseidon include
#                                         swapped (all other lines identical)
#   noteappend_bls12381.circom          — noteappend.circom: include swap +
#                                         the REGENERATED depth-20 zero ladder
#   pool4_bls12381.circom               — pool4.circom with the note/noteappend
#                                         includes swapped
#   poseidon_bls12381_constants.json   — the JS-side export (Task 4's input)
#
# The zh ladder: zh[0]=0, zh[i+1] = Poseidon_bls(zh[i], zh[i]) — 20 new values
# (the BLS tree's zero-hashes CHANGE; the BN254 ladder is NOT reusable).
# Cross-checked later by the JS port (Task 4) and the fixtures (Task 5).

import json

BLS_P = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001
R_F = 8
CIRCUITS = "circuits/"
CIRCOMLIB = "node_modules/circomlib/circuits/"


def hx(x):
    return "0x" + "{:x}".format(x).zfill(64)


# ---- the optimized permutation (Python; validated in derive_sp.py) ----------
def load_derived():
    with open("derived_constants_bls12381.json") as f:
        return json.load(f)


def make_perm(t):
    d = load_derived()[str(t)]
    C, S = d["C"], d["S"]
    Mst, Pst = d["M_stored"], d["P_stored"]
    R_P = d["R_P"]
    w = 2 * t - 1

    def sbox(x):
        return pow(x, 5, BLS_P)

    def mix(M_, v):
        return [sum(M_[j][i] * v[j] for j in range(t)) % BLS_P for i in range(t)]

    def perm(inputs):
        y = [(0 if j == 0 else inputs[j - 1]) + C[j] % BLS_P for j in range(t)]
        y = [x % BLS_P for x in y]
        for r in range(R_F // 2 - 1):
            sig = [sbox(x) for x in y]
            y = mix(Mst, [(sig[j] + C[(r + 1) * t + j]) % BLS_P for j in range(t)])
        sig = [sbox(x) for x in y]
        e = mix(Pst, [(sig[j] + C[(R_F // 2) * t + j]) % BLS_P for j in range(t)])
        for r in range(R_P):
            v = (sbox(e[0]) + C[(R_F // 2 + 1) * t + r]) % BLS_P
            ins = [v] + e[1:]
            out0 = sum(S[w * r + i] * ins[i] for i in range(t)) % BLS_P
            e = [out0] + [(e[i] + v * S[w * r + t + i - 1]) % BLS_P for i in range(1, t)]
        for r in range(R_F // 2 - 1):
            sig = [sbox(x) for x in e]
            e = mix(Mst, [(sig[j] + C[(R_F // 2 + 1) * t + R_P + r * t + j]) % BLS_P
                          for j in range(t)])
        sig = [sbox(x) for x in e]
        return sum(Mst[j][0] * sig[j] for j in range(t)) % BLS_P

    return perm


# ---- emitters ---------------------------------------------------------------
def emit_constants_circom(d, path):
    t3, t5, t7 = d["3"], d["5"], d["7"]

    def flat_block(arr):
        lines = ["            %s," % hx(x) for x in arr[:-1]]
        lines.append("            %s" % hx(arr[-1]))
        return "\n".join(lines)

    def mat_block(m):
        rows = []
        for ri, row in enumerate(m):
            inner = ",\n".join("                %s" % hx(x) for x in row)
            rows.append("            [\n%s\n            ]" % inner)
        return ",\n".join(rows)

    out = []
    out.append("// BLS12-381 Poseidon constants (circomlib format) for t=3, t=5 and t=7.")
    out.append("// OFFICIAL grain parameters (generate_parameters_grain.sage:")
    out.append("//   t=3: R_F=8 R_P=57 n=255 | t=5: R_F=8 R_P=60 n=255 | t=7: R_F=8 R_P=63 n=255")
    out.append("//   over 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001)")
    out.append("// transformed to the circomlib optimized layout by sp/derive_sp.py.")
    out.append("// DUAL ORACLE: byte-regression vs circomlib's published BN254 C/S/P")
    out.append("// (t=3, t=5, t=7 byte-exact — circomlib publishes t=3..17, so the")
    out.append("// derivation is proven AT the t=7 note arity) + functional equality")
    out.append("// vs the official plain permutation (0 mismatches, all t). See sp/oracle logs.")
    out.append("")
    out.append("pragma circom 2.0.0;")
    out.append("")
    out.append("function POSEIDON_C(t) {")
    out.append("    if (t==3) {")
    out.append("        return")
    out.append("            [")
    out.append(flat_block(t3["C"]))
    out.append("            ];")
    out.append("    } else if (t==5) {")
    out.append("        return")
    out.append("            [")
    out.append(flat_block(t5["C"]))
    out.append("            ];")
    out.append("    } else if (t==7) {")
    out.append("        return")
    out.append("            [")
    out.append(flat_block(t7["C"]))
    out.append("            ];")
    out.append("    } else {")
    out.append("        return [0];")
    out.append("    }")
    out.append("}")
    out.append("")
    out.append("function POSEIDON_M(t) {")
    out.append("    if (t==3) {")
    out.append("        return")
    out.append("        [")
    out.append(mat_block(t3["M_stored"]))
    out.append("        ];")
    out.append("    } else if (t==5) {")
    out.append("        return")
    out.append("        [")
    out.append(mat_block(t5["M_stored"]))
    out.append("        ];")
    out.append("    } else if (t==7) {")
    out.append("        return")
    out.append("        [")
    out.append(mat_block(t7["M_stored"]))
    out.append("        ];")
    out.append("    } else {")
    out.append("        return [[0]];")
    out.append("    }")
    out.append("}")
    out.append("")
    out.append("function POSEIDON_P(t) {")
    out.append("    if (t==3) {")
    out.append("        return")
    out.append("        [")
    out.append(mat_block(t3["P_stored"]))
    out.append("        ];")
    out.append("    } else if (t==5) {")
    out.append("        return")
    out.append("        [")
    out.append(mat_block(t5["P_stored"]))
    out.append("        ];")
    out.append("    } else if (t==7) {")
    out.append("        return")
    out.append("        [")
    out.append(mat_block(t7["P_stored"]))
    out.append("        ];")
    out.append("    } else {")
    out.append("        return [[0]];")
    out.append("    }")
    out.append("}")
    out.append("")
    out.append("function POSEIDON_S(t) {")
    out.append("    if (t==3) {")
    out.append("        return")
    out.append("            [")
    out.append(flat_block(t3["S"]))
    out.append("            ];")
    out.append("    } else if (t==5) {")
    out.append("        return")
    out.append("            [")
    out.append(flat_block(t5["S"]))
    out.append("            ];")
    out.append("    } else if (t==7) {")
    out.append("        return")
    out.append("            [")
    out.append(flat_block(t7["S"]))
    out.append("            ];")
    out.append("    } else {")
    out.append("        return [0];")
    out.append("    }")
    out.append("}")
    out.append("")
    with open(path, "w") as f:
        f.write("\n".join(out))
    print("WROTE", path)


def swap_copy(src, dst, replacements, note):
    with open(src) as f:
        text = f.read()
    for old, new in replacements:
        assert text.count(old) == 1, (src, old, text.count(old))
        text = text.replace(old, new)
    with open(dst, "w") as f:
        f.write(text)
    print("WROTE", dst, "(%s)" % note)


def main():
    d = load_derived()

    # 1) the constants .circom + the JSON export
    emit_constants_circom(d, CIRCUITS + "poseidon_bls12381_constants.circom")
    js = {"p": hx(BLS_P), "R_F": R_F,
          "3": {"C": [hx(x) for x in d["3"]["C"]], "S": [hx(x) for x in d["3"]["S"]],
                "M": [[hx(x) for x in r] for r in d["3"]["M_stored"]],
                "P": [[hx(x) for x in r] for r in d["3"]["P_stored"]],
                "R_P": d["3"]["R_P"]},
          "5": {"C": [hx(x) for x in d["5"]["C"]], "S": [hx(x) for x in d["5"]["S"]],
                "M": [[hx(x) for x in r] for r in d["5"]["M_stored"]],
                "P": [[hx(x) for x in r] for r in d["5"]["P_stored"]],
                "R_P": d["5"]["R_P"]},
          "7": {"C": [hx(x) for x in d["7"]["C"]], "S": [hx(x) for x in d["7"]["S"]],
                "M": [[hx(x) for x in r] for r in d["7"]["M_stored"]],
                "P": [[hx(x) for x in r] for r in d["7"]["P_stored"]],
                "R_P": d["7"]["R_P"]}}
    with open(CIRCUITS + "poseidon_bls12381_constants.json", "w") as f:
        json.dump(js, f, indent=1)
    print("WROTE", CIRCUITS + "poseidon_bls12381_constants.json")

    # 2) the template: circomlib's poseidon.circom, include swapped, rest VERBATIM
    swap_copy(CIRCOMLIB + "poseidon.circom", CIRCUITS + "poseidon_bls12381.circom",
              [('include "./poseidon_constants.circom";',
                'include "./poseidon_bls12381_constants.circom";')],
              "circomlib poseidon.circom verbatim, include swapped")

    # 3) the BLS zh ladder (Poseidon(2) over the BLS field)
    perm2 = make_perm(3)   # Poseidon(2) => t=3
    zh = [0]
    for i in range(20):
        zh.append(perm2([zh[-1], zh[-1]]))
    print("BLS zh ladder:")
    for i, z in enumerate(zh):
        print("  zh[%d] = %d" % (i, z))
    with open("zh_bls12381.json", "w") as f:
        json.dump([str(z) for z in zh], f, indent=1)

    # 4) note_bls12381.circom — include swap only
    swap_copy(CIRCUITS + "note.circom", CIRCUITS + "note_bls12381.circom",
              [('include "../node_modules/circomlib/circuits/poseidon.circom";',
                'include "./poseidon_bls12381.circom";')],
              "include swap")

    # 5) noteappend_bls12381.circom — include swap + the regenerated zh ladder
    with open(CIRCUITS + "noteappend.circom") as f:
        text = f.read()
    old = 'include "../node_modules/circomlib/circuits/poseidon.circom";'
    assert text.count(old) == 1
    text = text.replace(old, 'include "./poseidon_bls12381.circom";')
    import re
    for i in range(1, 21):
        pat = re.compile(r"zh\[%d\] <== \d+;" % i)
        assert len(pat.findall(text)) == 1, i
        text = pat.sub("zh[%d] <== %d;" % (i, zh[i]), text)
    with open(CIRCUITS + "noteappend_bls12381.circom", "w") as f:
        f.write(text)
    print("WROTE", CIRCUITS + "noteappend_bls12381.circom (include swap + zh ladder)")

    # 6) pool4_bls12381.circom — the include swaps + the FieldToBE256 field-width fix.
    #    THE ONLY LOGIC CHANGE in the whole port: Num2Bits(254) is a BN254-ism (every
    #    BN254 element < 2^254); BLS12-381 elements reach bit 254, so the decomposition
    #    widens to 255 bits and pads only the single top bit. The 32-byte BE preimage
    #    semantics are UNCHANGED (top bits zero — byte 0 < 0x80 on BLS, < 0x40 on BN254).
    #    The 253-bit actionHash truncation holds a fortiori (2^253 < p_bls).
    swap_copy(CIRCUITS + "pool4.circom", CIRCUITS + "pool4_bls12381.circom",
              [('include "./note.circom";', 'include "./note_bls12381.circom";'),
               ('include "./noteappend.circom";', 'include "./noteappend_bls12381.circom";'),
               # FieldToBE256 — the field-width fix (logic)
               ('component n2b = Num2Bits(254);', 'component n2b = Num2Bits(255);'),
               ('if (valBit >= 254) {', 'if (valBit >= 255) {'),
               # comments kept accurate for the BLS copy
               ('// FieldToBE256: convert a field element (< 2^254) to 256 BIG-ENDIAN bits, the',
                '// FieldToBE256: convert a field element (< 2^255) to 256 BIG-ENDIAN bits, the'),
               ('// value bit (255 - p); the top 2 value bits (254, 255) are always 0 because the\n// field element is < 2^254. Verified bit-for-bit against the JS sha256 of the',
                '// value bit (255 - p); the top value bit (255) is always 0 because the\n// field element is < 2^255 (the BLS12-381 prime has bit length 255). Verified bit-for-bit against the JS sha256 of the'),
               ('// far below the BN254 scalar-field prime, so there is no mod-p wraparound. The',
                '// far below the scalar-field prime (BN254 and a fortiori BLS12-381), so there is no mod-p wraparound. The'),
               ('// total), truncated to 253 bits (top 3 bits of the BE hash cleared) so it fits the BN254\n    // scalar field. The covenant recomputes this SAME SHA256 from the values it enforces',
                '// total), truncated to 253 bits (top 3 bits of the BE hash cleared) so it fits the scalar\n    // field (a fortiori on BLS12-381: 2^253 < p). The covenant recomputes this SAME SHA256 from the values it enforces'),
               ('// elements < 2^254 (Poseidon outputs, a range-checked value, a boolean), so the',
                '// elements < 2^255 (Poseidon outputs, a range-checked value, a boolean), so the'),
               ('// and repack as a field element. 253 bits guarantees the result is ALWAYS < the BN254\n    // scalar-field prime p (~2^253.6), so NO modular reduction is needed anywhere (circuit,',
                '// and repack as a field element. 253 bits guarantees the result is ALWAYS < the scalar-\n    // field prime (BN254 ~2^253.6; a fortiori BLS12-381), so NO modular reduction is needed anywhere (circuit,')],
              "include swaps + FieldToBE255 fix")

    # 6b) note_bls12381.circom header comments — curve-accurate for the BLS copy
    with open(CIRCUITS + "note_bls12381.circom") as f:
        text = f.read()
    text = text.replace(
        "// PUSD shielded pool — note primitives (BN254 scalar field, Poseidon hashes).",
        "// PUSD shielded pool — note primitives (BLS12-381 scalar field, Poseidon hashes).")
    text = text.replace(
        "// All arithmetic is in the BN254 Fr scalar field. Values are constrained to",
        "// All arithmetic is in the BLS12-381 Fr scalar field. Values are constrained to")
    with open(CIRCUITS + "note_bls12381.circom", "w") as f:
        f.write(text)
    print("WROTE", CIRCUITS + "note_bls12381.circom (header comments curve-accurate)")


if __name__ == "__main__":
    main()
