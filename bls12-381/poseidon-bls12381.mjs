// poseidon-bls12381.mjs — the JS-side BLS12-381 Poseidon (Task 4).
//
// Port of the circomlib optimized Poseidon wiring to the OFFICIAL BLS12-381
// grain parameters (t=3: R_F=8/R_P=57; t=5: R_F=8/R_P=60; t=7: R_F=8/R_P=63
// — the multi-asset note arity, Poseidon(6)), consumed through
// the circomlib-layout constants derived + validated by sp/derive_sp.py
// (byte-regression vs circomlib's published BN254 arrays + functional
// equality vs the official plain permutation — 0 mismatches).
//
// Cross-language oracle: this module reproduces the Python implementation
// and the compiled circom witnesses exactly (sp/oracle_bls_poseidon.py).
// Field arithmetic: ffjavascript F1Field over the BLS12-381 scalar field.

import { F1Field } from "ffjavascript";
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const BLS_P = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001n;
export const F = new F1Field(BLS_P);

const _dir = dirname(fileURLToPath(import.meta.url));
const _raw = JSON.parse(readFileSync(
    join(_dir, "poseidon_bls12381_constants.json"), "utf8"));

const R_F = 8;
const TABLES = {};
for (const t of ["3", "5", "7"]) {
    TABLES[t] = {
        C: _raw[t].C.map(x => BigInt(x)),
        S: _raw[t].S.map(x => BigInt(x)),
        M: _raw[t].M.map(r => r.map(x => BigInt(x))),
        P: _raw[t].P.map(r => r.map(x => BigInt(x))),
        R_P: _raw[t].R_P,
    };
}

const e = (x) => F.e(x);
const add = (a, b) => F.add(e(a), e(b));
const mul = (a, b) => F.mul(e(a), e(b));
const square = (a) => F.square(e(a));
const sbox = (x) => mul(square(square(x)), x);   // x^5

function mix(M, v, t) {
    const out = [];
    for (let i = 0; i < t; i++) {
        let acc = 0n;
        for (let j = 0; j < t; j++) acc = add(acc, mul(M[j][i], v[j]));
        out.push(acc);
    }
    return out;
}

export function poseidonBls(inputs) {
    const t = inputs.length + 1;
    const d = TABLES[String(t)];
    if (!d) throw new Error("unsupported t=" + t + " (only 3, 5 and 7 are tabulated)");
    const { C, S, M, P, R_P } = d;
    const w = 2 * t - 1;

    let y = [];
    for (let j = 0; j < t; j++) y.push(add(j === 0 ? 0 : inputs[j - 1], C[j]));

    for (let r = 0; r < R_F / 2 - 1; r++) {
        const sig = y.map(sbox);
        y = mix(M, sig.map((s, j) => add(s, C[(r + 1) * t + j])), t);
    }

    let sig = y.map(sbox);
    let st = mix(P, sig.map((s, j) => add(s, C[(R_F / 2) * t + j])), t);

    for (let r = 0; r < R_P; r++) {
        const v = add(sbox(st[0]), C[(R_F / 2 + 1) * t + r]);
        const ins = [v].concat(st.slice(1));
        let acc = 0n;
        for (let i = 0; i < t; i++) acc = add(acc, mul(S[w * r + i], ins[i]));
        const out0 = acc;
        const rest = [];
        for (let i = 1; i < t; i++) rest.push(add(st[i], mul(v, S[w * r + t + i - 1])));
        st = [out0].concat(rest);
    }

    for (let r = 0; r < R_F / 2 - 1; r++) {
        sig = st.map(sbox);
        st = mix(M, sig.map((s, j) => add(s, C[(R_F / 2 + 1) * t + R_P + r * t + j])), t);
    }

    sig = st.map(sbox);
    let out = 0n;
    for (let j = 0; j < t; j++) out = add(out, mul(M[j][0], sig[j]));
    return out;
}

// The depth-20 zero ladder for the note tree (zh[0]=0, zh[i+1]=P2(zh[i],zh[i])).
// Cross-checked: identical to the values regenerated into
// circuits/noteappend_bls12381.circom and sp/zh_bls12381.json.
export function zeroLadder(depth = 20) {
    const zh = [0n];
    for (let i = 0; i < depth; i++) zh.push(poseidonBls([zh[i], zh[i]]));
    return zh;
}
