// PQAI Q100 (row 8): the JS mirror of the width-12 Poseidon2-Goldilocks (the Q100 M1-tree hash family),
// lifted from the pinned p3-goldilocks constants (the same source the Rust stmt.rs uses —
// GOLDILOCKS_POSEIDON2_RC_12_{EXTERNAL_INITIAL,EXTERNAL_FINAL,INTERNAL} + MATRIX_DIAG_12_GOLDILOCKS;
// extracted from the crate checkout verbatim). Round order = AIR-SPEC sec. 2 (initial M_E, 4 full,
// 22 partial, 4 final full; add_rc -> sbox x^7 -> matrix). M_E = the M4 3-block form, M_I = diag + J.
// The JS family (prover/src/stmt.rs "The Q100 hash family"):
//   NF = T5(P12(nk(4) || IV_NF(4)))      [cat12_4_4: zero-padded to 12]
//   leaf = T5(P12(NF(5) || r(4)))        [cat12_5_4]
//   node = T5(P12(a(5) || b(5)))         [cat12_5_5]
// ORACLE: the genesis parity — the official pair vectors' public values (ROOT[5] and NF[5] lanes) are the
// Rust prover's own outputs over the t-9 genesis note secrets; the JS must reproduce them exactly (genesis100).
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';

export const P = (1n << 64n) - (1n << 32n) + 1n;   // the Goldilocks prime 2^64 - 2^32 + 1 = 0xffffffff00000001
const consts = JSON.parse(readFileSync(new URL('./p12-consts.json', import.meta.url)));
const RC_INIT = consts.init.map((x) => BigInt(x)), RC_FINAL = consts.final.map((x) => BigInt(x)), RC_INT = consts.internal.map((x) => BigInt(x)), DIAG = consts.diag.map((x) => BigInt(x));   // hex strings: u64 > 2^53 cannot ride JSON numbers (the recorded f64 landmine)
const M4 = [[2, 3, 1, 1], [1, 2, 3, 1], [1, 1, 2, 3], [3, 1, 1, 2]];
const md = (x) => { x %= P; if (x < 0n) x += P; return x; };
const me12 = (i, j) => BigInt(M4[i % 4][j % 4] * (Math.floor(i / 4) === Math.floor(j / 4) ? 2 : 1));
const mul = (a, b) => md(a * b);
const sbox = (x) => { const t = md(x * x); const u = md(t * x); const v = md(u * u); return md(v * x); };   // x^7 = ((x^2 x)^2) x, 4 mults
function mv_me12(x) { const o = new Array(12); for (let i = 0; i < 12; i++) { let s = 0n; for (let j = 0; j < 12; j++) s += me12(i, j) * x[j]; o[i] = md(s); } return o; }
function mv_mi12(x) { const o = new Array(12); for (let i = 0; i < 12; i++) { let s = x[i] * (DIAG[i] + 1n); for (let j = 0; j < 12; j++) if (j !== i) s += x[j]; o[i] = md(s); } return o; }
export function perm12(input) {
  let x = mv_me12(input);
  for (let r = 0; r < 4; r++) x = mv_me12(x.map((v, i) => sbox(md(v + RC_INIT[r * 12 + i]))));
  for (let r = 0; r < 22; r++) { x[0] = sbox(md(x[0] + RC_INT[r])); x = mv_mi12(x); }
  for (let r = 0; r < 4; r++) x = mv_me12(x.map((v, i) => sbox(md(v + RC_FINAL[r * 12 + i]))));
  return x;
}
const trunc5 = (x) => [x[0], x[1], x[2], x[3], x[4]];
const pad12 = (parts) => { const x = new Array(12).fill(0n); let i = 0; for (const p of parts) for (const v of p) x[i++] = v; return x; };
export const compress5 = (a, b) => trunc5(perm12(pad12([a, b])));
export const TAG_NF = 0x7663_2E6E_6676_3031n;   // stmt.rs TAG_NF, ASCII "vc.nfv01"
export const nf_of = (nk) => trunc5(perm12(pad12([nk, [0n, 0n, 0n, TAG_NF]])));
export const leaf_of = (nf, r) => trunc5(perm12(pad12([nf, r])));
export const lanes5 = (x) => Buffer.concat(x.map((v) => { const b = Buffer.alloc(8); b.writeBigUInt64LE(v); return b; }));   // 40 B
export const sha256 = (b) => createHash('sha256').update(b).digest();
