// PQAI Q100 acceptance: the CashVM width-12 Poseidon2 permutation (p2gl12.mjs) against the pinned JS
// reference p12gl.mjs (which is itself pinned byte-exact against the Rust `s2 witness5` dumps — the
// double-pin chain: script <-> p12gl <-> Rust).
//   - 500 random inputs (deterministic: SHA-256 counter stream, rejection-sampled < p) plus 4 edge inputs
//     (all 0, all p - 1, alternating 0 / p - 1, all 2^63), each checked: the script in libauth (consensus
//     and standard flags, full 12-lane output and the 5-lane compress output) vs permRef/compressRef.
//   - op-cost per permutation between two OP_NOP markers (marker cost subtracted). The straight-line parts
//     are no-OP_DEFINE; the LOOPED partials are inside the emitted code (BEGIN/UNTIL in line — the loop
//     overhead is included in every measured op-cost).
//   - plain rejections: the script's output compared with (expected + 1) and (expected + p) on one lane
//     must fail.
// Usage: node test-p12.mjs [--n 500]
import fs from 'fs';
import {createHash} from 'crypto';
import {permRef, compressRef, permCode, compressCode, setOptions, P} from './p2gl12.mjs';
import {asm} from './lib/asm.mjs';
import {evaluate} from './vm.mjs';

const HERE = new URL('.', import.meta.url).pathname;
const arg = (k, d) => { const i = process.argv.indexOf(k); return i > 0 ? process.argv[i + 1] : d; };
const N = Number(arg('--n', 500));

// ---- inputs
const sha = (s) => createHash('sha256').update(s).digest();
let ctr = 0;
const randLane = () => { for (;;) { const b = sha(`q100-p2gl12/${ctr++}`); const v = b.readBigUInt64LE(0); if (v < P) return v; } };
const inputs = [Array(12).fill(0n), Array(12).fill(P - 1n), [...Array(12)].map((_, i) => (i % 2 ? P - 1n : 0n)), Array(12).fill(2n ** 63n)];
const labels = ['zero', 'p-1', 'alt', '2^63'];
for (let i = 0; i < N; i++) { inputs.push([...Array(12)].map(randLane)); labels.push(`rand${i}`); }

// ---- script
setOptions({sbox: 'mid'});
const code12 = permCode({out: 12}), code5 = compressCode();
const NOP = {raw: [0x61]};
const check = (ys) => ys.slice().reverse().map((y, i) => (i < ys.length - 1 ? [y, 'NUMEQUALVERIFY'] : [y, 'NUMEQUAL']));
const run = (vm, code, x, ys) => {
  const r = evaluate(vm, asm(NOP, {raw: code}, NOP, check(ys)), asm(x));
  const d = (k) => r.snaps[1][k] - r.snaps[0][k];
  return {accepted: r.accepted, error: r.error, op: d('op') - 100, instr: d('instr') - 1, arith: d('arith'), pushed: d('pushed')};
};

const stats = {};
const acc = (k, v) => { const s = stats[k] ??= {min: Infinity, max: -Infinity, sum: 0, n: 0}; s.min = Math.min(s.min, v); s.max = Math.max(s.max, v); s.sum += v; s.n++; };
const bad = [];
let agreeRef = 0, agreeScript = 0, agreeCompress = 0, rejOk = 0, rejN = 0;
for (let t = 0; t < inputs.length; t++) {
  const x = inputs[t];
  const want = permRef(x);
  if (t % 4 === 0) process.stderr.write(`\r${t}/${inputs.length}   `);
  const rc = run('looseCons', code12, x, want), rs = run('looseStd', code12, x, want);
  const c5 = compressRef(x.slice(0, 5), x.slice(5, 10));
  const r5 = run('looseStd', code5, [...x.slice(0, 5), ...x.slice(5, 10)], c5);
  if (rc.accepted && rs.accepted) agreeScript++; else bad.push({t: labels[t], what: 'script', cons: String(rc.error ?? rc.accepted), std: String(rs.error ?? rs.accepted)});
  if (r5.accepted) agreeCompress++; else bad.push({t: labels[t], what: 'compress5', err: String(r5.error ?? r5.accepted)});
  if (rc.op !== rs.op) bad.push({t: labels[t], what: 'cons/std op-cost differ'});
  for (const [k, v] of Object.entries(rs)) if (typeof v === 'number') acc('perm12.' + k, v);
  for (const [k, v] of Object.entries(r5)) if (typeof v === 'number') acc('compress5.' + k, v);
  if (t < 50) {   // plain rejections: a wrong expected output on one lane
    for (const [lane, delta] of [[t % 12, 1n], [(t + 3) % 12, P]]) {
      const w = [...want]; w[lane] += delta;
      const r = run('looseStd', code12, x, w); rejN++; if (!r.accepted) rejOk++; else bad.push({t: labels[t], what: `accepted wrong output lane ${lane} + ${delta}`});
    }
  }
}
process.stderr.write('\n');
const fin = (s) => ({min: s.min, max: s.max, mean: Math.round(s.sum / s.n)});
const out = {
  stage: 'PQAI Q100 (row 8 d-lane)', what: 'Poseidon2-Gl-12 in CashVM (libauth 3.1.0-next.8, BCH 2026 VM) — the looped-partials build',
  constants: '../r100/p12-consts.json (the official p3-goldilocks constants; pinned via p12gl.mjs against the Rust s2 witness5 dumps)',
  options: {sbox: 'mid', partials: 'BEGIN/UNTIL loop, rc blob on the altstack (22 x 9 B)'},
  inputs: inputs.length, random: N, edge: inputs.length - N,
  agree_script_vs_p12gl: agreeScript, agree_compress5_vs_p12gl: agreeCompress, rejections: {cases: rejN, rejected: rejOk},
  code_bytes: {perm12: code12.length, compress5: code5.length},
  opcost: Object.fromEntries(Object.entries(stats).map(([k, s]) => [k, fin(s)])),
  bad,
};
fs.mkdirSync(HERE + 'results', {recursive: true});
fs.writeFileSync(HERE + 'results/q100-p2.json', JSON.stringify(out, null, 1) + '\n');
console.log(JSON.stringify({...out, bad: bad.slice(0, 5)}, null, 1));
process.exit(bad.length ? 1 : 0);
