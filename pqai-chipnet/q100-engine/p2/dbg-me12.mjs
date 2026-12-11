// Stage bisect: the me12 M_E application alone vs the JS reference.
import {asm} from './lib/asm.mjs';
import {evaluate} from './vm.mjs';
import fs from 'fs';

const K = JSON.parse(fs.readFileSync('../r100/p12-consts.json', 'utf8'));
const P = 2n ** 64n - 2n ** 32n + 1n;
const md = (x) => ((x % P) + P) % P;
const M4 = [[2, 3, 1, 1], [1, 2, 3, 1], [1, 1, 2, 3], [3, 1, 1, 2]];
const mec = (i, j) => BigInt(M4[i % 4][j % 4] * (Math.floor(i / 4) === Math.floor(j / 4) ? 2 : 1));
const meRef = (x) => [...Array(12)].map((_, i) => md([...Array(12)].reduce((s, _, j) => s + mec(i, j) * x[j], 0n)));

// import the generator internals via a tiny re-export shim: rebuild me12 from the module by calling
// genPerm with out=12 but sbox disabled? Simpler: re-emit me12 by calling the exported compressCode pieces
// is not granular — so re-implement the me12 EMITTER call here through genPerm with a hook.
// Instead: use the module's genPerm on a 1-round stand-in is not possible. We test me12 by monkey-loading
// the module source. Simplest: import {asm, Stk} and copy the me12 function via dynamic import of the
// module file as text and eval? — NO: just re-import and use genPerm's internals through a debug export.
// The module does not export me12; we re-derive: emit a script that runs ONLY the initial me12 with
// identity onOut. We can get that by importing genPerm and stopping... we cannot. So: copy me12 here.
import {Stk} from './lib/asm.mjs';
const nid0 = {n: 0};
const nm = (b) => `${b}.${nid0.n++}`;
function me12(st, x, outOrder, onOut) {
  const needB = [...new Set(outOrder.map((j) => j >> 2))].sort((a, b) => a - b);
  const S = [];
  for (let k = 0; k < 4; k++) {
    st.pick(x[k]); st.pick(x[4 + k]); st.op('ADD', 2, nm('s'));
    st.pick(x[8 + k]); st.op('ADD', 2, S[k] = nm('S'));
  }
  const uses = new Map();
  const use = (n) => uses.set(n, (uses.get(n) ?? 0) + 1);
  const get = (n) => { const u = uses.get(n) - 1; uses.set(n, u); st.get(n, u > 0); };
  const add = (a, b, k, out) => { get(b); if (k === 2) st.op(['DUP', 'ADD'], 1, nm('t2')); get(a); st.op('ADD', 2, out); return out; };
  const outs = [];
  const junk = (n) => /^(u|t|s|S)\./.test(n);
  for (const b of needB) {
    const u = [];
    for (let k = 0; k < 4; k++) { st.pick(S[k]); st.pick(x[4 * b + k]); st.op('ADD', 2, u[k] = nm('u')); }
    const t01 = nm('t'), t23 = nm('t'), t0123 = nm('t'), ta = nm('t'), tb = nm('t');
    const plan = [[t01, u[0], u[1], 1], [t23, u[2], u[3], 1], [t0123, t01, t23, 1], [ta, t0123, u[1], 1], [tb, t0123, u[3], 1]];
    const outPlan = (i) => [[ta, t01, 1], [ta, u[2], 2], [tb, t23, 1], [tb, u[0], 2]][i];
    for (const [, a, bb] of plan) { use(a); use(bb); }
    for (const j of outOrder) if ((j >> 2) === b) { const [a, bb] = outPlan(j & 3); use(a); use(bb); }
    for (const [o, a, bb, k] of plan) add(a, bb, k, o);
    for (const j of outOrder) if ((j >> 2) === b) {
      const [a, bb, k] = outPlan(j & 3);
      const y = add(a, bb, k, nm('y'));
      onOut(j, y); outs[j] = y;
    }
    for (const n of [...st.st]) if (junk(n) && !outs.includes(n) && !S.includes(n) && !u.includes(n)) st.drop(n);
  }
  for (const n of [...st.st]) if (junk(n) && !outs.includes(n)) st.drop(n);
  for (const n of x) if (st.has(n)) st.drop(n);
  for (const n of S) if (st.has(n)) st.drop(n);
  return outs;
}

const x = [...Array(12)].map((_, i) => BigInt('0x' + (i + 1).toString(16) + '23456789abcdef'.slice(0, 12)) % P);
const want = meRef(x);
const st = new Stk(x);
const outs = me12(st, x, [...Array(12).keys()], (j, n) => {});
console.log('model final stack:', st.st.join(' '));
console.log('outs:', outs.join(' '));
const check = want.slice().reverse().map((y, i) => (i < 11 ? [y, 'NUMEQUALVERIFY'] : [y, 'NUMEQUAL']));
const prog = asm({raw: st.bytes()}, ...check);   // the final NUMEQUAL leaves the boolean — NO extra 1
console.log('script bytes:', st.bytes().length);
const r = evaluate('looseStd', prog, asm(x));
console.log('me12 alone:', r.accepted ? 'ACCEPT (green)' : 'REJECT — ' + String(r.error).slice(0, 200));
if (!r.accepted) {
  // dump the actual outputs: run with NOPs and a stack dump — evaluate the raw code with no checks
  const r2 = evaluate('looseStd', asm({raw: st.bytes()}), asm(x));
  console.log('raw run:', r2.accepted, String(r2.error).slice(0, 120));
}
