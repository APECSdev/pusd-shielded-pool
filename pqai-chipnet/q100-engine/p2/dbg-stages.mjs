// Stage bisect 3: the full perm in three checked stages — (A) the init phase (the state entering the
// partial loop), (B) + the partial loop (the state entering the finals), (C) + the finals (= perm12).
import fs from 'fs';
import {asm, Stk} from './lib/asm.mjs';
import {evaluate} from './vm.mjs';

const K = JSON.parse(fs.readFileSync('../r100/p12-consts.json', 'utf8'));
const P = 2n ** 64n - 2n ** 32n + 1n;
const md = (x) => ((x % P) + P) % P;
const EI = K.init.map(BigInt), RI = K.internal.map(BigInt);
const M4 = [[2, 3, 1, 1], [1, 2, 3, 1], [1, 1, 2, 3], [3, 1, 1, 2]];
const mec = (i, j) => BigInt(M4[i % 4][j % 4] * (Math.floor(i / 4) === Math.floor(j / 4) ? 2 : 1));
const mv = (M, x) => M.map((row) => md(row.reduce((s, c, j) => s + c * x[j], 0n)));
const ME = [...Array(12)].map((_, i) => [...Array(12)].map((_, j) => mec(i, j)));
const pow7 = (x) => { const x2 = x * x % P, x3 = x2 * x % P; return x3 * x3 % P * x % P; };

let nid = 0;
const nm = (b) => `${b}.${nid++}`;
const SBOX = ['DUP', 'DUP', 'MUL', 'OVER', 'MUL', P, 'MOD', 'DUP', 'MUL', 'MUL', P, 'MOD'];
const sbox = (st, rc, pre = []) => { st.emit(pre); if (rc !== 0n) st.emit(rc, 'ADD'); st.emit(SBOX); };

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

// the partial loop (the exact partialLoop from p2gl12.mjs, copied)
function partialLoop(st, lanes) {
  const rcblob = Buffer.concat(RI.map((v) => { const b = Buffer.alloc(9); b.writeBigUInt64LE(md(v), 0); return b; }));
  const b = new Stk([...lanes]);
  const L = [...b.st];
  b.raw(['FROMALTSTACK'], 0, ['rest']);
  b.raw([9, 'SPLIT'], 1, ['head9', 'rest2']);
  b.raw(['FROMALTSTACK'], 0, ['c']);
  b.raw(['1SUB', 'DUP', 'TOALTSTACK'], 1, ['cm1']);
  b.roll('rest2'); b.raw(['TOALTSTACK'], 1, []);
  b.roll('head9'); b.raw(['BIN2NUM'], 1, ['rc']);
  b.roll(L[11]);
  b.emit(P, 'MOD');
  b.roll('rc');
  b.op('ADD', 2, 't');
  b.raw(SBOX, 1, ['z0n']);
  b.pick('z0n');
  for (let i = 10; i >= 0; i--) { b.pick(L[i]); b.op('ADD', 2, nm('acc')); }
  b.rename(b.top(), 'S');
  const ny = [];
  for (const i of [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0]) {
    b.roll(i === 0 ? 'z0n' : L[i - 1]);
    const K2 = K.diag.map(BigInt);
    const c = (K2[i] < 256n ? K2[i] : (P - K2[i] < 256n ? -(P - K2[i]) : null));
    if (c === null) b.emit(K2[i], 'MUL', P, 'MOD');
    else if (c !== 1n) b.emit(c, 'MUL');
    b.pick('S'); b.op('ADD', 2, ny[i] = nm('x'));
  }
  b.drop('S');
  b.roll('cm1');
  b.raw(['NOT', 'UNTIL'], 1, []);
  const bodyBytes = b.bytes();
  const macro = asm(22, 'TOALTSTACK', new Uint8Array(rcblob), 'TOALTSTACK', 'BEGIN', {raw: bodyBytes},
    'FROMALTSTACK', 'DROP', 'FROMALTSTACK', 'DROP');
  const out = [...Array(12)].map((_, i) => `pl${i}`);
  st.raw({raw: macro}, 12, out);
  return out;
}

// ---- inputs + the p12gl stage references
const x = [...Array(12)].map((_, i) => md(BigInt('0x1234567890abcdef') * BigInt(i + 1) + BigInt(i)));
let ref = mv(ME, x);
for (let r = 0; r < 4; r++) ref = mv(ME, ref.map((v, i) => pow7(md(v + EI[r * 12 + i]))));
// the init phase (stage A): the state entering the partial loop
const st = new Stk(x);
const order = [...Array(12).keys()];
let lanes = me12(st, x, order, (j) => sbox(st, EI[j]));
for (let r = 0; r < 4; r++) {
  const last = r === 3;
  lanes = me12(st, lanes, last ? [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0] : order,
    (j) => { if (!last) sbox(st, EI[(r + 1) * 12 + j]); });
}
console.log('code length after me12 #1 (identity would be 282, fused ~762):', st.code.length);
console.log('model depth after #1:', st.st.length, 'names:', st.st.join(' ').slice(0, 200));
{
  const full = Buffer.from(st.bytes()).toString('hex');
  const count = (h) => full.split(h).length - 1;
  console.log('sbox prefixes (767695 7895):', count('7676957895'), '| P pushes (0901000000ffffffff00):', count('0901000000ffffffff00'), '| rc-style 08 pushes:', count('08'), '| total bytes:', st.bytes().length);
}
// the stack layout after the init: [y1..y11, y0] (outOrder [1..11, 0]); check vs ref
const layoutA = [...lanes.slice(1), lanes[0]];
const checkA = layoutA.map((n, i) => i < 11 ? 'MARK' : 'MARK');   // placeholder — see below
// run stage A on the VM: append the expected pushes + NUMEQUALVERIFYs in layout order
const expA = [...ref.slice(1), ref[0]];   // [y1..y11, y0] expected values
const red = [...Array(12)].map(() => [P, 'MOD']);   // the last M_E's outputs are UNREDUCED by design (lazy)
const progA = asm({raw: st.bytes()}, ...red, ...expA.slice().reverse().map((y, i) => (i < 11 ? [y, 'NUMEQUALVERIFY'] : [y, 'NUMEQUAL'])));
const rA = evaluate('looseStd', progA, asm(x));
console.log('STAGE A (init phase):', rA.accepted ? 'GREEN' : 'RED — ' + String(rA.error).slice(0, 160));
if (!rA.accepted) {
  // dump the actual stack: NOP + code + NOP with KEEPSTACK
  globalThis.KEEPSTACK = true;
  const r2 = evaluate('looseStd', asm({raw: [0x61]}, {raw: st.bytes()}, {raw: [0x61]}), asm(x));
  globalThis.KEEPSTACK = false;
  console.log('stackTop (last 6):', r2.stackTop ?? '(no stackTop)');
  const expA2 = [...ref.slice(1), ref[0]];
  console.log('expected (layout [y1..y11,y0]):', expA2.map((v) => v.toString(16).slice(0, 12)).join(' '));
  if (r2.snaps && r2.snaps[1] && r2.snaps[1].stack) {
    const vmNum = (h) => { const b = Buffer.from(h, 'hex'); const neg = (b[b.length - 1] & 0x80) !== 0; let v = 0n; for (let i = 0; i < b.length; i++) v |= BigInt(b[i]) << BigInt(8 * i); return neg ? -md(v - (1n << BigInt(8 * b.length))) : v; };
    const got = r2.snaps[1].stack.slice(-12).map(vmNum).map(md);
    const expA3 = [...ref.slice(1), ref[0]];
    console.log('lane-by-lane (layout [y1..y11,y0]): got vs expected');
    for (let i = 0; i < 12; i++) console.log(' ', i, got[i].toString(16).padStart(16, '0'), expA3[i].toString(16).padStart(16, '0'), got[i] === expA3[i] ? 'OK' : 'XX');
  }
}

// stage B: + the partial loop
const st2 = new Stk(x);
let l2 = me12(st2, x, order, (j) => sbox(st2, EI[j]));
for (let r = 0; r < 4; r++) {
  const last = r === 3;
  l2 = me12(st2, l2, last ? [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0] : order,
    (j) => { if (!last) sbox(st2, EI[(r + 1) * 12 + j]); });
}
st2.roll(l2[0]);   // lane 0 physically to the top (me12 emits per block — the layout fix)
const pl = partialLoop(st2, [...l2.slice(1), l2[0]]);
// the p12gl reference after the partials
let refB = [...ref];
for (let r = 0; r < 22; r++) { refB = [...refB]; refB[0] = pow7(md(refB[0] + RI[r])); refB = mvMI(refB); }
function mvMI(v) {
  const DG = K.diag.map(BigInt);
  const S = md(v.reduce((a, b) => a + b, 0n));
  return v.map((x, i) => md(S + md(x * (DG[i] + 1n) - x) + x * DG[i]));
}
// hmm — the MI12: y_i = S + d_i x_i where S = sum of ALL 12 (the p12gl mv_mi12):
const miRef = (v) => { const DG = K.diag.map(BigInt); const S = v.reduce((a, b) => md(a + b), 0n); return v.map((x, i) => md(S + md(x * DG[i]))); };
let refB2 = [...ref];
for (let r = 0; r < 22; r++) { const w = [...refB2]; w[0] = pow7(md(w[0] + RI[r])); refB2 = miRef(w); }
const layoutB = [...pl.slice(0, 11), pl[11]];   // pl = [x1'..x11', z0''] — by-lane: [pl11, pl0..pl10]
const byLane = [pl[11], ...pl.slice(0, 11)];
const expStack = [...refB2.slice(1), refB2[0]];   // the stack layout [x1'..x11', z0'']: lanes 1..11 then lane 0
const progB = asm({raw: st2.bytes()}, ...red, ...expStack.slice().reverse().map((y, i) => (i < 11 ? [y, 'NUMEQUALVERIFY'] : [y, 'NUMEQUAL'])));
const rB = evaluate('looseStd', progB, asm(x));
console.log('STAGE B (+ partial loop):', rB.accepted ? 'GREEN' : 'RED — ' + String(rB.error).slice(0, 160));
console.log('(stage B checks the by-lane order [z0, x1..x11] — the pl layout must match; verify manually if red)');
