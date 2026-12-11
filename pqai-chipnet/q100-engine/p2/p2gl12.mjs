// PQAI Q100 (the d-lane prerequisite): the width-12 Poseidon2-Goldilocks as CashVM (BCH 2026) script —
// the p2gl8 port. Reference: perm12/compress5 in ../r100/p12gl.mjs (itself pinned byte-exact against
// the Rust `s2 witness5` dumps). Constants: the same r100/p12-consts.json (RC12_INIT/FINAL/INTERNAL +
// DIAG12 — the official p3-goldilocks constants, hex strings: u64 > 2^53 cannot ride JSON numbers).
//
// Round order (identical to p2gl8): x = ME12(x); 4 × [x = ME12(sbox(x + rcE))]; 22 × [x0 = sbox(x0 + rcI);
// x = MI12(x)]; 4 × [x = ME12(sbox(x + rcF))].
//   ME12 = the 3-block M4 form: row j = M4·u_{j>>2} where u_b = S + v_b and S[k] = v_0[k]+v_1[k]+v_2[k]
//          (the lane-wise sum over the three 4-lane blocks); M4 = [[2,3,1,1],[1,2,3,1],[1,1,2,3],[3,1,1,2]],
//          applied with p2gl8's 10-add chain per block (t01, t23, t0123, t01123, t01233).
//   MI12 = diag + J: y_i = S + d_i·x_i, S = the sum of the 12 lanes, d = DIAG12. Five lanes (3, 6, 9, 10,
//          11) need MUL by a 63-bit constant + MOD; the rest are small signed constants; lane 0 is reduced
//          by its own S-box.
//
// THE SIZE CONSTRAINT (why the partials LOOP): the t-8 compress4 is 7,567 B straight-line; the width-12
// straight-line equivalent is ~10.5 KB — OVER what a 10,000-B worker unlocking can carry. The 22 partial
// rounds are therefore emitted as ONE OP_BEGIN/UNTIL loop over an rc data blob riding the ALTSTACK:
//     <22> TOALTSTACK <rcblob 198 B> TOALTSTACK BEGIN <body> UNTIL <cleanup>
// The body is a UNIFORM 12-lane → 12-lane block (all 22 S-boxes inside the loop — p2gl8's fusion of
// partial round 0's S-box into the last init ME is DROPPED for uniformity; the loop's first action S-boxes
// the raw lane 0). ALTSTACK discipline per iteration (hand-derived; the invariant is alt = [counter, rest]
// with rest ON TOP at every iteration entry):
//     FROMALTSTACK 9 SPLIT                    rest → [head9, rest2] on main
//     FROMALTSTACK 1SUB DUP TOALTSTACK         c → c−1 twice; c−1 parked (alt = [c−1])
//     SWAP TOALTSTACK                          rest2 parked ON TOP (alt = [c−1, rest2])
//     SWAP BIN2NUM                            head9 → rc   (main: [x1..x11, z0, c−1, rc])
//     <the round body>                         z0: roll, reduce, +rc, S-box; S = Σ; the 12 diag lanes
//     12 ROLL NOT UNTIL                        exit when c−1 = 0; the parked c−1 is the next counter
//   post-loop: FROMALTSTACK DROP FROMALTSTACK DROP   (the final [empty, 0] residue — the blob is
//   consumed to the empty string after 22 × 9 B, and the last parked counter is 0)
// The rc blob: 22 chunks × 9 B = the 8 LE value bytes + one 0x00 sign byte (BIN2NUM is sign-safe; a bare
// 8-byte chunk with the high bit set would decode NEGATIVE — the VM-number landmine).
//
// Script arithmetic: identical discipline to p2gl8 — lanes are unreduced integers between reductions; the
// S-box 'mid' form (x^3 reduced before it is squared) keeps the operand sizes down; entering the final
// rounds every lane is reduced (<p> MOD) then forced positive (+ p + rc).
import fs from 'fs';
import {asm, Stk} from './lib/asm.mjs';

const HERE = new URL('.', import.meta.url).pathname;
export const K = JSON.parse(fs.readFileSync(HERE + '../r100/p12-consts.json', 'utf8'));
export const P = 2n ** 64n - 2n ** 32n + 1n;
export const EI = K.init.map(BigInt), EF = K.final.map(BigInt), RI = K.internal.map(BigInt), DG = K.diag.map(BigInt);   // flat: EI/EF = 4 rounds x 12 lanes
export const md = (x) => ((x % P) + P) % P;

// ---------------------------------------------------------------- reference (the pinned p12gl)
import {perm12 as permRef, compress5 as compressRef} from '../r100/p12gl.mjs';
export {permRef, compressRef};

// ---------------------------------------------------------------- script generator
const small = (c) => (c < 256n ? c : (P - c < 256n ? -(P - c) : null));
const SBOX = {
  plain: ['DUP', 'DUP', 'MUL', 'OVER', 'MUL', 'DUP', 'MUL', 'MUL', P, 'MOD'],
  mid: ['DUP', 'DUP', 'MUL', 'OVER', 'MUL', P, 'MOD', 'DUP', 'MUL', 'MUL', P, 'MOD'],
};
let OPT = {sbox: 'mid'};
export const setOptions = (o) => { OPT = {...OPT, ...o}; return OPT; };

function sbox(st, rc, pre = []) { st.emit(pre); if (rc !== 0n) st.emit(rc, 'ADD'); st.emit(SBOX[OPT.sbox]); }

let nid = 0;
const nm = (b) => `${b}.${nid++}`;

// ME12 on the 12 input lanes x[0..11] (names, consumed). outOrder: the order the outputs are produced;
// after each output is on top, onOut(j, name) may transform it in place (one item in, one item out).
// Only the blocks {j>>2 : j in outOrder} are computed. Returns the output names indexed by lane.
function me12(st, x, outOrder, onOut) {
  const needB = [...new Set(outOrder.map((j) => j >> 2))].sort((a, b) => a - b);
  // S[k] = x[k] + x[4+k] + x[8+k]  (the cross-block lane sums)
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
    // u[k] = S[k] + x[4b+k]; then the M4 chain on u -> the block's 4 rows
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
    // drop this block's unconsumed temps (rows not emitted leave chain pieces behind)
    for (const n of [...st.st]) if (junk(n) && !outs.includes(n) && !S.includes(n) && !u.includes(n)) st.drop(n);
  }
  // cleanup: the picked-but-never-consumed originals + the S sums
  for (const n of [...st.st]) if (junk(n) && !outs.includes(n)) st.drop(n);
  for (const n of x) if (st.has(n)) st.drop(n);
  for (const n of S) if (st.has(n)) st.drop(n);
  return outs;
}

// The 22 partial rounds as one OP_BEGIN/UNTIL loop. `lanes` = the caller's names in the invariant layout
// [x1, x2, ..., x11, z0] (z0 on top). Emits into `st` as a 12-in/12-out macro; returns the 12 new names
// in the same layout.
function partialLoop(st, lanes) {
  const rcblob = Buffer.concat(RI.map((v) => { const b = Buffer.alloc(9); b.writeBigUInt64LE(md(v), 0); return b; }));
  const b = new Stk([...lanes]);
  const L = [...b.st];                              // SNAPSHOT [x1..x11, z0] — L[i-1] = x_i, L[11] = z0 (a live
  //                                                   b.st reference would shift under the rolls — the live-array landmine)
  // the altstack dance (see the header): main ends as [x1..x11, z0, cm1, rc]. Every reorder uses
  // Stk.roll (name-based) so the model stays byte-true — raw(pops) alone would pop the WRONG name
  // after a ROLL reorders the real stack (the recorded model/bytes divergence class).
  b.raw(['FROMALTSTACK'], 0, ['rest']);
  b.raw([9, 'SPLIT'], 1, ['head9', 'rest2']);
  b.raw(['FROMALTSTACK'], 0, ['c']);
  b.raw(['1SUB', 'DUP', 'TOALTSTACK'], 1, ['cm1']);  // parks the DUP copy; main: [L, head9, rest2, cm1]
  b.roll('rest2'); b.raw(['TOALTSTACK'], 1, []);     // parks rest2 (alt = [cm1, rest2]); main: [L, head9, cm1]
  b.roll('head9'); b.raw(['BIN2NUM'], 1, ['rc']);    // main: [L, cm1, rc]
  // lane 0: roll z0, reduce, add rc, S-box
  b.roll(L[11]);                                        // z0 to top: [x1..x11, cm1, rc, z0]
  b.emit(P, 'MOD');                                  // reduce (the name L[11] rides on)
  b.roll('rc');                                      // rc to top (depth 1 -> SWAP)
  b.op('ADD', 2, 't');
  b.raw(SBOX[OPT.sbox], 1, ['z0n']);
  // S = z0' + x1 + ... + x11
  b.pick('z0n');
  for (let i = 10; i >= 0; i--) { b.pick(L[i]); b.op('ADD', 2, nm('acc')); }
  b.rename(b.top(), 'S');
  // the 12 diag lanes: y_i = S + d_i·x_i for i = 1..11 then 0
  const ny = [];
  for (const i of [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0]) {
    b.roll(i === 0 ? 'z0n' : L[i - 1]);
    const c = small(DG[i]);
    if (c === null) b.emit(DG[i], 'MUL', P, 'MOD');
    else if (c !== 1n) b.emit(c, 'MUL');
    b.pick('S'); b.op('ADD', 2, ny[i] = nm('x'));
  }
  b.drop('S');
  // exit: the cm1 copy sits at the bottom of the lane block (12 lanes above it)
  b.roll('cm1');                                    // 12 ROLL (the model stays synced)
  b.raw(['NOT', 'UNTIL'], 1, []);                   // UNTIL pops the test value (the rolled cm1)
  const bodyBytes = b.bytes();
  const macro = asm(22, 'TOALTSTACK', new Uint8Array(rcblob), 'TOALTSTACK', 'BEGIN', {raw: bodyBytes},
    'FROMALTSTACK', 'DROP', 'FROMALTSTACK', 'DROP');
  const out = [...Array(12)].map((_, i) => `pl${i}`);
  st.raw({raw: macro}, 12, out);
  return out;
}

// Emit one permutation. The 12 input lanes x[0..11] (names, any position, canonical or at least non-negative
// and < 2^70) are consumed; returns the output names (12 or the first `out`), left on top in order 0..out-1
// (lane 0 deepest), each canonical.
export function genPerm(st, x, {out = 12} = {}) {
  const order = [...Array(12).keys()];
  // initial ME12; its outputs get round 0 (rc + S-box)
  let lanes = me12(st, x, order, (j) => sbox(st, EI[j]));
  // rounds 1..3 (fused S-boxes); the 4th application feeds the partial loop with NO lane-0 fusion
  for (let r = 0; r < 4; r++) {
    const last = r === 3;
    lanes = me12(st, lanes, last ? [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0] : order,
      (j) => { if (!last) sbox(st, EI[(r + 1) * 12 + j]); });
  }
  // the 22 partial rounds (looped): entering layout [x1..x11, z0] with z0 on top
  // partialLoop takes the STACK-LAYOUT array [x1..x11, z0] — the me12 outs array is lane-indexed,
  // and the last init me12 emitted outOrder [1..11, 0], so the real layout is outs[1..11] then outs[0] on top.
  // me12 emits PER BLOCK, so outOrder [1..11, 0] leaves lane 0 inside block 0's group (position 3),
  // NOT on top. The loop needs z0 physically on top — roll it up (the model stays synced).
  st.roll(lanes[0]);
  const pl = partialLoop(st, [...lanes.slice(1), lanes[0]]);
  // pl = [x1'..x11', z0''] (layout order); re-index by lane for the finals
  lanes = [pl[11], ...pl.slice(0, 11)];
  // final full rounds; entering lanes may be large: <p> MOD, + p + rc -> positive, then the S-box
  for (const j of order) { st.roll(lanes[j]); sbox(st, EF[j] + P, [P, 'MOD']); }
  for (let r = 0; r < 4; r++) {
    const last = r === 3;
    lanes = me12(st, lanes, last ? [...Array(out).keys()] : order,
      (j) => { if (!last) sbox(st, EF[(r + 1) * 12 + j]); else st.emit(P, 'MOD'); });
  }
  return lanes.slice(0, out);
}

// compress5 body: stack [.. a0..a4 b0..b4] -> [.. y0..y4] = T5(P12(a || b))   (pad: lanes 10, 11 = 0)
export function compressCode() {
  const x = [...Array(10)].map((_, i) => `in${i}`);
  const st = new Stk(x);
  st.raw([0, 0], 0, ['z10', 'z11']);                // the two zero pad lanes
  const o = genPerm(st, [...x, 'z10', 'z11'], {out: 5});
  if (st.st.length !== 5 || o.some((n, i) => st.st[i] !== n)) throw new Error('compress: bad final stack ' + st.st.join(','));
  return st.bytes();
}

// standalone permutation bytecode: expects the 12 inputs on the stack (lane 0 deepest), leaves the outputs
export function permCode({out = 12} = {}) {
  const x = [...Array(12)].map((_, i) => `in${i}`);
  const st = new Stk(x);
  const o = genPerm(st, x, {out});
  if (st.st.length !== out || o.some((n, i) => st.st[i] !== n)) throw new Error('perm: bad final stack ' + st.st.join(','));
  return st.bytes();
}

export {asm};
