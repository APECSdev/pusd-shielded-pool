// PQAI Q100 ROW 8 (the d-lane): JS reference of the D state and the flush at digest 40, and the transaction
// builders (libauth objects) for the genesis, deposit and flush transactions — the t-9 d/dpool.mjs port to the
// Q100 hash family. The reference keeps the leaves and the frontier as values and computes the flush with
// p12gl's compress5; the offline tree (r100/genesis100.mjs tree()) is the check.
//
// Pool (makePoolD): one category CAT; D (dcov100.mjs buildD) and W (w/wcov.mjs buildW with the flush branch and
// the Q100 tail TAIL100 = ROOT(40) NF(40) CTXW(32) — r100/pool100.mjs), both P2SH32; the worker locking and the
// flush blob are pool independent (codeSet). The flush tx: D + W + 6 workers (8 inputs).
// Regtest fixtures: D = 1,000,000 sat, f = 10,000 sat, worker UTXOs 2,000 sat (padded to 10,000-B unlockings for
// the full op budget — the measured nMax = 8 at 98.49%), funding/change outputs P2SH32(OP_1), deposit fee 2,000 sat.
import {encodeTransaction, hash256} from '@bitauth/libauth';
import {compress5, nf_of, leaf_of, lanes5, P} from '../r100/p12gl.mjs';
import {numBytes, asm} from '../p2/lib/asm.mjs';
import {pushes, p2sh32, VMS, evaluate} from '../p2/vm.mjs';
import {Z, Z40, sha256, ringRoot, ringPath, encodeW, SMT, keyOf} from '../w/smt.mjs';
import {buildW} from '../w/wcov.mjs';
import {tokenOf} from '../w/wtx.mjs';
import {TREE_DEPTH, ZH} from '../r100/genesis100.mjs';
import {buildD, codeSet, Q0, ZHB, BATCH, K_LOG, NLEVEL, PATH_LO, CUTS, OP_L, OP_C, OP_S, OP_E, W1_TEMPLATE, W2_TEMPLATE, A_NAME, B_NAME, X_NAME, H0_NAME, H1_NAME, H2_NAME, MID_NAMES, D_DEFAULT, FEE_DEFAULT, MAX_COUNT} from './dcov100.mjs';

export const compress = (a, b) => compress5(a, b);
export const lanesOf = (b) => [0, 1, 2, 3, 4].map((i) => Buffer.from(b).readBigUInt64LE(8 * i));
export const OP1_REDEEM = Uint8Array.of(0x51);
export const FUND_LOCKING = p2sh32(OP1_REDEEM);
export const FUND_UNLOCK = pushes([OP1_REDEEM]);
export const WORKER_VALUE = 2_000n;
const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32LE(n); return b; };

// ---------------------------------------------------------------- notes
// a note from (nk, r) lanes: NF = T5(P12(nk || IV_NF)), leaf = T5(P12(NF || r)) (stmt.rs, as in r100/genesis100.mjs)
export function noteOf(nk, r) { const nf = nf_of(nk); return {nk, r, nf, leaf: leaf_of(nf, r)}; }
export function noteLanes(tag, i) {
  const out = [];
  for (let j = 0; out.length < 4; j++) { const v = sha256(Buffer.from(`${tag}/${i}/${j}`)).readBigUInt64LE(0); if (v < P) out.push(v); }
  return out;
}

// ---------------------------------------------------------------- D state
export class DState {
  constructor() { this.len = 0; this.chain = Z; this.count = 0; this.F = Array(NLEVEL).fill(Z40); this.pending = []; this.leaves = []; }   // the chain is a 32-B SHA-256 digest; the frontier holds 40-B Poseidon2 values
  clone() { const c = new DState(); Object.assign(c, this, {F: [...this.F], pending: [...this.pending], leaves: [...this.leaves]}); return c; }
  queue() { return sha256(Uint8Array.of(this.len), this.chain); }
  FR() { return Buffer.concat(this.F); }
  depHash() { return sha256(u32(this.count), this.FR()); }
  commitment() { return Buffer.concat([Buffer.of(0x44), this.queue(), this.depHash()]); }
  deposit(C) {   // C: 40 B (no checks here: the script checks)
    const n = this.clone();
    n.chain = sha256(this.chain, C); n.len = this.len + 1; n.pending.push(Buffer.from(C));
    return n;
  }
}
export const D0_COMMITMENT = new DState().commitment();
if (!new DState().queue().equals(Q0)) throw new Error('Q0');

// ---------------------------------------------------------------- W state (built by flushes)
export class WState {
  constructor() { this.keys = []; this.slots = Array(16).fill(Z40); this.epoch = 0; }
  clone() { const c = new WState(); c.keys = [...this.keys]; c.slots = [...this.slots]; c.epoch = this.epoch; return c; }
  smt() { const t = new SMT(); for (const k of this.keys) t.insert(k); return t; }
  histRoot() { return ringRoot(this.slots); }
  commitment() { return encodeW({nfRoot: this.smt().root(), histRoot: this.histRoot(), epoch: this.epoch}); }
}

// ---------------------------------------------------------------- the flush (reference + witnesses)
// IO of one path level l (bit = bit l of count; l0: the lowest zero bit at or above 4)
const levelIO = (l, bit, isl0, X, Fl) => {
  if (X === undefined || Fl === undefined || ZHB[l] === undefined) throw new Error('levelIO undefined: l=' + l + ' X=' + typeof X + ' Fl=' + typeof Fl + ' ZHB[l]=' + typeof ZHB[l] + ' (ZHB len ' + ZHB.length + ')');
  return Buffer.concat([
    isl0 ? Buffer.concat([Buffer.of(OP_E), X, Buffer.of(OP_L), X]) : Buffer.alloc(0),
    bit ? Buffer.concat([Buffer.of(OP_L), Fl, Buffer.of(OP_S, OP_C)]) : Buffer.concat([Buffer.of(OP_L), ZHB[l], Buffer.of(OP_C)]),
  ]);
};
const tmplIO = (tokens, leaves, mid) => Buffer.concat(tokens.map((t) => {
  if (t === 'C') return Buffer.of(OP_C);
  if (t.startsWith('E:') || t.startsWith('L:')) return Buffer.concat([Buffer.of(t[0] === 'E' ? OP_E : OP_L), mid[t.slice(2)]]);
  return Buffer.concat([Buffer.of(OP_L), leaves[+t.slice(1)]]);
}));

// d: DState with 16 pending leaves, w: WState -> {ROOT, IO[6], wit (D's unlocking items), d2, w2, ...}
export function flushPlan(d, w) {
  if (d.pending.length !== BATCH) throw new Error(`flush needs ${BATCH} queued leaves, have ${d.pending.length}`);
  const c = d.pending.map(lanesOf);
  const T = (xs) => (xs.length === 1 ? xs[0] : compress(T(xs.slice(0, xs.length / 2)), T(xs.slice(xs.length / 2))));
  const A = T(c.slice(0, BATCH / 2)), B = T(c.slice(BATCH / 2));
  const XB = compress(A, B);
  if (XB.some((x, i) => x !== T(c)[i])) throw new Error('subtree');
  const Fn = [...d.F]; let node = XB, X = Z40, found = false; const H = {};
  const io = {4: [], 5: [], 6: [], 7: []};   // the path workers' IOs, keyed by tx input (w3=4, w4=5, w5=6, w6=7)
  let wk = 4;
  for (let l = PATH_LO; l < TREE_DEPTH; l++) {
    if (l === CUTS[0]) { H[H0_NAME] = node; wk = 5; }
    if (l === CUTS[1]) { H[H1_NAME] = node; wk = 6; }
    if (l === CUTS[2]) { H[H2_NAME] = node; wk = 7; }
    const bit = (d.count >> l) & 1, isl0 = !found && !bit;
    const nb = lanes5(node);
    if (isl0) { X = nb; Fn[l - PATH_LO] = nb; found = true; } else if (!found && bit) Fn[l - PATH_LO] = Z40;
    io[wk].push(levelIO(l, bit, isl0, X, d.F[l - PATH_LO]));
    node = bit ? compress(lanesOf(d.F[l - PATH_LO]), node) : compress(node, ZH[l]);   // ZH = the lane arrays (ZHB is the byte form)
  }
  const ROOT = node;
  const mid = {[A_NAME]: lanes5(A), [B_NAME]: lanes5(B), [H0_NAME]: lanes5(H[H0_NAME]), [H1_NAME]: lanes5(H[H1_NAME]), [H2_NAME]: lanes5(H[H2_NAME]), ROOT: lanes5(ROOT), X};
  const IO = [
    tmplIO(W1_TEMPLATE, d.pending, mid),
    tmplIO(W2_TEMPLATE, d.pending, mid),
    Buffer.concat([Buffer.of(OP_L), mid[A_NAME], Buffer.of(OP_L), mid[B_NAME], Buffer.of(OP_C), ...io[4], Buffer.of(OP_E), mid[H0_NAME]]),
    Buffer.concat([Buffer.of(OP_L), mid[H0_NAME], ...io[5], Buffer.of(OP_E), mid[H1_NAME]]),
    Buffer.concat([Buffer.of(OP_L), mid[H1_NAME], ...io[6], Buffer.of(OP_E), mid[H2_NAME]]),
    Buffer.concat([Buffer.of(OP_L), mid[H2_NAME], ...io[7], Buffer.of(OP_E), mid.ROOT]),
  ];
  const slot = w.epoch % 16;
  const RING = Buffer.concat([w.slots[slot], ringPath(w.slots, slot)]);
  const MID = Buffer.concat(MID_NAMES.map((n) => mid[n]));
  const d2 = new DState(); d2.count = d.count + BATCH; d2.F = Fn; d2.leaves = [...d.leaves, ...d.pending];
  const w2 = w.clone(); w2.slots[slot] = mid.ROOT; w2.epoch = w.epoch + 1;
  return {ROOT, rootBytes: mid.ROOT, mid, IO, slot, d2, w2, wit: {LV: Buffer.concat(d.pending), FR: d.FR(), count: d.count, MID, RING}};
}

// ---------------------------------------------------------------- pool
export const TAIL100 = [['ROOT', 40], ['NF', 40], ['CTXW', 32]];
// test stand-in for R (P2S): three pushes of 40/40/32 B (ROOT, NF, CTXW), sizes checked, nothing else
export function stubR100() {
  // the checks run TOP-DOWN: the head pushes [ROOT(40), NF(40), CTXW(32)] leave CTXW on top
  return asm('DEPTH', 3, 'NUMEQUALVERIFY', 'SIZE', 32, 'NUMEQUALVERIFY', 'DROP', 'SIZE', 40, 'NUMEQUALVERIFY', 'DROP',
    'SIZE', 40, 'NUMEQUALVERIFY', 'DROP', 1);
}
export function makePoolD({CAT, R = stubR100(), nIn = 2, wIdx = 1, D = D_DEFAULT, FEE = FEE_DEFAULT, N = 1} = {}) {
  const cs = codeSet({D, FEE});
  const Dredeem = buildD({CAT, D, FEE, HF: cs.HF});
  const HR = sha256(R);
  // M1-N: the W covenant is N-baked (the tail's NF count drives the chained absence walks + the N*D value
  // drop); N = 1 keeps the deployed single-'NF' tail — the byte-identity contract (the 671-B W).
  const Wtail = N === 1 ? TAIL100 : [['ROOT', 40], ...Array.from({length: N}, (_, i) => ['NF' + i, 40]), ['CTXW', 32]];
  const Wredeem = buildW({HR, CAT, D, nIn, wIdx, tail: Wtail});
  return {...cs, CAT: Buffer.from(CAT), R, HR, nIn, wIdx, N, Dredeem, Dlocking: p2sh32(Dredeem), Wredeem, Wlocking: p2sh32(Wredeem),
    redeem: Wredeem, locking: p2sh32(Wredeem)};
}

// worker unlocking: IO, a pad, the worker blob; exactly `size` bytes. Every worker pads to 10,000 B — the op
// budget is (41 + unlocking) x 800, so the pad is FUNCTIONAL (a shorter unlocking shrinks the budget below
// what 8 compressions need). Sizes: all six workers at 10,000 (7/8/7/7/6/6 compressions).
export const WORKER_SIZES = [10_000, 10_000, 10_000, 10_000, 10_000, 10_000];
export function workerUnlocking(pool, io, size = 10_000) {
  // the io push is the MINIMAL encoding (encodeDataPush) — the covenant's finish() builds the matching
  // minimal header at runtime (0x4c under 256 B, 0x4d above; at k=4 every io > 255 B so both are 0x4d).
  if (!size) return pushes([io, new Uint8Array(0), pool.wblob]);
  let pad = Math.max(1, size - io.length - pool.wblob.length - 8), u;
  for (let i = 0; i < 8; i++) { u = pushes([io, new Uint8Array(pad).fill(0x55), pool.wblob]); if (u.length === size) break; pad += size - u.length; }
  if (u.length !== size) throw new Error('worker unlocking size');
  return u;
}

// UTXO references: {txid (32 B, as libauth's outpointTransactionHash: display order), vout, value}
const inp = (o, unlockingBytecode) => ({outpointTransactionHash: Uint8Array.from(o.txid), outpointIndex: o.vout, sequenceNumber: 0, unlockingBytecode});
const opOf = (tag) => ({txid: Buffer.from(hash256(Buffer.from(tag))), vout: 0});

// genesis outputs: D (output 0) and W (output 1), mutable NFTs of CAT
export function genesisOutputs(pool, {dValue = 100_000n, wValue = 100_000n, d = new DState(), w = new WState()} = {}) {
  return [
    {lockingBytecode: pool.Dlocking, valueSatoshis: dValue, token: tokenOf(pool.CAT, d.commitment())},
    {lockingBytecode: pool.Wlocking, valueSatoshis: wValue, token: tokenOf(pool.CAT, w.commitment())},
  ];
}

// deposit: D (input 0) + a funding input; outputs D' and change. t: tamper hooks {items(items), out0(o), tx(tx)}
export function depositTx(pool, {d, dUtxo, fund = {...opOf('fund'), value: 2_000_000n}, C, fee = 2_000n, t = {}}) {
  let items = [C, numBytes(d.len), d.chain, pool.Dredeem];
  if (t.items) items = t.items(items);
  const d2 = d.deposit(C);
  let out0 = {lockingBytecode: pool.Dlocking, valueSatoshis: dUtxo.value + pool.D + pool.FEE, token: tokenOf(pool.CAT, d2.commitment())};
  if (t.out0) out0 = t.out0(out0);
  const sourceOutputs = [
    {lockingBytecode: pool.Dlocking, valueSatoshis: dUtxo.value, token: tokenOf(pool.CAT, d.commitment())},
    {lockingBytecode: FUND_LOCKING, valueSatoshis: fund.value},
  ];
  const outputs = [out0, {lockingBytecode: FUND_LOCKING, valueSatoshis: fund.value - pool.D - pool.FEE - fee}];
  let tx = {transaction: {version: 2, locktime: 0, inputs: [inp(dUtxo, pushes(items)), inp(fund, FUND_UNLOCK)], outputs}, sourceOutputs};
  if (t.tx) tx = t.tx(tx) ?? tx;
  return {...tx, d2, bytes: encodeTransaction(tx.transaction).length};
}

// flush: D (0), W (1), workers (2..7); outputs D', W', keeper. t: {wit(wit), io(IO), dItems(items), outputs(o), tx(tx), sizes}
export function flushTx(pool, {d, w, dUtxo, wUtxo, workers, plan = flushPlan(d, w), keeperFee = 50_000n, t = {}}) {
  let wit = {...plan.wit};
  if (t.wit) wit = t.wit(wit) ?? wit;
  let IO = [...plan.IO];
  if (t.io) IO = t.io(IO) ?? IO;
  let dItems = [wit.LV, wit.FR, numBytes(wit.count), wit.MID, wit.RING, pool.fblob, pool.Dredeem];
  if (t.dItems) dItems = t.dItems(dItems);
  const wk = workers ?? [0, 1, 2, 3, 4, 5].map((i) => ({...opOf('worker' + i), value: WORKER_VALUE}));
  const sourceOutputs = [
    {lockingBytecode: pool.Dlocking, valueSatoshis: dUtxo.value, token: tokenOf(pool.CAT, d.commitment())},
    {lockingBytecode: pool.Wlocking, valueSatoshis: wUtxo.value, token: tokenOf(pool.CAT, w.commitment())},
    ...wk.map((x) => ({lockingBytecode: pool.WORKER, valueSatoshis: x.value})),
  ];
  const inputs = [inp(dUtxo, pushes(dItems)), inp(wUtxo, pushes([pool.Wredeem])), ...wk.map((x, i) => inp(x, workerUnlocking(pool, IO[i], (t.sizes ?? WORKER_SIZES)[i])))];
  const moved = BigInt(BATCH) * pool.D, fees = BigInt(BATCH) * pool.FEE;
  let outputs = [
    {lockingBytecode: pool.Dlocking, valueSatoshis: dUtxo.value - moved - fees, token: tokenOf(pool.CAT, plan.d2.commitment())},
    {lockingBytecode: pool.Wlocking, valueSatoshis: wUtxo.value + moved, token: tokenOf(pool.CAT, plan.w2.commitment())},
    {lockingBytecode: FUND_LOCKING, valueSatoshis: fees + wk.reduce((a, x) => a + x.value, 0n) - keeperFee},
  ];
  if (t.outputs) outputs = t.outputs(outputs) ?? outputs;
  let tx = {transaction: {version: 2, locktime: 0, inputs, outputs}, sourceOutputs};
  if (t.tx) tx = t.tx(tx) ?? tx;
  return {...tx, plan, bytes: encodeTransaction(tx.transaction).length};
}

// one withdrawal from the W state with the stand-in R100 (w/wtx.mjs withdrawTx at the Q100 tail), for the battery
export const PAYOUT = Uint8Array.from([0x76, 0xa9, 0x14, ...sha256(Buffer.from('t9s1 recipient')).subarray(0, 20), 0x88, 0xac]);
export function withdrawTx100(pool, {state, wValue, head, wit, newNfRoot, t = {}}) {
  let headItems = [head.ROOT, head.NF, head.CTXW];
  if (t.headPushes) headItems = t.headPushes(headItems);
  let wItems = [wit.S, wit.B, numBytes(wit.L), wit.HS, numBytes(wit.slot), pool.redeem];
  if (t.wPushes) wItems = t.wPushes(wItems);
  let commitment = encodeW({...state, nfRoot: newNfRoot});
  if (t.commitment) commitment = t.commitment(commitment);
  const inCommit = encodeW(state);
  const sourceOutputs = [
    {lockingBytecode: pool.R, valueSatoshis: 2_000n},
    {lockingBytecode: pool.locking, valueSatoshis: wValue, token: tokenOf(pool.CAT, inCommit)},
  ];
  const inputs = [
    {outpointTransactionHash: new Uint8Array(32).fill(0x91), outpointIndex: 0, sequenceNumber: 0, unlockingBytecode: pushes(headItems)},
    {outpointTransactionHash: new Uint8Array(32).fill(0x92), outpointIndex: 0, sequenceNumber: 0, unlockingBytecode: pushes(wItems)},
  ];
  let outputs = [
    {lockingBytecode: pool.locking, valueSatoshis: wValue - pool.D, token: tokenOf(pool.CAT, commitment)},
    {lockingBytecode: PAYOUT, valueSatoshis: pool.D - 3_000n},
  ];
  if (t.outputs) outputs = t.outputs(outputs);
  const transaction = {version: 2, locktime: 0, inputs, outputs};
  return {transaction, sourceOutputs, bytes: encodeTransaction(transaction).length};
}

// every input on a VM (+ whole-tx verification); op-cost BCHN-adjusted by the OP_DEFINE bodies of each input
export function defineBytesOf(pool, role) {
  if (role === 'D-flush') return pool.fblob.length + pool.fblobLevelFn;
  if (role === 'worker') return pool.wblob.length + pool.compressLen;
  return 0;
}
export function runTx(tx, vm = 'bchStd', {roles = [], pool} = {}) {
  const ins = tx.transaction.inputs.map((x, i) => {
    const r = evaluate(vm, null, null, {inputIndex: i, sourceOutputs: tx.sourceOutputs, transaction: tx.transaction});
    const u = x.unlockingBytecode.length, def = pool && roles[i] ? defineBytesOf(pool, roles[i]) : 0;
    return {role: roles[i], accepted: r.accepted, error: r.error ? String(r.error) : undefined, opCost: r.opCost, opBchnAdj: r.opCost + def, unlocking: u, budget: (41 + u) * 800,
      pct: +(100 * (r.opCost + def) / ((41 + u) * 800)).toFixed(2)};
  });
  const v = VMS[vm].verify({sourceOutputs: tx.sourceOutputs, transaction: tx.transaction});
  return {ins, tx: v === true ? true : String(v), bytes: encodeTransaction(tx.transaction).length, ok: v === true && ins.every((x) => x.accepted && x.opBchnAdj <= x.budget)};
}
export const txidOf = (tx) => Buffer.from(hash256(encodeTransaction(tx.transaction)));   // internal order
export {MAX_COUNT, K_LOG};
