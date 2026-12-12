// the dcov100/dpool100 smoke: build the pool, one deposit, BATCH deposits + a flush; the root vs the offline tree
import {makePoolD, DState, WState, depositTx, flushTx, flushPlan, runTx, noteOf, noteLanes, withdrawTx100, WORKER_VALUE} from './dpool100.mjs';
import {lanes5} from '../r100/p12gl.mjs';
import {sha256, Z40, keyOf, ringPath} from '../w/smt.mjs';
import {tree, treeRoot, TREE_DEPTH} from '../r100/genesis100.mjs';
import {pushes} from '../p2/vm.mjs';
import {BATCH} from './dcov100.mjs';

const CAT = sha256(Buffer.from('pq-pool/S4 Q100 pool category (test genesis outpoint)'));
const pool = makePoolD({CAT});
console.log('sizes:', {Dredeem: pool.Dredeem.length, Wredeem: pool.Wredeem.length, flushBlob: pool.fblob.length, workerBlob: pool.wblob.length,
  workerLocking: pool.WORKER.length, compress: pool.compressLen, levelFn: pool.fblobLevelFn});

let d = new DState(), w = new WState();
let dUtxo = {txid: sha256(Buffer.from('op 0')), vout: 0, value: 100_000n + 16n * (pool.D + pool.FEE)};
let wUtxo = {txid: sha256(Buffer.from('op 1')), vout: 0, value: 100_000n};
const noteN = (i) => noteOf(noteLanes('q100s4 nk', i), noteLanes('q100s4 r', i));
const notes = [];

// one deposit
{
  const C = lanes5(noteN(0).leaf);
  const tx = depositTx(pool, {d, dUtxo, C, fund: {txid: sha256(Buffer.from('f0')), vout: 0, value: 2_000_000n}});
  const r = runTx(tx, 'bchStd', {roles: ['D-deposit', null], pool});
  console.log('deposit 1:', r.ok ? `ok ${r.bytes} B, D ${r.ins[0].opCost} op (${r.ins[0].pct}%)` : 'FAIL ' + JSON.stringify(r.ins[0].error).slice(0, 200));
  d = tx.d2; dUtxo = {txid: sha256(Buffer.from('op d')), vout: 0, value: tx.transaction.outputs[0].valueSatoshis};
  notes.push({...noteN(0), index: 0});
}
// 15 more + the flush
for (let i = 1; i < BATCH; i++) {
  const n = noteN(i);
  const tx = depositTx(pool, {d, dUtxo, C: lanes5(n.leaf), fund: {txid: sha256(Buffer.from('f' + i)), vout: 0, value: 2_000_000n}});
  const r = runTx(tx, 'bchStd', {roles: ['D-deposit', null], pool});
  if (!r.ok) throw new Error('deposit ' + i + ': ' + r.ins[0].error);
  d = tx.d2; dUtxo = {txid: sha256(Buffer.from('op d' + i)), vout: 0, value: tx.transaction.outputs[0].valueSatoshis};
  notes.push({...n, index: i});
}
{
  const plan = flushPlan(d, w);
  const tx = flushTx(pool, {d, w, dUtxo, wUtxo});
  const rs = runTx(tx, 'bchStd', {roles: ['D-flush', null, 'worker', 'worker', 'worker', 'worker', 'worker', 'worker'], pool});
  const rc = runTx(tx, 'bchCons', {roles: ['D-flush', null, 'worker', 'worker', 'worker', 'worker', 'worker', 'worker'], pool});
  const off = lanes5(treeRoot(tree(notes.map((x) => x.leaf))));
  console.log('flush:', rs.ok && rc.ok ? `ok ${rs.bytes} B (cons ok)` : 'FAIL');
  console.log('  per-input:', rs.ins.map((x) => `${x.role ?? x.i ?? '?'} ${x.opBchnAdj} op ${(x.pct)}%${x.accepted ? '' : ' REJECT: ' + String(x.error).slice(0, 80)}`).join(' | '));
  console.log('  root = offline tree:', off.equals(plan.rootBytes) ? 'YES' : 'NO');
  console.log('  IO sizes:', plan.IO.map((x) => x.length).join('/'), 'B; MID', plan.wit.MID.length, 'B; RING', plan.wit.RING.length, 'B');
  // a withdrawal against the new root (slot 0's sibling is Z40 — the ring-walk fix exercised)
  const note = notes[3];
  const NF = lanes5(note.nf), K = keyOf(NF);
  const smt = w.smt(), p = smt.path(K);
  const smt2 = w.smt(); smt2.insert(K);
  const w2 = plan.w2;   // the POST-flush W state: the ring slot 0 holds the new root, epoch 1
  const wd = withdrawTx100(pool, {state: {nfRoot: smt.root(), histRoot: w2.histRoot(), epoch: w2.epoch}, wValue: wUtxo.value + 16n * pool.D,
    head: {ROOT: plan.rootBytes, NF, CTXW: Buffer.alloc(32, 7)}, wit: {S: p.sibs, B: p.bitmap, L: p.L, HS: ringPath(w2.slots, 0), slot: 0}, newNfRoot: smt2.root()});
  const rw = runTx(wd, 'bchStd', {roles: [null, null], pool});
  console.log('withdrawal vs the flushed root (ring sib0 = Z40):', rw.ins[1].accepted ? `ok, W ${rw.ins[1].opCost} op (${rw.ins[1].pct}%)` : 'FAIL ' + String(rw.ins[1].error).slice(0, 160));
}
