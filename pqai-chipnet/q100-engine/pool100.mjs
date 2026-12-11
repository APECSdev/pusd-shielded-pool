// PQAI Q100 row 8: the pool side of the PAIR withdrawal (the r/pool.mjs port at digest 40) — the W-state input
// and output 0 of the FINAL transaction (tx3 of the 4-tx pair plan), from a W state held in JS.
//   W      makePool100({R: the ONE program's redeem, nIn: tx3's input count, wIdx: tx3's last index})
//   tail   [['ROOT', 40], ['NF', 40], ['CTXW', 32]] — the Q100 HEAD tail contract (S1's tail, widened)
// The ring leaves are the 40-B epoch roots; the SMT/ring node hashes stay SHA-256 (32 B — only the M1 digests
// widened). The bench-vector gates use a SYNTHETIC ring (the vector's ROOT at slot 0) — the vectors are proven
// over the prover's own witness5 secrets, not genesis notes; the real genesis rides the rehearsal.
import {encodeTransaction, hash256} from '@bitauth/libauth';
import {buildW, D_DEFAULT} from '../w/wcov.mjs';
import {tokenOf, CATEGORY} from '../w/wtx.mjs';
import {SMT, Z40, encodeW, keyOf, ringPath, ringRoot, walk, sha256} from '../w/smt.mjs';
import {p2sh32} from '../p2/vm.mjs';
import {numBytes} from '../p2/lib/asm.mjs';
import {lanes5} from './p12gl.mjs';

export const D = D_DEFAULT, PHI = 50_000n;
export const TAIL100 = [['ROOT', 40], ['NF', 40], ['CTXW', 32]];
export const payoutLocking = (k) => Uint8Array.from([0x76, 0xa9, 0x14, ...sha256(Buffer.from(`q100 pair recipient ${k}`)).subarray(0, 20), 0x88, 0xac]);
export const payoutsFor = (k) => [{lockingBytecode: payoutLocking(k), valueSatoshis: D - PHI}];

export function makePool100({R, CAT = CATEGORY, D: DD = D_DEFAULT, nIn, wIdx}) {
  if (!R) throw new Error('R required');
  const HR = sha256(R);
  const redeem = buildW({HR, CAT, D: DD, nIn, wIdx, tail: TAIL100});
  return {R, CAT, D: DD, nIn, wIdx, HR, redeem, locking: p2sh32(redeem)};
}
export function poolOf100(pg) {
  if (pg.wIdx === null || pg.wIdx === undefined) throw new Error('plan without the W slot');
  return makePool100({R: pg.redeem, nIn: pg.inCount[pg.inCount.length - 1], wIdx: pg.wIdx});
}
// the bench-vector genesis state: the vector's ROOT at ring slot 0 (the rehearsal carries the real genesis)
export function genesisStatePair(rootLanes, value = 100n * D) {
  const slots = Array.from({length: 16}, (_, i) => (i === 0 ? lanes5(rootLanes) : Z40));   // uniform 40-B ring leaves
  return {keys: [], slots, histRoot: ringRoot(slots), epoch: 2, value, outpoint: Buffer.alloc(32, 0x57), index: 0};
}
export const smtOf = (keys) => { const t = new SMT(); for (const k of keys) t.insert(k); return t; };
export const nfRootOf = (st) => smtOf(st.keys).root();
export const commitmentOf = (st) => encodeW({nfRoot: nfRootOf(st), histRoot: st.histRoot, epoch: st.epoch});

// the W input + output 0 for a withdrawal of NF (lanes) against ROOT (lanes) from state st (r/pool.mjs's shape)
export function wSpend100(pool, st, rootLanes, nfLanes, t = {}) {
  const NF = lanes5(nfLanes), K = keyOf(NF), ROOT = lanes5(rootLanes);
  let slot = st.slots.findIndex((x) => Buffer.from(x).equals(ROOT));
  if (t.slot !== undefined) slot = t.slot; else if (slot < 0) slot = 0;
  const smt = smtOf(st.keys), p = smt.path(K);
  const wk = walk(K, p.bitmap, p.sibs);
  const present = smt.has(K);
  const newRoot = present ? smt.root() : wk.new;
  let items = [p.sibs, p.bitmap, numBytes(p.L), ringPath(st.slots, slot), numBytes(slot), pool.redeem];
  if (t.wItems) items = t.wItems(items);
  let out0 = {lockingBytecode: pool.locking, valueSatoshis: st.value - pool.D, token: tokenOf(pool.CAT, encodeW({nfRoot: newRoot, histRoot: st.histRoot, epoch: st.epoch}))};
  if (t.out0) out0 = t.out0(out0);
  return {
    w: {locking: pool.locking, items, value: st.value, token: tokenOf(pool.CAT, commitmentOf(st)), outpoint: st.outpoint, outpointIndex: st.index},
    out0, K, present, slot,
  };
}
// the next state after a confirmed final tx (its output 0)
export function nextState(st, K, tx) {
  const txid = Buffer.from(hash256(encodeTransaction(tx.transaction))).reverse();
  return {...st, keys: [...st.keys, K], value: st.value - D, outpoint: Buffer.from(txid).reverse(), index: 0};
}
