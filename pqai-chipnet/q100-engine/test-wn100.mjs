#!/usr/bin/env node
// M1-N pool-layer gate: the W covenant's N-insert branch (wcov buildW N + pool100 wSpendN).
//   1. N=1 byte-identity: the new buildW vs the pre-m1n wcov (../w/wcov.prev.mjs, staged for this run) — the
//      deployed single-walk bytes unchanged.
//   2. The honest N=2 and N=4 withdrawals ACCEPT on both VMs (the chained absence walks + the ring + the value drop
//      N*D).
//   3. The negative classes REJECT: the duplicated NF (the pairwise check), the stale-chain witness (every walk
//      against the untouched tree — the O-chain check), an already-present key (the O_0 check), the value underpay
//      (out0 dropping only D instead of N*D).
//   4. The state advance (nextStateN) chains: a second withdrawal from the advanced state ACCEPTS.
import {pushes, evaluate} from '../p2/vm.mjs';
import {buildW} from '../w/wcov.mjs';
import {sha256, keyOf, encodeW, walk} from '../w/smt.mjs';
import {CATEGORY, tokenOf} from '../w/wtx.mjs';
import {numBytes} from '../p2/lib/asm.mjs';
import {makePool100, genesisStatePair, wSpendN, nextStateN, commitmentOf, smtOf, nfRootOf} from './pool100.mjs';
import {lanes5} from './p12gl.mjs';

const R = Uint8Array.from(sha256(Buffer.from('test-wn100 stand-in R')));
const both = (tx) => {
  const a = evaluate('bchStd', null, null, {inputIndex: 1, sourceOutputs: tx.sourceOutputs, transaction: tx.transaction});
  const b = evaluate('bchCons', null, null, {inputIndex: 1, sourceOutputs: tx.sourceOutputs, transaction: tx.transaction});
  return {ok: a.accepted && b.accepted, err: a.error ?? b.error};
};
const lanes = (x) => [BigInt(x), BigInt(x) + 1n, BigInt(x) + 2n, BigInt(x) + 3n, BigInt(x) + 4n];
const tokenOfCat = (pool, c) => ({amount: 0n, category: Uint8Array.from(pool.CAT).reverse(), nft: {capability: 'mutable', commitment: Uint8Array.from(c)}});

// 1. N=1 byte-identity (when the prev module is staged for the comparison run)
try {
  const {buildW: old} = await import('../w/wcov.prev.mjs');
  const args = {HR: sha256(R), CAT: CATEGORY, D: 1_000_000n, nIn: 2, wIdx: 1, tail: [['ROOT', 40], ['NF', 40], ['CTXW', 32]]};
  const a = Buffer.from(old(args)).toString('hex'), b = Buffer.from(buildW(args)).toString('hex');
  console.log(a === b ? `1. N=1 byte-identity: GREEN (${b.length / 2} B redeem)` : '1. N=1 byte-identity: DIFF!');
  if (a !== b) process.exitCode = 1;
} catch (e) { if (String(e).includes('wcov.prev')) console.log('1. N=1 byte-identity: SKIPPED (no prev module staged)'); else throw e; }

const mk = (pool, st, headItems, wItems, out0) => ({
  sourceOutputs: [
    {lockingBytecode: pool.R, valueSatoshis: 2_000n},
    {lockingBytecode: pool.locking, valueSatoshis: st.value, token: tokenOfCat(pool, commitmentOf(st))},
  ],
  transaction: {version: 2, locktime: 0, inputs: [
    {outpointTransactionHash: new Uint8Array(32).fill(0x91), outpointIndex: 0, sequenceNumber: 0, unlockingBytecode: pushes(headItems)},
    {outpointTransactionHash: st.outpoint, outpointIndex: st.index, sequenceNumber: 0, unlockingBytecode: pushes(wItems)},
  ], outputs: [out0, {lockingBytecode: Uint8Array.from([0x51]), valueSatoshis: pool.D * BigInt(pool.N) - 3_000n}]},
});
const headOf = (rootLanes, nfs) => [lanes5(rootLanes), ...nfs.map(lanes5), Buffer.alloc(32, 0x5a)];

for (const N of [2, 4]) {
  const pool = makePool100({R, nIn: 2, wIdx: 1, N});
  const rootLanes = [7n, 7n, 7n, 7n, 7n];
  const st = genesisStatePair(rootLanes);
  const nfs = Array.from({length: N}, (_, i) => lanes(101n + 1000n * BigInt(i)));

  // 2. the honest withdrawal
  const ws = wSpendN(pool, st, rootLanes, nfs);
  const r = both(mk(pool, st, headOf(rootLanes, nfs), ws.w.items, ws.out0));
  console.log(`2. honest N=${N}: ${r.ok ? 'ACCEPT (both VMs)' : 'REJECT (BAD): ' + r.err} — W unl ${pushes(ws.w.items).length} B, redeem ${pool.redeem.length} B`);
  if (!r.ok) process.exitCode = 1;

  // 4. the state advance + a second withdrawal from the advanced state
  const st2 = nextStateN(st, ws.Ks, {transaction: mk(pool, st, headOf(rootLanes, nfs), ws.w.items, ws.out0).transaction});
  const nfs2 = Array.from({length: N}, (_, i) => lanes(101n + 5000n + 1000n * BigInt(i)));
  const ws2 = wSpendN(pool, st2, rootLanes, nfs2);
  const r2 = both(mk(pool, st2, headOf(rootLanes, nfs2), ws2.w.items, ws2.out0));
  console.log(`   state advance + withdrawal 2: ${r2.ok ? 'ACCEPT (both VMs)' : 'REJECT (BAD): ' + r2.err} — value ${st2.value} -> ${st2.value - pool.D * BigInt(N)}`);
  if (!r2.ok) process.exitCode = 1;

  // 3a. the duplicated NF — the pairwise distinctness check must bite (hand-built witness: the honest paths for the DISTINCT keys, NF_1's bytes = NF_0's)
  {
    const base = smtOf(st.keys);
    const Ks = nfs.map((nf) => keyOf(lanes5(nf)));
    const trips = Ks.map((K) => base.path(K));
    // insert sequentially for the honest chain items, but the HEAD carries NF_1 = NF_0
    const items = [];
    const smt2 = smtOf(st.keys);
    for (const K of Ks) { const p = smt2.path(K); items.push(p.sibs, p.bitmap, numBytes(p.L)); smt2.insert(K); }
    const tail3 = ws.w.items.slice(-3);
    const dupHead = [lanes5(rootLanes), ...nfs.map((nf, i) => lanes5(i === 1 ? nfs[0] : nf)), Buffer.alloc(32, 0x5a)];
    const finalRoot = smt2.root();
    const out0 = {lockingBytecode: pool.locking, valueSatoshis: st.value - pool.D * BigInt(N), token: tokenOfCat(pool, encodeW({nfRoot: finalRoot, histRoot: st.histRoot, epoch: st.epoch}))};
    const rd = both(mk(pool, st, dupHead, [...items, ...tail3], out0));
    console.log(`3a. duplicated NF (N=${N}): ${rd.ok ? 'ACCEPTED (BAD!!)' : 'REJECTED — ' + String(rd.err).slice(0, 46)}`);
    if (rd.ok) process.exitCode = 1;
    void trips;
  }

  // 3b. the stale-chain witness — EVERY path taken against the untouched tree (walk 1+ compute stale roots)
  {
    const base = smtOf(st.keys);
    const Ks = nfs.map((nf) => keyOf(lanes5(nf)));
    const trips = Ks.map((K) => base.path(K));   // all pre-insert: the O-chain must fail
    const items = [...trips.flatMap((p) => [p.sibs, p.bitmap, numBytes(p.L)]), ...ws.w.items.slice(-3)];
    const staleWalks = Ks.map((K, i) => walk(K, trips[i].bitmap, trips[i].sibs));
    const finalRoot = staleWalks[staleWalks.length - 1].new;
    const out0 = {lockingBytecode: pool.locking, valueSatoshis: st.value - pool.D * BigInt(N), token: tokenOfCat(pool, encodeW({nfRoot: finalRoot, histRoot: st.histRoot, epoch: st.epoch}))};
    const rs = both(mk(pool, st, headOf(rootLanes, nfs), items, out0));
    console.log(`3b. stale-chain witness (N=${N}): ${rs.ok ? 'ACCEPTED (BAD!!)' : 'REJECTED — ' + String(rs.err).slice(0, 46)}`);
    if (rs.ok) process.exitCode = 1;
  }

  // 3c. an already-present key — the state already carries K_0; the O_0 check must bite
  {
    const stP = {...st, keys: [keyOf(lanes5(nfs[0]))]};
    try {
      const wP = wSpendN(pool, stP, rootLanes, nfs);   // the JS honest path refuses (key present) - so build by hand
      void wP;
      console.log(`3c. already-present key (N=${N}): the JS built a witness for a present key (BAD)`);
      process.exitCode = 1;
    } catch {
      // the hand-built path: the membership path of the present key (the smtCode accepts a membership witness; O != root)
      const smtP = smtOf(stP.keys);
      const K0 = keyOf(lanes5(nfs[0]));
      const p0 = smtP.path(K0);   // for a present key the path's siblings give the WITH-membership root as `new`
      const rest = nfs.slice(1).map((nf) => keyOf(lanes5(nf)));
      const items = [p0.sibs, p0.bitmap, numBytes(p0.L)];
      const smtSeq = smtOf(stP.keys);
      for (const K of rest) { const p = smtSeq.path(K); items.push(p.sibs, p.bitmap, numBytes(p.L)); smtSeq.insert(K); }
      const w0 = walk(K0, p0.bitmap, p0.sibs);
      const finalRoot = w0.new;   // whatever the stale chain computes - the O_0 check must fire first
      const out0 = {lockingBytecode: pool.locking, valueSatoshis: stP.value - pool.D * BigInt(N), token: tokenOfCat(pool, encodeW({nfRoot: finalRoot, histRoot: stP.histRoot, epoch: stP.epoch}))};
      const rp = both(mk(pool, stP, headOf(rootLanes, nfs), [...items, ...ws.w.items.slice(-3)], out0));
      console.log(`3c. already-present key (N=${N}): ${rp.ok ? 'ACCEPTED (BAD!!)' : 'REJECTED — ' + String(rp.err).slice(0, 46)}`);
      if (rp.ok) process.exitCode = 1;
    }
  }

  // 3d. the value underpay — out0 drops only D
  {
    const out0U = {...ws.out0, valueSatoshis: st.value - pool.D};
    const ru = both(mk(pool, st, headOf(rootLanes, nfs), ws.w.items, out0U));
    console.log(`3d. value underpay D not N*D (N=${N}): ${ru.ok ? 'ACCEPTED (BAD!!)' : 'REJECTED — ' + String(ru.err).slice(0, 46)}`);
    if (ru.ok) process.exitCode = 1;
  }
}
console.log(process.exitCode ? 'W-N GATE: FAIL' : 'W-N GATE: GREEN');
