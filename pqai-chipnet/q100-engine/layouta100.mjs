// Q100 STEP 7 (r100): the layout-a' plan/witness/tx builders, digest-parameterized.
// digest 32 = the t-8 path, BYTE-IDENTICAL to ../r/layouta.mjs (the GATE-1 regression oracle); digest 40 = the
// 14 public values ROOT[5] || NF[5] || CTX[4] (the pis slices) + plan.ds threaded to the encoder and the program.
// The withdrawal-tx plan that pairs the ds=0/ds=1 runs is row 8's lane; here each proof grades as its own plan.
import {encodeTransaction, hash256} from '@bitauth/libauth';
import {createHash} from 'node:crypto';
import {buildA, threadCommit} from './gena100.mjs';
import {encodeA, partsOf} from './modela100.mjs';
import {pushes, VMS, evaluate} from '../../pq-stark-batch/onchain/vm.mjs';

export const CATEGORY = Buffer.from(hash256(Uint8Array.from(Buffer.from('pq-stark-batch/thread category (test genesis outpoint)'))));
const M64 = (1n << 64n) - 1n;
const u64s = (xs) => Buffer.concat(xs.map((x) => { const b = Buffer.alloc(8); b.writeBigUInt64LE(((x % (1n << 64n)) + (1n << 64n)) & M64); return b; }));

// counts: per transaction, the number of queries of each QRY input, e.g. [[3, 3, 3, 3, 3, 3, 3], [3]]
export function makePlanA(vk, counts, {nc = 2, ctx, w = false, wCategory, ds, pair = false} = {}) {
  let q = 0;
  const txs = counts.map((cs) => ({qry: cs.map((n) => { const r = [q, q + n]; q += n; return r; })}));
  if (q !== vk.Q) throw new Error(`plan covers ${q} of ${vk.Q} queries`);
  if (pair && txs.length !== 4) throw new Error('pair plan: exactly 4 transactions');
  return {txs, nc, parts: partsOf(vk, nc), ...(txs.length > 1 ? {thread: {category: CATEGORY}} : {}), ...(ctx ? {ctx} : {}), ...(w ? {w: true} : {}), ...(w && wCategory ? {wCategory: Buffer.from(wCategory)} : {}), ...(ds !== undefined ? {ds} : {}), ...(pair ? {pair: true} : {})};
}

const cache = new Map();
export function programA(vk, pis, plan, opts = {}) {
  const key = JSON.stringify([vk.SO.batch.toString('hex'), vk.Q, vk.qpow, vk.capHeight, vk.h, plan.txs, plan.nc, plan.parts, plan.ctx ?? 'tx', !!plan.w, plan.ds ?? 0, !!plan.pair, opts,
    plan.wCategory ? Buffer.from(plan.wCategory).toString('hex') : null, plan.thread?.category ? Buffer.from(plan.thread.category).toString('hex') : null]);
  if (!cache.has(key)) cache.set(key, buildA(vk, pis, plan, opts));
  return cache.get(key);
}

// witnesses: per transaction, per input, the pushed items (bottom first). The pair plan serves BOTH proofs with
// ONE program: txs 0/1 push proof A's items, txs 2/3 push proof B's (encs = [encA, encB]; a single enc = non-pair).
// The ACC (the CODE inputs' accumulator pushes) rides the OPENER txs only (slot 0 and slot 2).
export function witnessesA(vk, plan, pg, encs, pis) {
  const hl = vk.h / 8;
  const m = vk.m1n ?? 1;
  const root = u64s(pis.slice(0, hl));
  const nfs = Array.from({length: m}, (_, i) => u64s(pis.slice(hl * (1 + i), hl * (2 + i))));
  const ctx = u64s(pis.slice(hl * (1 + m), hl * (1 + m) + 4));
  const tailMap = (k) => (k === 'ROOT' ? root : k === 'CTXW' ? ctx : m === 1 && k === 'NF' ? nfs[0] : /^NF[0-9]+$/.test(k) ? nfs[+k.slice(2)] : undefined);
  return plan.txs.map((tx, t) => {
    const opener = t === 0 || (plan.pair && t === 2);
    const enc = plan.pair ? encs[t >> 1] : encs;
    const wit = [
      pg.hItems.map(([k]) => (tailMap(k) ?? enc.PT[k])),
      ...pg.code.map((c, j) => (pg.padW ? (opener ? [c, Buffer.alloc(pg.padW[j]), enc.ACC[j]] : [c, Buffer.alloc(pg.padW[j])]) : (opener ? [c, enc.ACC[j]] : [c]))),
      (pg.padF ? [enc.PT.FIN, enc.TBL, Buffer.alloc(pg.padF)] : [enc.PT.FIN, enc.TBL]),
      ...tx.qry.map(([lo, hi]) => { const it = []; for (let q = lo; q < hi; q++) it.push(enc.L[q], enc.PTH[q]); if (pg.padQ) it.push(Buffer.alloc(pg.padQ)); return it; }),
    ];
    // the baton input (the trivial role; the pad buys the op budget). N = 1 keeps the deployed row-8 shape
    // (9,990 B); the m1n4 pair's tx2 busts the 100-KB whole-tx gate with it - the baton's measured op is only
    // 0.36M, so a 1,024-B pad (852K budget) is ample for m1n >= 4.
    if (plan.pair && t === 2) wit.push([Buffer.alloc((vk.m1n ?? 1) >= 4 ? 1_024 : 9_990)]);
    return wit;
  });
}

// transactions: every input locked by R; values are test fixtures (the note of 1,000,000 sat sits in the final
// transaction; the fee is about 1 sat/B)
export function txsA(plan, pg, wit, G, outputs, {commitments, w, receipt} = {}) {
  const T = plan.txs.length, CAT = plan.thread?.category, PAIR = !!plan.pair;
  // libauth's token.category is in user-facing (reversed) order; the VM pushes the internal order (= CAT)
  const tok = (capability, commitment = new Uint8Array(0)) => ({amount: 0n, category: Uint8Array.from(CAT).reverse(), nft: {capability, commitment: Uint8Array.from(commitment)}});
  if (PAIR) {
    // the pair wiring: tx0 in0 = the baton, out0 = the baton, out1 = NFT_1A = threadCommit(G_A, 1), out2 =
    // NFT_2B = the statement receipt; tx1 in0 = NFT_1A; tx2 in0 = NFT_2B, in_last = the baton, out0 = the baton,
    // out1 = NFT_3B = threadCommit(G_B, 3); tx3 in0 = NFT_3B (+ the W at the last slot).
    const GA = Array.isArray(G) ? G[0] : G, GB = Array.isArray(G) ? G[1] : G;
    const nft = (c) => tok('none', c);
    const baton = () => tok('minting');
    const R = pg.redeem;
    return wit.map((inputs, t) => {
      const unl = inputs.map((items) => pushes(items));
      const final = t === T - 1;
      const carrier = (value = 2_000n, token) => ({lockingBytecode: R, valueSatoshis: value, ...(token ? {token} : {})});
      const sourceOutputs = unl.map((_, i) => {
        if (t === 0) return carrier(200_000n, i === 0 ? baton() : undefined);
        if (t === 1) return carrier(5_000n, i === 0 ? nft(threadCommit(GA, 1)) : undefined);
        if (t === 2) return carrier(5_000n, i === 0 ? nft(receipt) : (i === unl.length - 1 ? baton() : undefined));
        return carrier(5_000n, i === 0 ? nft(threadCommit(GB, 3)) : undefined);
      });
      let outs;
      if (final) outs = outputs;
      else if (t === 0) outs = [carrier(5_000n, baton()), carrier(5_000n, nft(threadCommit(GA, 1))), carrier(5_000n, nft(receipt)), ...Array.from({length: unl.length - 3}, () => carrier(5_000n))];
      else if (t === 1) outs = Array.from({length: unl.length}, () => carrier(5_000n));
      // the W rides tx3, not tx2 - the +plan.w phantom slot here emitted one 5,000-sat carrier MORE than tx2's
      // inputs summed, so the whole-tx verify failed the value-sum check on tx2 since row 8 (the per-input gate
      // never saw it: R carries no value checks). Fixed: exactly unl.length outputs.
      else outs = [carrier(5_000n, baton()), carrier(5_000n, nft(threadCommit(GB, 3))), ...Array.from({length: Math.max(0, unl.length - 2)}, () => carrier(5_000n))];
      const txIns = unl.map((u, i) => ({outpointTransactionHash: new Uint8Array(32).fill(0x70 + t), outpointIndex: i, sequenceNumber: 0, unlockingBytecode: u}));
      if (final && plan.w && w) {
        const u = pushes(w.items); unl.push(u);
        txIns.push({outpointTransactionHash: w.outpoint ?? new Uint8Array(32).fill(0x57), outpointIndex: w.outpointIndex ?? 0, sequenceNumber: 0, unlockingBytecode: u});
        sourceOutputs.push({lockingBytecode: w.locking, valueSatoshis: w.value, token: w.token});
      }
      const transaction = {version: 2, locktime: 0, inputs: txIns, outputs: outs};
      return {transaction, sourceOutputs, unl, txBytes: encodeTransaction(transaction).length};
    });
  }
  return wit.map((inputs, t) => {
    const unl = inputs.map((items) => pushes(items));
    const final = t === T - 1;
    const sourceOutputs = unl.map((_, i) => {
      let value = 2_000n;
      if (final && !plan.w && i === (T > 1 ? 1 : 0)) value = 1_000_000n;
      if (!final && i === 0) value = 200_000n;
      if (T > 1 && final && i === 0) value = 5_000n;
      const token = CAT && i === 0 ? (t === 0 ? tok('minting') : tok('none', commitments?.[t] ?? threadCommit(G, t))) : undefined;
      return {lockingBytecode: pg.redeem, valueSatoshis: value, ...(token ? {token} : {})};
    });
    const outs = final ? outputs
      // M1-N (T > 2): ONLY the opener emits the thread (the baton + the T-1 commits) - the middle txs burn
      // their in0 commit NFT and must emit tokenless carriers (the middle-kind HEAD checks exactly that, and a
      // minting-capability output requires a spent minting input of the same category). T = 2 unchanged.
      : t === 0
        ? [{lockingBytecode: pg.redeem, valueSatoshis: 5_000n, token: tok('minting')}, ...Array.from({length: T - 1}, (_, k) => ({lockingBytecode: pg.redeem, valueSatoshis: 5_000n, token: tok('none', commitments?.[k + 1] ?? threadCommit(G, k + 1))}))]
        : Array.from({length: T}, () => ({lockingBytecode: pg.redeem, valueSatoshis: 5_000n}));
    const txIns = unl.map((u, i) => ({outpointTransactionHash: new Uint8Array(32).fill(0x70 + t), outpointIndex: i, sequenceNumber: 0, unlockingBytecode: u}));
    if (final && plan.w && w) {
      // the W-state input (its own outpoint: w.outpoint, default a fixed test hash)
      const u = pushes(w.items); unl.push(u);
      txIns.push({outpointTransactionHash: w.outpoint ?? new Uint8Array(32).fill(0x57), outpointIndex: w.outpointIndex ?? 0, sequenceNumber: 0, unlockingBytecode: u});
      sourceOutputs.push({lockingBytecode: w.locking, valueSatoshis: w.value, token: w.token});
    }
    const transaction = {version: 2, locktime: 0, inputs: txIns, outputs: outs};
    return {transaction, sourceOutputs, unl, txBytes: encodeTransaction(transaction).length};
  });
}

// one proof: encode, witnesses, transactions
export function spendA(vk, plan, proof, pis, outputs, opts = {}, mutate) {
  const pg = programA(vk, pis, plan, opts.gen ?? {});
  const enc = encodeA(vk, proof, pis, plan.parts, plan.ds);
  let wit = witnessesA(vk, plan, pg, enc, pis);
  if (mutate) wit = mutate(wit, enc, pg) ?? wit;
  const txs = txsA(plan, pg, wit, opts.G ?? enc.G, outputs, opts);
  return {pg, enc, wit, txs};
}

// THE PAIR WITHDRAWAL (row 8): both proofs through ONE program — txs 0/1 carry proof A (ds 0), txs 2/3 carry
// proof B (ds 1); the thread carries the baton (mint -> returned -> re-held at tx2 -> returned), the G-receipts
// (NFT_1A/NFT_3B) and the statement receipt (NFT_2B); the W rides the final tx.
export function spendPair(vk, plan, proofA, proofB, pis, outputs, opts = {}) {
  if (!plan.pair) throw new Error('spendPair: a pair plan');
  const pg = programA(vk, pis, plan, opts.gen ?? {});
  const encA = encodeA(vk, proofA, pis, plan.parts, 0);
  const encB = encodeA(vk, proofB, pis, plan.parts, 1);
  const wit = witnessesA(vk, plan, pg, [encA, encB], pis);
  const txs = txsA(plan, pg, wit, [encA.G, encB.G], outputs, {...opts, receipt: receiptOf(pis)});
  return {pg, encA, encB, wit, txs};
}
// the statement receipt commitment: 2 || SHA256(TTAG || ROOT || NF || CTXW || 2) — the JS side of gena100's RCPT
export function receiptOf(pis) {
  // the JS side of gena100's RCPT: 2 || SHA256(TTAG || ROOT || NF_0..NF_{N-1} || CTXW || 2) — a SINGLE SHA-256
  // (the script's op is OP_SHA256; libauth's hash256 helper is the DOUBLE hash — the measured mismatch class).
  // N derives from the lane count (9 + 5N at digest 40): N = 1 is the deployed single-note shape.
  const TTAG = Buffer.from('pq-stark-batch/thread');
  const m = (pis.length - 9) / 5;
  const parts = [TTAG, u64s(pis.slice(0, 5))];
  for (let i = 0; i < m; i++) parts.push(u64s(pis.slice(5 + 5 * i, 10 + 5 * i)));
  parts.push(u64s(pis.slice(5 + 5 * m, 9 + 5 * m)), Buffer.from([2]));
  const h = createHash('sha256').update(Buffer.concat(parts)).digest();
  return Buffer.concat([Buffer.from([2]), h]);
}

// every input of a transaction on a VM; stopAtReject: stop at the first rejecting input
export function evaluateTxA(tx, vmName, {stopAtReject = false} = {}) {
  const out = [];
  for (let i = 0; i < tx.transaction.inputs.length; i++) {
    const u = tx.transaction.inputs[i].unlockingBytecode.length;
    const r = evaluate(vmName, null, null, {inputIndex: i, sourceOutputs: tx.sourceOutputs, transaction: tx.transaction});
    out.push({...r, unlocking: u, budget: (41 + u) * 800});
    if (stopAtReject && !r.accepted) break;
  }
  return out;
}
export const verifyTxA = (tx, vmName) => VMS[vmName].verify({transaction: tx.transaction, sourceOutputs: tx.sourceOutputs});
