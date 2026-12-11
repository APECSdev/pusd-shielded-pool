// dbg-diff.mjs — differential: grade-pair100's PASSING shape, one variable at a time toward the driver's
import {readVector} from '../../pq-stark-batch/onchain/layoutn.mjs';
import {vkxA} from '../r100/modela100.mjs';
import {makePlanA, programA, spendPair, evaluateTxA} from '../r100/layouta100.mjs';
import {poolOf100, genesisStatePair, wSpend100, payoutsFor} from '../r100/pool100.mjs';
import {readFileSync} from 'node:fs';
import {hexToBin, binToHex, instantiateSecp256k1, hash160} from '@bitauth/libauth';

const S = JSON.parse(readFileSync('dry-state.json', 'utf8'));
const sec = JSON.parse(readFileSync('../chipnet/pqai-ops-wallet.json', 'utf8'));
const secp = await instantiateSecp256k1();
const PUB = secp.derivePublicKeyCompressed(hexToBin(sec.privateKeyHex.replace(/^0x/, '')));
const H160 = await hash160(PUB);
const MY_PAYOUTS = [{ lockingBytecode: Uint8Array.from([0x76, 0xa9, 0x14, ...H160, 0x88, 0xac]), valueSatoshis: 65_000n }];
const THR = hexToBin(S.threadCategory).reverse();
const CAT = hexToBin(S.poolCategory).reverse();

const run = (label, vfile, {payouts, gen, ring}) => {
  const v = readVector(vfile);
  const vk = vkxA(v);
  const pis = v.public_values.flat().map(BigInt);
  const plan = { ...makePlanA(vk, [[2,2,2],[2,2,2],[2,2,2],[2,2,2]], { nc: 3, ctx: 'witness', w: true, pair: true }) };
  if (gen?.nodeCategory) plan.thread = { category: gen.nodeCategory };
  const pg = programA(vk, pis, plan, { padBlobs: true, ...(gen ?? {}) });
  const pool = globalThis.POOL_OVERRIDE ? globalThis.POOL_OVERRIDE(pg) : poolOf100(pg);
  const st = ring(pis.slice(0, 5));
  const ws = wSpend100(pool, st, pis.slice(0, 5), pis.slice(5, 10));
  const sp = spendPair(vk, plan, Buffer.from(v.proofs[0].proof_hex, 'hex'), Buffer.from(v.proofs[1].proof_hex, 'hex'), pis, [ws.out0, ...payouts], { w: ws.w, gen: { padBlobs: true, ...(gen ?? {}) } });
  const rows = [];
  for (let t = 0; t < 4; t++) {
    const tx = sp.txs[t];
    const std = evaluateTxA(tx, 'bchStd', { stopAtReject: false });
    rows.push(`tx${t}: ${std.map((r, i) => `${i}:${r.accepted ? 'ok' : 'REJ@' + Math.round(100 * (r.opCost ?? 0) / ((41 + tx.transaction.inputs[i].unlockingBytecode.length) * 800))}%`).join(' ')}`);
  }
  console.log(`${label}:\n  ${rows.join('\n  ')}`);
};

// A: the harness baseline (known PASS)
run('A official vector / synthetic ring / bench payout / bench cats', '../prover/vectors/Q100/m1q100-pair-0-Q128.json',
  { payouts: payoutsFor(0), gen: undefined, ring: genesisStatePair });
// B: my payout (ctx mismatch expected) — where does it fail?
run('B official vector / MY payout (65k, wallet P2PKH)', '../prover/vectors/Q100/m1q100-pair-0-Q128.json',
  { payouts: MY_PAYOUTS, gen: undefined, ring: genesisStatePair });
// C: my categories only
run('C official vector / bench payout / MY cats', '../prover/vectors/Q100/m1q100-pair-0-Q128.json',
  { payouts: payoutsFor(0), gen: { nodeCategory: THR, pool: CAT }, ring: genesisStatePair });
// D: the FRESH vector + the synthetic ring + the bench payout (the ctx SHOULD fail if the head checks it)
run('D fresh vector / synthetic ring / bench payout', './pqai100-proof-note3-root0.json',
  { payouts: payoutsFor(0), gen: { nodeCategory: THR, pool: CAT }, ring: genesisStatePair });
// E: the FRESH vector + the synthetic ring + MY payout (the driver's shape except the ring)
run('E fresh vector / synthetic ring / MY payout', './pqai100-proof-note3-root0.json',
  { payouts: MY_PAYOUTS, gen: { nodeCategory: THR, pool: CAT }, ring: genesisStatePair });
// F: the REAL ring (slots 0,1 = roots 0,1), the driver's W value — the dbg-tx3b shape
import {ringRoot as rr, Z40} from '../w/smt.mjs';
import {WState} from '../d100/dpool100.mjs';
const realSt = () => {
  const S2 = JSON.parse(readFileSync('dry-state.json', 'utf8'));
  const w = new WState(); w.keys = S2.wState.keys.map(BigInt); w.slots = S2.wState.slots.map((x) => Buffer.from(x, 'hex')); w.epoch = S2.wState.epoch;
  return { keys: w.keys, slots: w.slots, histRoot: rr(w.slots), epoch: w.epoch, value: BigInt(S2.wValue), outpoint: hexToBin(S2.wOutpoint.txid), index: S2.wOutpoint.vout };
};
const zeroedSt = () => {
  const S2 = JSON.parse(readFileSync('dry-state.json', 'utf8'));
  const w = new WState(); w.keys = S2.wState.keys.map(BigInt); w.slots = S2.wState.slots.map((x) => Buffer.from(x, 'hex')); w.slots[1] = Buffer.from(Z40); w.epoch = S2.wState.epoch;
  return { keys: w.keys, slots: w.slots, histRoot: rr(w.slots), epoch: w.epoch, value: BigInt(S2.wValue), outpoint: hexToBin(S2.wOutpoint.txid), index: S2.wOutpoint.vout };
};
run('F fresh vector / REAL ring (2 roots) / MY payout', './pqai100-proof-note3-root0.json',
  { payouts: MY_PAYOUTS, gen: { nodeCategory: THR, pool: CAT }, ring: realSt });
run('G fresh vector / real ring but slots[1] = Z40', './pqai100-proof-note3-root0.json',
  { payouts: MY_PAYOUTS, gen: { nodeCategory: THR, pool: CAT }, ring: zeroedSt });
import {makePool100} from '../r100/pool100.mjs';
// H1: the driver's W covenant (MY CAT, D=100k) instead of poolOf100's (bench CAT, D=1M)
globalThis.POOL_OVERRIDE = (pg) => makePool100({ R: pg.redeem, CAT, D: 100_000n, nIn: pg.inCount[pg.inCount.length - 1], wIdx: pg.wIdx });
run('H1 fresh vector / makePool100(MY CAT, D=100k)', './pqai100-proof-note3-root0.json',
  { payouts: MY_PAYOUTS, gen: { nodeCategory: THR, pool: CAT }, ring: realSt });
// H2: bench CAT but D=100k
globalThis.POOL_OVERRIDE = (pg) => makePool100({ R: pg.redeem, D: 100_000n, nIn: pg.inCount[pg.inCount.length - 1], wIdx: pg.wIdx });
run('H2 fresh vector / makePool100(bench CAT, D=100k)', './pqai100-proof-note3-root0.json',
  { payouts: MY_PAYOUTS, gen: { nodeCategory: THR, pool: CAT }, ring: realSt });
// H3: MY CAT but D=1M
globalThis.POOL_OVERRIDE = (pg) => makePool100({ R: pg.redeem, CAT, nIn: pg.inCount[pg.inCount.length - 1], wIdx: pg.wIdx });
run('H3 fresh vector / makePool100(MY CAT, D=1M)', './pqai100-proof-note3-root0.json',
  { payouts: MY_PAYOUTS, gen: { nodeCategory: THR, pool: CAT }, ring: realSt });
globalThis.POOL_OVERRIDE = null;
