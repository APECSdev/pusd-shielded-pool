// dbg-tx3.mjs — trace tx3's HEAD failure: rebuild the pair withdrawal from the saved fresh vector + state
import {readFileSync} from 'node:fs';
import {readVector} from '../../pq-stark-batch/onchain/layoutn.mjs';
import {vkxA} from '../r100/modela100.mjs';
import {makePlanA, programA, spendPair, evaluateTxA} from '../r100/layouta100.mjs';
import {wSpend100} from '../r100/pool100.mjs';
import {ringRoot} from '../w/smt.mjs';
import {ctxOf} from '../r/ctx.mjs';
import {WState} from '../d100/dpool100.mjs';
import {hexToBin, binToHex} from '@bitauth/libauth';

const S = JSON.parse(readFileSync('dry-state.json', 'utf8'));
const v = readVector('./pqai100-proof-note3-root0.json');
const pis = v.public_values.flat().map(BigInt);
const vk = vkxA(v);
const plan = { ...makePlanA(vk, [[2,2,2],[2,2,2],[2,2,2],[2,2,2]], { nc: 3, ctx: 'witness', w: true, pair: true }), thread: { category: hexToBin(S.threadCategory).reverse() } };
const CAT = hexToBin(S.poolCategory).reverse();
const w = new WState(); w.keys = S.wState.keys.map(BigInt); w.slots = S.wState.slots.map((x) => Buffer.from(x, 'hex')); w.epoch = S.wState.epoch;
const st = { keys: w.keys, slots: w.slots, histRoot: ringRoot(w.slots), epoch: w.epoch, value: BigInt(S.wValue), outpoint: hexToBin(S.wOutpoint.txid), index: S.wOutpoint.vout };
const R = programA(vk, pis, plan, { padBlobs: true, nodeCategory: hexToBin(S.threadCategory).reverse(), pool: CAT }).redeem;
import {makePoolD} from '../d100/dpool100.mjs';
const pool = makePoolD({ CAT, R, nIn: 9, wIdx: 8, D: 100_000n, FEE: 10_000n });
const ws = wSpend100(pool, st, pis.slice(0, 5), pis.slice(5, 10));
const payouts = [{ lockingBytecode: Uint8Array.from([0x76, 0xa9, 0x14, ...Buffer.from('0123456789012345678901234567890123').subarray(0, 20), 0x88, 0xac]), valueSatoshis: 65_000n }];
const sp = spendPair(vk, plan, Buffer.from(v.proofs[0].proof_hex, 'hex'), Buffer.from(v.proofs[1].proof_hex, 'hex'), pis, [ws.out0, ...payouts], { w: ws.w, gen: { padBlobs: true, nodeCategory: hexToBin(S.threadCategory).reverse(), pool: CAT } });
const tx3 = sp.txs[3];
console.log('tx3 outputs:', tx3.transaction.outputs.map((o) => `${o.valueSatoshis} ${binToHex(o.lockingBytecode).slice(0, 8)} tok=${o.token ? binToHex(Uint8Array.from(o.token.category).reverse()).slice(0, 8) + '/' + binToHex(Uint8Array.from(o.token.nft.commitment)).slice(0, 8) : '-'}`));
const ctx = ctxOf(payouts);
console.log('ctx of payouts:', ctx.hex.slice(0, 16), '— pis[10..13]:', pis.slice(10, 14).map((x) => x.toString(16)).join(' '));
// trace input 0
import {evaluate} from '../p2/vm.mjs';
const prog = { inputIndex: 0, sourceOutputs: tx3.sourceOutputs, transaction: tx3.transaction };
const r = evaluate('bchStd', null, null, prog);
console.log('verdict:', r.accepted, String(r.error).slice(0, 120));
const trace = r.debug ?? r.trace;
if (trace) {
  const tail = trace.slice(-14);
  for (const t of tail) console.log(JSON.stringify(t).slice(0, 200));
}
