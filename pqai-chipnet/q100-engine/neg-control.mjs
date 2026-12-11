// negative control: proof A (ds=0) through proof B's program (ds=1) must REJECT (the PoW binds the transcript)
import {readVector} from '../../pq-stark-batch/onchain/layoutn.mjs';
import {vkxA} from './modela100.mjs';
import {makePlanA, spendA, programA, evaluateTxA} from './layouta100.mjs';
import {poolOf, genesisState, wSpend, payoutsFor} from '../r/pool.mjs';
const v = readVector('../prover/vectors/Q100/m1q100-pair-0-Q128.json');
const A = v.proofs[0];   // ds=0
const vk = vkxA({...v, proof_hex: A.proof_hex, set: A.set, ds: A.ds});
const pis = v.public_values.flat().map(BigInt);
const hl = vk.h / 8;
const plan = makePlanA(vk, [[2, 2, 2, 2, 2, 2], [2, 2, 2, 2, 2, 2]], {w: true, ds: 1, nc: 3, ctx: 'witness'});   // WRONG ds
const pg = programA(vk, pis, plan, {padBlobs: true});
const pool = poolOf(pg);
const ws = wSpend(pool, genesisState(), pis.slice(0, hl), pis.slice(hl, 2 * hl));
const sp = spendA(vk, plan, Buffer.from(A.proof_hex, 'hex'), pis, [ws.out0, ...payoutsFor(0)], {w: ws.w, gen: {padBlobs: true}});
const r = evaluateTxA(sp.txs[0], 'bchStd')[0];
console.log(`proof A under ds=1's program: HEAD ${r.accepted ? 'ACCEPTED (BAD)' : 'REJECTED'} — ${String(r.error).slice(0, 80)}`);
process.exit(r.accepted ? 1 : 0);
