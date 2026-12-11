// debug: locate the OP_VERIFY failures via the marker NOPs (opts.markers)
import {readVector} from '../../pq-stark-batch/onchain/layoutn.mjs';
import {vkxA} from './modela100.mjs';
import {makePlanA, spendA, programA, evaluateTxA} from './layouta100.mjs';
import {poolOf, genesisState, wSpend, payoutsFor} from '../r/pool.mjs';
const v = readVector(process.argv[2] ?? '../prover/vectors/Q100/m1q100-pair-0-Q128.json');
const p = v.proofs[+(process.argv[3] ?? 0)];
const pv = {...v, proof_hex: p.proof_hex, set: p.set, ds: p.ds};
const vk = vkxA(pv);
const hl = vk.h / 8;
const QPQ = +(process.argv[4] ?? 2); const groups = Array.from({length: Math.ceil(vk.Q / QPQ)}, () => QPQ);
const counts = [groups.slice(0, Math.ceil(groups.length / 2)), groups.slice(Math.ceil(groups.length / 2))];
const plan = makePlanA(vk, counts, {w: true, ds: p.ds, nc: 3});
const pg = programA(vk, v.public_values.flat().map(BigInt), plan, {markers: true});
const pool = poolOf(pg);
const pis = v.public_values.flat().map(BigInt);
const ws = wSpend(pool, genesisState(), pis.slice(0, hl), pis.slice(hl, 2 * hl));
const sp = spendA(vk, plan, Buffer.from(pv.proof_hex, 'hex'), pis, [ws.out0, ...payoutsFor(0)], {w: ws.w, gen: {markers: true}});
for (const [t, tx] of sp.txs.entries()) {
  const final = t === sp.txs.length - 1;
  for (const [i] of tx.transaction.inputs.entries()) {
    const role = final && i === pg.wIdx ? 'W' : i === 0 ? 'HEAD' : i <= 3 ? `CODE${i}` : i === 4 ? 'FIN' : 'QRY';
    if (role === 'W') continue;
    const r = evaluateTxA(tx, 'bchStd')[i];
    if (!r.accepted) console.log(`tx${t} in${i} ${role}: FAILED at marker ${r.markers} (op ${r.opCost}) — err: ${String(r.error).slice(0, 90)}`);
  }
}
// print the marks table for the failing roles
const g = pg.g;
for (const [label, pos] of g.marks) console.log('mark', label, '@', pos);
