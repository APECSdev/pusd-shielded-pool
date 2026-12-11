#!/usr/bin/env node
// the TRUE op of the CODE inputs on the unlimited VMs, per candidate parts split.
import {readVector} from '../../pq-stark-batch/onchain/layoutn.mjs';
import {vkxA} from './modela100.mjs';
import {makePlanA, programA, spendA} from './layouta100.mjs';
import {poolOf, genesisState, wSpend, payoutsFor} from '../r/pool.mjs';
import {evaluate} from '../../pq-stark-batch/onchain/vm.mjs';

const path = process.argv[2], NC = +(process.argv[3] ?? 3), QPQ = +(process.argv[4] ?? 1);
const parts = process.argv[5] ? JSON.parse(process.argv[5]) : undefined;
const v = readVector(path);
const pis = v.public_values.flat().map(BigInt);
const p0 = {...v, proof_hex: v.proofs[0].proof_hex, set: v.proofs[0].set, ds: 0};
const vk = vkxA(p0);
const groups = Math.ceil(vk.Q / QPQ);
const TXS = +(process.env.TXS ?? 4);
const counts = Array.from({length: TXS}, (_, t) => Array.from({length: Math.floor(groups / TXS) + (t < groups % TXS ? 1 : 0)}, () => QPQ));
const plan = {...makePlanA(vk, counts, {w: true, ds: 0, nc: NC, ctx: 'witness'}), ...(parts ? {parts} : {})};
const genOpts = {padBlobs: true, ...(process.env.PADS_OFF ? {} : {padFin: vk.m1n > 1, padQry: vk.m1n > 1})};
const pg = programA(vk, pis, plan, genOpts);
const pool = poolOf(pg);
const ws = wSpend(pool, genesisState(), pis.slice(0, vk.h / 8), pis.slice(vk.h / 8, 2 * vk.h / 8));
const outputs = [ws.out0, ...payoutsFor(0)];
const sp = spendA(vk, plan, Buffer.from(p0.proof_hex, 'hex'), pis, outputs, {w: ws.w, gen: genOpts});
const tx = sp.txs[0];
console.log(`case ${path} m1n=${vk.m1n} parts=${JSON.stringify(plan.parts)} defineBytes=${pg.defineBytes}`);
for (let i = 1; i <= NC; i++) {
  const unl = tx.transaction.inputs[i].unlockingBytecode.length;
  const rs = evaluate('r100uStd', null, null, {inputIndex: i, sourceOutputs: tx.sourceOutputs, transaction: tx.transaction});
  const rc = evaluate('r100uCons', null, null, {inputIndex: i, sourceOutputs: tx.sourceOutputs, transaction: tx.transaction});
  const grade = Math.max(rs.opCost, rc.opCost) + pg.defineBytes;
  console.log(`CODE${i} in${i}: std ${rs.opCost} cons ${rc.opCost} acc=${rs.accepted ? 'ok' : 'DEAD'} -> grade ${grade} vs cap-budget ${(41 + unl) * 800} (unl ${unl})`);
}
