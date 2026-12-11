#!/usr/bin/env node
// the TRUE op measurement on the DENSITY-UNLIMITED VMs (r100uStd/r100uCons) — the grade-formula arithmetic.
import {readVector} from '../../pq-stark-batch/onchain/layoutn.mjs';
import {vkxA} from './modela100.mjs';
import {makePlanA, programA, spendA} from './layouta100.mjs';
import {poolOf, genesisState, wSpend, payoutsFor} from '../r/pool.mjs';
import {evaluate} from '../../pq-stark-batch/onchain/vm.mjs';

const path = process.argv[2], NC = +(process.argv[3] ?? 3), QPQ = +(process.argv[4] ?? 1);
const v = readVector(path);
const pis = v.public_values.flat().map(BigInt);
const p0 = {...v, proof_hex: v.proofs[0].proof_hex, set: v.proofs[0].set, ds: 0};
const vk = vkxA(p0);
const groups = Math.ceil(vk.Q / QPQ);
const counts = [Array.from({length: Math.ceil(groups / 2)}, () => QPQ), Array.from({length: groups - Math.ceil(groups / 2)}, () => QPQ)];
const plan = {...makePlanA(vk, counts, {w: true, ds: 0, nc: NC, ctx: 'witness'})};
const genOpts = {padBlobs: true, ...(process.env.PADS_OFF ? {} : {padFin: vk.m1n > 1, padQry: vk.m1n > 1})};
const pg = programA(vk, pis, plan, genOpts);
const pool = poolOf(pg);
const ws = wSpend(pool, genesisState(), pis.slice(0, vk.h / 8), pis.slice(vk.h / 8, 2 * vk.h / 8));
const outputs = [ws.out0, ...payoutsFor(0)];
const sp = spendA(vk, plan, Buffer.from(p0.proof_hex, 'hex'), pis, outputs, {w: ws.w, gen: genOpts});
const tx = sp.txs[0];
const def = pg.defineBytes;
console.log(`case ${path} m1n=${vk.m1n} pads=${JSON.stringify(genOpts)} defineBytes=${def}`);
for (const [label, idx] of [['FIN', pg.FIN_IN], ['QRY', pg.QRY0 + plan.txs[0].qry.length - 1]]) {
  const unl = tx.transaction.inputs[idx].unlockingBytecode.length;
  const rs = evaluate('r100uStd', null, null, {inputIndex: idx, sourceOutputs: tx.sourceOutputs, transaction: tx.transaction});
  const rc = evaluate('r100uCons', null, null, {inputIndex: idx, sourceOutputs: tx.sourceOutputs, transaction: tx.transaction});
  const grade = Math.max(rs.opCost, rc.opCost) + def;
  const need = Math.ceil(grade / 800) - 41 + 16;
  console.log(`${label} in${idx}: std ${rs.opCost} (${rs.accepted ? 'ok' : rs.error.slice(0, 40)}) cons ${rc.opCost} (${rc.accepted ? 'ok' : 'FAIL'})`);
  console.log(`   unl ${unl} B -> grade-op ${grade}; need unl >= ${need} B => pad >= ${need - unl} B`);
}
