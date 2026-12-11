#!/usr/bin/env node
// M1-N debug: the per-stage op breakdown of the QRY and FIN roles (markers on), m1n2 vs m1q100.
import {readVector} from '../../pq-stark-batch/onchain/layoutn.mjs';
import {vkxA, encodeA} from './modela100.mjs';
import {makePlanA, programA, spendA, witnessesA, txsA} from './layouta100.mjs';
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
const genOpts = {padBlobs: true, markers: true};
const pg = programA(vk, pis, plan, genOpts);
const pool = poolOf(pg);
const ws = wSpend(pool, genesisState(), pis.slice(0, vk.h / 8), pis.slice(vk.h / 8, 2 * vk.h / 8));
const outputs = [ws.out0, ...payoutsFor(0)];
const sp = spendA(vk, plan, Buffer.from(p0.proof_hex, 'hex'), pis, outputs, {w: ws.w, gen: genOpts});
const tx = sp.txs[0];
console.log(`case ${path} m1n=${vk.m1n} marks=${pg.g.marks.length}`);
// the marks relevant to the QRY role: the shared QROLE function bytes are inside pg.fns/redeem;
// evaluate the LAST QRY input of tx0 and bucket opCost at each NOP marker.
const lastQry = pg.QRY0 + plan.txs[0].qry.length - 1;
const finIn = pg.FIN_IN;
for (const [label, idx] of [["FIN", finIn], ["QRY", lastQry]]) {
  const r = evaluate("r100uCons", null, null, {inputIndex: idx, sourceOutputs: tx.sourceOutputs, transaction: tx.transaction});
  console.log();
  if (!r.accepted) continue;
  let prev = 0; r.snaps.forEach((s, k) => { console.log(); prev = s.op; });
}
for (const vmName of ["r100uCons"]) {
  const r = evaluate(vmName, null, null, {inputIndex: lastQry, sourceOutputs: tx.sourceOutputs, transaction: tx.transaction});
  console.log(`${vmName} QRY in${lastQry}: accepted=${r.accepted} op=${r.opCost} instr=${r.instr} snaps=${r.snaps.length}`);
  let prev = 0;
  r.snaps.forEach((s, k) => {
    console.log(`  snap ${k}: op +${s.op - prev} (total ${s.op}) instr ${s.instr} arith ${s.arith} pushed ${s.pushed} iters ${s.iters}`);
    prev = s.op;
  });
  if (r.error) console.log('  error:', r.error);
}
