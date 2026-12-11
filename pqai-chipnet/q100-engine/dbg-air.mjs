#!/usr/bin/env node
// the layout-a AIR check (airPartsN + the combine) on the Q100, bypassing the query rejects
import {readVector} from '../../pq-stark-batch/onchain/layoutn.mjs';
import {vkxA, airPartsN} from './modela100.mjs';
import {partsOf} from '../../pq-stark-batch/onchain/modela.mjs';
import {lenientParseN, transcriptN, proofConstsN, leNum, inv} from './modeln100.mjs';

const v = readVector(process.argv[2] ?? '/tmp/proofA-regen.json');
const pis = v.public_values.flat().map(BigInt);
const vk = vkxA(v);
const F = vk.F, I = vk.inst[0];
const pr = lenientParseN(Buffer.from(v.proof_hex, 'hex'), vk);
const t = transcriptN(vk, pr, pis, v.set.ds);
const c = proofConstsN(vk, pr, t);
const parts = partsOf(vk, 2);
const accs = airPartsN(vk, pr, c, t, pis, parts);
let lhs = F.zero();
parts.forEach(([, hi], j) => { lhs = F.add(lhs, F.mul(accs[j], F.pow(t.alpha, BigInt(I.dag.constraints.length - hi)))); });
// the reversed-fold variant: sum_j acc_j * alpha^(hi_j - 1)
let lhsRev = F.zero();
parts.forEach(([lo], j) => { lhsRev = F.add(lhsRev, F.mul(accs[j], F.pow(t.alpha, BigInt(lo)))); });
const zN = F.pow(c.zeta, I.n), zh = F.sub(zN, F.one());
const D1 = F.sub(c.zeta, F.one()), D2 = F.sub(c.zeta, F.lift(inv(I.gN))), Dd = F.mul(D1, D2);
const recomp = (vals) => vals.reduce((a2, x, k) => F.add(a2, F.mul(x, F.basis(k))), F.zero());
const valAt = (k) => Array.from({length: 3}, (_, cn) => leNum(pr.OOD.subarray(k * 24 + 8 * cn, k * 24 + 8 * cn + 8)));
let q = F.zero();
for (let k = 0; k < I.C; k++) {
  let zp = F.lift(I.zpConst[k]);
  for (let j = 0; j < I.C; j++) if (j !== k) zp = F.mul(zp, F.sub(F.smul(zN, I.kc[j]), F.one()));
  q = F.add(q, F.mul(zp, recomp([0, 1, 2].map((mm) => valAt(I.ov.ch[k] + mm)))));
}
let rhs = F.mul(q, zh);
for (let k = 0; k < I.maxScale; k++) rhs = F.mul(rhs, Dd);
console.log('layout-a AIR lhs:', lhs.map(String).join(','));
console.log('layout-a AIR rhs:', rhs.map(String).join(','));
console.log('MATCH:', F.eq(lhs, rhs), '| reversed fold:', F.eq(lhsRev, rhs));
