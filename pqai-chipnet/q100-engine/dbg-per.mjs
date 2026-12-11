#!/usr/bin/env node
// the periodic-at-zeta oracle: the model's coefficient conversion vs the direct domain evaluation
import {readVector} from '../../pq-stark-batch/onchain/layoutn.mjs';
import {vkxN, lenientParseN, transcriptN, P, inv, g2, pw, leNum} from './modeln100.mjs';
import {extField} from '../../pq-stark/prover/verify.mjs';

const v = readVector(process.argv[2] ?? '/tmp/proofA-regen.json');
const pis = v.public_values.flat().map(BigInt);
const vk = vkxN(v, {stmt: 'pool', allowCap: true});
const F = vk.F, I = vk.inst[0];
const pr = lenientParseN(Buffer.from(v.proof_hex, 'hex'), vk);
const t = transcriptN(vk, pr, pis, v.set.ds);
const c = zeta => {
  const zN = F.pow(zeta, I.n);
  return {zN};
};
const zeta = t.zeta;
console.log('zeta:', zeta.map(String).join(','));

// (a) the model's conversion + evaluation
const perA = I.periodic.map(({lm, coef}) => {
  const y = F.pow(zeta, 1n << BigInt(I.logN - lm));
  let acc = F.zero();
  for (let k = coef.length - 1; k >= 0; k--) acc = F.add(F.mul(acc, y), F.lift(coef[k]));
  return acc;
});

// (b) the direct evaluation: the unique degree-<n polynomial interpolating col[r mod m] at rows r,
//     evaluated at zeta: p(zeta) = (Z(zeta)/n) * sum_r col[r mod m] / (zeta - g^r)
const n = I.n, m = I.periodic[0] ? (1 << I.periodic[0].lm) : 32;
const g = I.gN; // the row-domain generator
const colsRaw = v.dag[0].periodic_columns.map((col) => col.map(BigInt));
const zh = F.sub(F.pow(zeta, BigInt(n)), F.one());
// precompute 1/(zeta - g^r) for r in 0..n-1: g^r iterates
let gr = F.one();
const invs = [];
const gprs = [];
for (let r = 0; r < n; r++) { invs.push(F.inv(F.sub(zeta, gr))); gprs.push(gr); gr = F.mul(gr, F.lift(g)); }
const ninv = F.lift(inv(BigInt(n)));
const perB = colsRaw.map((col) => {
  let acc = F.zero();
  for (let r = 0; r < n; r++) acc = F.add(acc, F.mul(F.mul(invs[r], gprs[r]), F.lift(col[r % m])));
  return F.mul(F.mul(zh, ninv), acc);
});

for (let k = 0; k < perA.length; k++) {
  const a = perA[k].map(String).join(','), b = perB[k].map(String).join(',');
  console.log('per[' + k + '] model:', a, perA[k].join() === perB[k].join() ? '== direct ✓' : '!= direct: ' + b);
}
