#!/usr/bin/env node
// Q100 step 7, the model gates (r100):
//   GATE 1 (the digest-32 regression): modeln100/modela100 at digest 32 must reproduce the ORIGINAL
//     Track 8 model byte-for-byte on a t-8 S2 vector (the transcript hashes, every encoded witness item,
//     both verdicts).
//   GATE 2 (the Q100 acceptance): the pair proofs under vkxA100 (h = 40, 14 PVs) — each proof ACCEPTS
//     under its own DS seed and REJECTS under the other's (the x2 independence, at the model level).
import {readVector} from '../../pq-stark-batch/onchain/layoutn.mjs';
import {vkxA, encodeA as encodeA8, verifyModelA as verifyModelA8, partsOf} from '../../pq-stark-batch/onchain/modela.mjs';
import {vkxA as vkxA100, encodeA as encodeA100, verifyModelA as verifyModelA100} from './modela100.mjs';

const fail = (m) => { console.error('FAIL ' + m); process.exit(1); };
const hex = (x) => Buffer.from(x).toString('hex');

// ---------------- GATE 1: the digest-32 regression ----------------
{
  const v = readVector(process.argv[2] ?? '../../pq-stark-batch/prover/vectors/S2/m1-t9-0-Z128_cap5.json');
  const pis = v.public_values.flat().map(BigInt);
  const buf = Buffer.from(v.proof_hex, 'hex');
  const vkA = vkxA(v), vkB = vkxA100(v);
  for (const k of ['h', 'pathB', 'tblB', 'numVals', 'nPub']) if (vkA[k] !== vkB[k]) fail('vk.' + k + ': ' + vkA[k] + ' vs ' + vkB[k]);
  if (hex(vkA.SO.batch) !== hex(vkB.SO.batch) || hex(vkA.preCap ?? []) !== hex(vkB.preCap ?? [])) fail('vk seeds differ');
  const parts = partsOf(vkA, 2);
  const a = encodeA8(vkA, buf, pis, parts), b = encodeA100(vkB, buf, pis, parts);
  if (a.t?.hashes.length !== b.t?.hashes.length) fail('transcript hash count');
  a.t?.hashes.forEach((h, i) => { if (h !== b.t.hashes[i]) fail('transcript hash ' + i); });
  for (const k of ['L', 'PTH', 'ACC']) {
    const [x, y] = [a[k], b[k]];
    if (x.length !== y.length) fail(k + ' count');
    x.forEach((e, i) => { if (hex(e) !== hex(y[i])) fail(k + '[' + i + ']'); });
  }
  if (hex(a.TBL) !== hex(b.TBL)) fail('TBL');
  if (hex(a.G) !== hex(b.G)) fail('G');
  for (const k of Object.keys(a.PT)) if (hex(a.PT[k]) !== hex(b.PT[k])) fail('PT.' + k);
  const ra = verifyModelA8(vkA, buf, pis, parts), rb = verifyModelA100(vkB, buf, pis, parts);
  if (!ra.ok || !rb.ok || ra.reason !== rb.reason) fail('verdicts: ' + JSON.stringify([ra.ok, ra.reason]) + ' vs ' + JSON.stringify([rb.ok, rb.reason]));
  console.log('GATE 1 (digest-32 regression): byte-identical (transcript x' + a.t.hashes.length + ', items L/PTH/ACC/TBL, PT, G, verdict) — OK');
}

// ---------------- GATE 2: the Q100 pair ----------------
{
  const v = readVector(process.argv[3] ?? '../prover/vectors/Q100/m1q100-pair-0-Q128.json');
  const pis = v.public_values.flat().map(BigInt);
  if (pis.length !== 14) fail('public values: ' + pis.length);
  const [A, B] = v.proofs.map((p) => ({...v, proof_hex: p.proof_hex, set: p.set, ds: p.ds}));
  const vkA = vkxA100(A);
  if (vkA.h !== 40 || vkA.nPub !== 14 || vkA.inst[0].width !== 25 || vkA.inst[0].dag.constraints.length !== 76) fail('vkA: h ' + vkA.h + ', nPub ' + vkA.nPub);
  const parts = partsOf(vkA, 2);
  const runs = [
    ['A under ds=0 (own)', A, A.ds], ['A under ds=1 (cross)', A, B.ds],
    ['B under ds=1 (own)', B, B.ds], ['B under ds=0 (cross)', B, A.ds],
  ];
  for (const [name, P, ds] of runs) {
    const r = verifyModelA100(vkA, Buffer.from(P.proof_hex, 'hex'), pis, parts, ds);
    const own = ds === P.ds;
    const want = own;
    if (r.ok !== want) fail(name + ': ' + (r.ok ? 'ACCEPTED' : 'rejected (' + r.reason + ')'));
    console.log('GATE 2 ' + name + ': ' + (r.ok ? 'ACCEPTED' : 'rejected (' + r.reason + ')') + ' — as expected');
  }
  // the encoded sizes (the plan arithmetic): one proof's items
  const e = encodeA100(vkA, Buffer.from(A.proof_hex, 'hex'), pis, parts, A.ds);
  const kB = (x) => Buffer.concat(x).length;
  console.log('GATE 2 sizes: PT ' + kB(Object.values(e.PT)) + ' B (FIN ' + e.PT.FIN.length + '), L/query ' + kB(e.L) / vkA.Q + ' B, PTH/query ' + kB(e.PTH) / vkA.Q + ' B, TBL ' + e.TBL.length + ' B, ACC ' + kB(e.ACC) / parts.length + ' B, G ' + e.G.length + ' B');
}
console.log('model gates: ALL OK');
