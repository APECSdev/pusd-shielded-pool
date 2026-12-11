#!/usr/bin/env node
// debug: the fold chain per query, the FRI leaf digests vs the committed FRI root
import {readVector} from '../../pq-stark-batch/onchain/layoutn.mjs';
import {vkxA as vkxA100} from './modela100.mjs';
import {lenientParseN, transcriptN, proofConstsN, hintsN, P, inv, g2, pw, rev, leNum, le8} from './modeln100.mjs';
import {extField} from '../../pq-stark/prover/verify.mjs';
import {digestFn, canonicalTree as canonicalTreeD} from './h40.mjs';

const v = readVector(process.argv[2] ?? '/tmp/proofA-regen.json');
const pis = v.public_values.flat().map(BigInt);
const vk = vkxA100(v);
const F = extField(3);
const Hf = digestFn(vk.h);
const pr = lenientParseN(Buffer.from(v.proof_hex, 'hex'), vk);
const t = transcriptN(vk, pr, pis, v.set.ds);
const c = proofConstsN(vk, pr, t);
const D = 3, E8 = 24;
const valAt = (k) => Array.from({length: D}, (_, cn) => leNum(pr.OOD.subarray(k * E8 + 8 * cn, k * E8 + 8 * cn + 8)));
const xoOf = (idx) => { const la0 = vk.logArities[0]; const s0 = pw(vk.gH, rev(idx >>> la0, vk.logH - la0)); return {s0, xo: s0 * vk.fr[0].W[idx % vk.fr[0].a] % P}; };
const xoAt = (xo, h) => { let x = xo; for (let i = 0; i < vk.logH - h; i++) x = x * x % P; return x; };
const rowsOf = (q) => vk.rounds.map((r, b) => r.matrices.map((m, mi) => Array.from({length: m.width}, (_, j) => leNum(pr.inputs[b].rows[q][mi].subarray(8 * j, 8 * j + 8)))));

// per query: ro (DEEP), the fold chain, the digests; NO checks
function chain(q) {
  const idx = t.idx[q];
  const {s0, xo} = xoOf(idx);
  const T = hintsN(vk, c, idx);
  const rows = rowsOf(q);
  let sinv = null;
  const ro = {};
  vk.heights.forEach((h, hi) => {
    const x = 7n * xoAt(xo, h) % P;
    const Ns = vk.hp[h].map((pt) => c.na[pt].N(x));
    const prodN = Ns.reduce((a, y) => a * y % P, 1n);
    if (hi === 0) sinv = T[0] * prodN % P;
    const num = vk.hp[h].map(() => F.zero());
    for (const cl of vk.claims) if (cl.logH === h) rows[cl.ri][cl.mi].forEach((vv, j) => { num[cl.ptl] = F.add(num[cl.ptl], F.smul(c.apow[cl.off + j], vv)); });
    let acc = F.zero();
    vk.hp[h].forEach((pt, k) => { let term = F.mul(F.sub(c.A[h][k], num[k]), c.na[pt].adj(x)); Ns.forEach((Nj, j) => { if (j !== k) term = F.smul(term, Nj); }); acc = F.add(acc, term); });
    ro[h] = F.smul(acc, hi === 0 ? T[0] * s0 % P : T[hi]);
  });
  let folded = ro[vk.logH], di = idx;
  const digests = [];
  vk.fr.forEach((rd, r) => {
    const pos = di % rd.a;
    const sib = pr.fri[r].sib[q];
    const vals = []; let s = 0;
    for (let j = 0; j < rd.a; j++) { vals.push(j === pos ? folded : Array.from({length: D}, (_, k) => leNum(sib.subarray((s * D + k) * 8, (s * D + k) * 8 + 8)))); if (j !== pos) s++; }
    const leaf = Buffer.concat([...vals.flatMap((e) => e.map(le8)), ...(vk.zk ? [pr.fri[r].salts[q]] : [])]);
    digests.push(Hf(leaf));
    let cur = vals, si = sinv;
    const ga = g2(rd.la);
    for (let l = 0; l < rd.la; l++) {
      const be = F.pow(t.betas[r], 1n << BigInt(l));
      const half = cur.length / 2, gl = inv(pw(ga, 1n << BigInt(l)));
      const nxt = [];
      for (let m = 0; m < half; m++) { const xi = si * pw(gl, rev(m, rd.la - 1 - l)) % P; const u = cur[2 * m], vv = cur[2 * m + 1]; nxt.push(F.add(F.add(u, vv), F.smul(F.mul(be, F.sub(u, vv)), xi))); }
      cur = nxt; si = si * si % P;
    }
    folded = F.smul(cur[0], rd.ainv);
    if (vk.rollIn[r] !== null) folded = F.add(folded, F.mul(c.bpa[r], ro[vk.rollIn[r]]));
    di = Math.floor(di / rd.a);
  });
  const xf = pw(xo, 1n << BigInt(vk.S));
  return {idx, s0, xo, T, ro, digests, folded, xf};
}

const r0 = chain(0);
console.log('query 0: idx', r0.idx, 'folded', r0.folded.map(String).join(','));
console.log('rollIn:', JSON.stringify(vk.rollIn), 'heights:', vk.heights, 'logArities:', vk.logArities, 'L:', vk.L, 'S:', vk.S);

// the FRI leaf digests for ALL queries vs the committed root
const friTree = vk.trees.find((tr) => tr.kind === 'fri');
const leaves = [];
for (let q = 0; q < vk.Q; q++) leaves.push([t.idx[q] >>> friTree.shift, chain(q).digests[0]]);
const friRoot = pr.FROOTS.subarray(0, 40);
const can = canonicalTreeD(vk.h, friTree.depth, leaves, pr.fri[0].sibs);
console.log('FRI tree: depth', friTree.depth, 'shift', friTree.shift, '| canonical root == committed:', can.root?.equals(friRoot), '| ok:', can.ok, '| used', can.used, 'of', pr.fri[0].sibs.length);

// the input trees too
vk.trees.filter((tr) => tr.kind === 'in').forEach((tr, ti) => {
  const rowBytes = (b, qq, mi) => Buffer.concat([pr.inputs[b].rows[qq][mi], ...(vk.zk ? [pr.inputs[b].salts[qq][mi]] : [])]);
  const lv = [];
  for (let q = 0; q < vk.Q; q++) {
    const pre = tr.groups.map((g) => Buffer.concat(g.mats.map((mi) => rowBytes(tr.b, q, mi))));
    let d = Hf(pre[0]);
    const leaf = t.idx[q] >>> (vk.logH - tr.top);
    for (let l = 1; l <= tr.B; l++) { /* B = 0 for M1 */ }
    lv.push([t.idx[q] >>> tr.shift, d]);
  }
  const root = pr.ROOTS.subarray(vk.capOff[tr.name], vk.capOff[tr.name] + 40);
  const c2 = canonicalTreeD(vk.h, tr.depth, lv, pr.inputs[tr.b].sibs);
  console.log('in-tree', tr.name, ': canonical root == committed:', c2.root?.equals(root), '| used', c2.used, 'of', pr.inputs[tr.b].sibs.length);
});
