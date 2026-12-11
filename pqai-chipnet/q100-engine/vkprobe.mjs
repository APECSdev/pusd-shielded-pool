import {vkxA} from './modela100.mjs';
import {readVector} from '../../pq-stark-batch/onchain/layoutn.mjs';
const v = readVector(process.argv[2]);
const p0 = {...v, proof_hex: v.proofs[0].proof_hex, set: v.proofs[0].set, ds: 0};
const vk = vkxA(p0);
console.log('heights:', vk.heights.join(','));
console.log('claims:', vk.heights.map((hh) => hh + ':' + vk.claims.filter((c) => c.logH === hh).map((c) => c.width + '@ptl' + c.ptl).join('+')).join(' | '));
let kseq = 0;
for (const hh of vk.heights) for (const c of vk.claims.filter((c) => c.logH === hh)) for (let j = 0; j < c.width; j++) kseq++;
console.log('kseq (K values):', kseq);
let rows = 0;
for (const hh of vk.heights) {
  let n = 0;
  vk.rounds.forEach((r) => r.matrices.forEach((m) => { if (m.logH === hh) for (let j = 0; j < m.width; j++) n++; }));
  console.log('  rowList[' + hh + '] rows:', n);
  rows += n;
}
console.log('total kr rows:', rows);
console.log('NR:', vk.NR, 'logArities:', vk.logArities, 'logH:', vk.logH, 'numVals:', vk.numVals);
console.log('points:', vk.points.length, 'hp:', vk.heights.map((h) => vk.hp[h].length).join(','));
console.log('tblLayout:', vk.tblLayout.map(([nm, n, w]) => nm + '*' + n + 'w' + w).join(' '));
console.log('Q:', vk.Q, 'idxB:', vk.idxB, 'heights[0]:', vk.heights[0]);
