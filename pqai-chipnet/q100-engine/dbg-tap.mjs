#!/usr/bin/env node
// debug: my model's transcript hash inputs (the tap list) vs the recorded qcfg summary
import {readVector} from '../../pq-stark-batch/onchain/layoutn.mjs';
import {vkxA as vkxA100, encodeA as encodeA100} from './modela100.mjs';
import {partsOf} from '../../pq-stark-batch/onchain/modela.mjs';
import {digestFn} from './h40.mjs';
import {le8} from './modeln100.mjs';

const v = readVector(process.argv[2]);
const pis = v.public_values.flat().map(BigInt);
const P = v.proofs[Number(process.argv[3] ?? 0)];
const vec = {...v, proof_hex: P.proof_hex, set: P.set};
const vk = vkxA100(vec);
const parts = partsOf(vk, 2);
const e = encodeA100(vk, Buffer.from(P.proof_hex, 'hex'), pis, parts, P.ds);
const hs = e.t?.hashes ?? [];
const total = hs.reduce((a, h) => a + h.length / 2, 0);
console.log('ds=' + P.ds + ': buffers ' + hs.length + ', bytes ' + total + ', first_len ' + (hs[0]?.length / 2 ?? 0));
console.log('first_head ' + hs[0]?.slice(0, 32));
console.log('lengths: ' + hs.map((h) => h.length / 2).join(','));
if (!e.t) console.log('REJECT: ' + e.reject);
// the SO.batch bytes + the first absorb decomposition
console.log('SO.batch ' + vk.SO.batch.length + ' B: ' + vk.SO.batch.toString('hex').slice(0, 64) + '...');
console.log('pv bytes: ' + pis.length + ' lanes');
console.log('expected first = ' + (8 + vk.SO.batch.length + vk.capB.trace + pis.length * 8) + ' (ds+batch+mainCap+pv)');
