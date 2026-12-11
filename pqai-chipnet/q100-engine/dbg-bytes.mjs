#!/usr/bin/env node
import {readVector} from '../../pq-stark-batch/onchain/layoutn.mjs';
import {vkxN, lenientParseN} from './modeln100.mjs';

const v = readVector('/tmp/proofA-regen.json');
const pis = v.public_values.flat().map(BigInt);
const vk = vkxN(v, {stmt: 'pool', allowCap: true});
const pr = lenientParseN(Buffer.from(v.proof_hex, 'hex'), vk);
const wire = Buffer.from(v.proof_hex, 'hex');
console.log('my OOD[0..24] :', pr.OOD.subarray(0, 24).toString('hex'));
console.log('wire [120..144]:', wire.subarray(120, 144).toString('hex'));
console.log('equal:', pr.OOD.subarray(0, 24).equals(wire.subarray(120, 144)));
console.log('my OOD[144..168] (tl[0]):', pr.OOD.subarray(6 * 24, 6 * 24 + 24).toString('hex'));
console.log('wire [264..288]          :', wire.subarray(120 + 3 * 24, 120 + 4 * 24).toString('hex'));
console.log('full OOD equal:', pr.OOD.equals(wire.subarray(120, 120 + 1848)));
