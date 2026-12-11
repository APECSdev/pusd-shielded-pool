// dry-pair-prove.mjs — the CLI pre-flight for the Q100 chipnet withdrawal: prove a PAIR with the
// EXPLICIT witness + ctx (the exact 5-part case the driver uses on chain), against genesis note 3
// (epoch 0), then assert the public values = (root, NF, ctx lanes).
import {execFileSync} from 'node:child_process';
import {readFileSync} from 'node:fs';
import {readVector} from '../../pq-stark-batch/onchain/layoutn.mjs';
import {genesis} from '../r100/genesis100.mjs';

const g = genesis();
const n = g.notes[3];
const ctxHex = 'ab'.repeat(32);   // a synthetic ctx (any 32-B hash works for the CLI check)
const hex16 = (x) => BigInt(x).toString(16).padStart(16, '0');
const wit = [...n.nk, ...n.r, ...n.siblings.flat()].map(hex16).join('');
console.log('witness lanes:', wit.length / 16, 'chars:', wit.length);
const t0 = Date.now();
execFileSync('nice', ['../prover/target/release/pq-pool-prover', 'pair', '--case', `m1q100@3@0@${ctxHex}@${wit}`, '--set', 'Q128', '--seed', '770', '--out', '/tmp/q100-dry-pair.json'], {env: {...process.env, RAYON_NUM_THREADS: '4'}, stdio: ['ignore', 'ignore', 'inherit']});
console.log(`pair proved in ${((Date.now() - t0) / 1000).toFixed(1)}s`);
const v = readVector('/tmp/q100-dry-pair.json');
const pis = v.public_values.flat().map(BigInt);
const want = [...n.root, ...n.nf];
const ctxLanes = [];
for (let k = 0; k < 4; k++) { let x = 0n; const h = Buffer.from(ctxHex, 'hex'); for (let i = 0; i < 7; i++) x = (x << 8n) | BigInt(h[7 * k + i]); ctxLanes.push(x); }
const ok = want.every((x, j) => x === pis[j]) && ctxLanes.every((x, j) => x === pis[10 + j]);
console.log('public values match (root, NF, ctx):', ok);
console.log('proof sizes:', v.proofs.map((p) => p.proof_hex.length / 2).join(' / '), 'B; ds:', JSON.stringify(v.ds), 'differ:', v.pair.bytes_differ, 'cross:', v.pair.cross_a_under_ds1.includes('REJECT') && v.pair.cross_b_under_ds0.includes('REJECT'));
process.exitCode = ok ? 0 : 1;
