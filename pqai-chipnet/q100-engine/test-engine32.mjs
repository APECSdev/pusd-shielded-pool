// Q100 STEP 7 GATE 1 (r100): the digest-32 regression of the ENGINE port.
// The r100 stack (genn100/gena100/layouta100 + modeln100/modela100) vs the r/ (t-8) stack, on the S2 vector and the
// S2 2tx+W plan: every program artifact BYTE-IDENTICAL (R, the code blobs, the W covenant, every witness item, every
// transaction byte) AND both accepted by both libauth VMs on every input. At digest 32 every comp-branch in the port
// is inert, so any byte difference here is a port bug.
import {readVector} from '../../pq-stark-batch/onchain/layoutn.mjs';
import {vkxA as vkxA8} from '../../pq-stark-batch/onchain/modela.mjs';
import {makePlanA as makePlanA8, spendA as spendA8, programA as programA8, evaluateTxA, verifyTxA} from '../r/layouta.mjs';
import {vkxA} from './modela100.mjs';
import {makePlanA, spendA, programA} from './layouta100.mjs';
import {poolOf, genesisState, wSpend, payoutsFor} from '../r/pool.mjs';
import {sha256} from '../w/smt.mjs';

const path = process.argv[2] ?? '../prover/vectors/S2/m1-t9-0-Z128_cap5.json';
const v = readVector(path);
const pis = v.public_values.flat().map(BigInt);
const counts = [[3, 3, 3, 3, 3, 3, 3], [3]];
const vk8 = vkxA8(v), vk = vkxA(v);
if (vk8.h !== 32 || vk.h !== 32) throw new Error('GATE 1 is the digest-32 regression');
const plan8 = makePlanA8(vk8, counts, {w: true});
const plan = makePlanA(vk, counts, {w: true});
const pg8 = programA8(vk8, pis, plan8), pg = programA(vk, pis, plan);
let bad = 0;
const eq = (name, a, b) => { const xa = Buffer.from(a).toString('hex'), xb = Buffer.from(b).toString('hex'); if (xa !== xb) { console.log('DIFF ' + name); bad++; } };
eq('R', pg8.redeem, pg.redeem);
pg8.code.forEach((c, i) => eq('code[' + i + ']', c, pg.code[i]));
if (pg8.code.length !== pg.code.length) { console.log('DIFF code count'); bad++; }
eq('inCount', pg8.inCount, pg.code.length && pg.inCount || pg.inCount);
if (pg8.wIdx !== pg.wIdx) { console.log('DIFF wIdx'); bad++; }
const pool8 = poolOf(pg8), pool = poolOf(pg);
eq('W.locking', pool8.locking, pool.locking);
eq('W.redeem', pool8.redeem, pool.redeem);
const ws8 = wSpend(pool8, genesisState(), pis.slice(0, 4), pis.slice(4, 8));
const ws = wSpend(pool, genesisState(), pis.slice(0, 4), pis.slice(4, 8));
const outputs = [ws8.out0, ...payoutsFor(0)];
const sp8 = spendA8(vk8, plan8, Buffer.from(v.proof_hex, 'hex'), pis, outputs, {w: ws8.w});
const sp = spendA(vk, plan, Buffer.from(v.proof_hex, 'hex'), pis, outputs, {w: ws.w});
sp8.wit.forEach((txw, t) => txw.forEach((items, i) => items.forEach((it, j) => eq(`wit tx${t} in${i} item${j}`, it, sp.wit[t][i][j]))));
sp8.txs.forEach((tx, t) => { if (tx.txBytes !== sp.txs[t].txBytes) { console.log('DIFF tx' + t + ' bytes ' + tx.txBytes + ' vs ' + sp.txs[t].txBytes); bad++; } });
// VM: both stacks, both modes, every input + the whole-tx verify
for (const [name, spx] of [['r/', sp8], ['r100/', sp]]) {
  for (const tx of spx.txs) {
    const std = evaluateTxA(tx, 'bchStd'), cons = evaluateTxA(tx, 'bchCons'), whole = verifyTxA(tx, 'bchStd');
    const ok = std.every((x) => x.accepted) && cons.every((x) => x.accepted) && whole === true;
    if (!ok) { for (const [i, x] of std.entries()) if (!x.accepted || !cons[i].accepted) console.log(`VM FAIL ${name} tx input ${i}: ${x.error ?? cons[i].error}`); bad++; }
  }
}
console.log(bad ? `GATE 1: ${bad} DIFFERENCES` : `GATE 1 GREEN: R ${pg.redeem.length} B, SHA-256(R) ${sha256(pg.redeem).toString('hex').slice(0, 16)}…, code ${pg.code.map((c) => c.length).join('/')} B, ${sp.txs.length} tx ${sp.txs.map((t) => t.txBytes).join(' + ')} B — byte-identical + both VMs accept everywhere`);
process.exit(bad ? 1 : 0);
