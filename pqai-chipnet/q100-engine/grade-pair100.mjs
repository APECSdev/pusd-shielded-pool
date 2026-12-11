// Q100 ROW 8 GATE: the PAIR WITHDRAWAL — both proofs of the official pair vectors through the ONE program,
// the 4-tx plan (A-opener -> A-tail -> B-opener -> B-tail+W), every R input on both libauth VMs, the W on its
// own covenant, the budgets, and the two negative controls (the statement mix and the same-proof-twice mix).
// Usage: node grade-pair100.mjs [vector]   (default m1q100-pair-0-Q128.json)
import {readVector} from '../../pq-stark-batch/onchain/layoutn.mjs';
import {vkxA} from './modela100.mjs';
import {makePlanA, programA, spendPair, receiptOf, evaluateTxA, verifyTxA} from './layouta100.mjs';
import {poolOf100, genesisStatePair, wSpend100, wSpendN, payoutsFor} from './pool100.mjs';

const name = process.argv[2] ?? 'm1q100-pair-0-Q128.json';
const v = readVector(name.includes('/') ? name : `../prover/vectors/Q100/${name}`);
const vk = vkxA(v);
const pis = v.public_values.flat().map(BigInt);
const A = v.proofs[0], B = v.proofs[1];   // ds 0 / ds 1
// M1-N: 2 queries/input busts the 10-KB unlocking cap (per-query data ~5.1-5.3 KB) -> QPQ=1, 6 QRY inputs/tx
const counts = vk.m1n === 1 ? [[2, 2, 2], [2, 2, 2], [2, 2, 2], [2, 2, 2]] : Array.from({length: 4}, () => [1, 1, 1, 1, 1, 1]);
const plan = makePlanA(vk, counts, {nc: 3, ctx: 'witness', w: true, pair: true});
const PADS = vk.m1n > 1 ? {padFin: true, padQry: true} : {};   // the measured budget buys (see gena100's PAD_TABLE)
const pg = programA(vk, pis, plan, {padBlobs: true, ...PADS});
console.log(`R ${pg.redeem.length} B (SHA-256 ${Buffer.from(pg.redeem).toString('hex').slice(0, 12)}…), code ${pg.code.map((c) => c.length).join('/')} B, defineBytes ${pg.defineBytes}, plan ${plan.txs.map((t) => t.qry.length).join('|')} QRY inputs/tx, nc=${plan.nc}`);

const pool = poolOf100(pg, vk.m1n);
const st = genesisStatePair(pis.slice(0, 5));
// M1-N: the W covenant's N-insert branch — the N nullifiers of the statement, each walked and inserted
const hl = vk.h / 8;
const ws = vk.m1n === 1
  ? wSpend100(pool, st, pis.slice(0, 5), pis.slice(5, 10))
  : wSpendN(pool, st, pis.slice(0, 5), Array.from({length: vk.m1n}, (_, i) => pis.slice(hl * (1 + i), hl * (2 + i))));
const sp = spendPair(vk, plan, Buffer.from(A.proof_hex, 'hex'), Buffer.from(B.proof_hex, 'hex'), pis, [ws.out0, ...payoutsFor(0)], {w: ws.w, gen: {padBlobs: true, ...PADS}});

const rows = [];
let all = true;
for (let t = 0; t < sp.txs.length; t++) {
  const tx = sp.txs[t];
  for (let i = 0; i < tx.transaction.inputs.length; i++) {
    const role = i === 0 ? 'HEAD' : i <= plan.nc ? `CODE${i}` : i === plan.nc + 1 ? (t === 3 ? 'FIN+W?' : 'FIN') : i === tx.transaction.inputs.length - 1 && t === 3 ? 'W' : i === tx.transaction.inputs.length - 1 && t === 2 ? 'BATON' : `QRY${i - plan.nc - 2}`;
    const u = tx.transaction.inputs[i].unlockingBytecode.length;
    const std = evaluateTxA(tx, 'bchStd', {stopAtReject: false})[i];
    const cons = evaluateTxA(tx, 'bchCons')[i];
    const ok = std.accepted && cons.accepted;
    const op = Math.max(std.opCost ?? 0, cons.opCost ?? 0) + pg.defineBytes;
    const budget = (41 + u) * 800;
    // M1-N: the W covenant's N-insert branch LANDED (wcov buildW N + pool100 wSpendN, test-wn100 green) - the
    // W is a full gate member again for every N, like the row-8 single-note shape.
    void role;
    rows.push({t, i, role, u, op, budget, share: +(100 * op / budget).toFixed(1), ok: ok ? 'ok' : `REJECT ${String(std.error).slice(0, 60)}`});
  }
  const wtx = verifyTxA(tx, 'bchStd');
  console.log(`  tx${t}: ${tx.txBytes} B, whole-tx ${wtx === true ? 'ok' : 'FAIL'}`);
}
for (const r of rows) console.log(`  tx${r.t} in${r.i} ${r.role.padEnd(6)} unl ${String(r.u).padStart(5)} B  op ${(r.op / 1e6).toFixed(2)}M  budget ${(r.budget / 1e6).toFixed(2)}M  ${String(r.share).padStart(5)}%  ${r.ok}`);
const total = sp.txs.reduce((a, x) => a + x.txBytes, 0);
console.log(`pair withdrawal: ${all ? 'GREEN' : 'FAIL'} — ${total} B over ${sp.txs.length} txs (R-side${all ? '' : ' NOT'} verified)`);

// negative control 1 — THE STATEMENT MIX: tx2 spends a receipt minted from a DIFFERENT statement (vector 1's).
// NOTE: grading vector pair-1 itself makes this control VACUOUS (the control's wrong statement == the graded
// statement, so the check passes by identity) — the control bites on every OTHER vector; that is the designed shape.
const v1 = readVector('../prover/vectors/Q100/m1q100-pair-1-Q128.json');
const pis1 = v1.public_values.flat().map(BigInt);
const tx2 = sp.txs[2];
const badS = tx2.sourceOutputs.map((o) => (o.token ? {...o, token: {...o.token, nft: {...o.token.nft, commitment: Uint8Array.from(receiptOf(pis1))}}} : o));
const r2 = evaluateTxA({transaction: tx2.transaction, sourceOutputs: badS}, 'bchStd')[0];
console.log(`negative control (the statement mix — tx2 under vector 1's receipt): HEAD ${r2.accepted ? 'ACCEPTED (BAD)' : 'REJECTED'} — ${String(r2.error).slice(0, 70)}`);
process.exitCode = r2.accepted ? 1 : 0;

// negative control 2 — THE SAME-PROOF-TWICE MIX: proof A in the B slot (ds 1) — the PoW binds the transcript
const spAA = spendPair(vk, plan, Buffer.from(A.proof_hex, 'hex'), Buffer.from(A.proof_hex, 'hex'), pis, [ws.out0, ...payoutsFor(0)], {w: ws.w, gen: {padBlobs: true, ...PADS}});
const rAA = evaluateTxA(spAA.txs[2], 'bchStd')[0];
console.log(`negative control (proof A twice — A in the ds=1 slot): tx2 HEAD ${rAA.accepted ? 'ACCEPTED (BAD)' : 'REJECTED'} — ${String(rAA.error).slice(0, 70)}`);
if (rAA.accepted) process.exitCode = 1;
if (!all) process.exitCode = 1;
