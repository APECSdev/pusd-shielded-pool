// Q100 STEP 7 GATE 2 (r100): the Q100 pair proofs through the ENGINE (genn100/gena100/layouta100) — the per-input
// op/budget table, the deliverable of build-spec row 7. Each proof grades as its own plan (the ds=0/ds=1 pairing in
// one withdrawal is row 8's tx-plan lane; here the DS rides the plan constant). The W input rides the final tx for
// the real shape, but its verdict is INFORMATIONAL this tranche: the S1/S2 genesis ring holds 32-B roots, so a 40-B
// Q100 ROOT is not in it — the Q100 W/ring rebuild is row 8 (the covenant carriers). The gate here: every R input
// accepted by both libauth VMs, every unlocking <= 10,000 B, every tx <= 100,000 B, every op budget respected.
// usage: node grade-a100.mjs [VECTOR.json] [nc] [qPerQry]
import {readVector} from '../../pq-stark-batch/onchain/layoutn.mjs';
import {vkxA} from './modela100.mjs';
import {makePlanA, spendA, programA, evaluateTxA, verifyTxA} from './layouta100.mjs';
import {poolOf, genesisState, wSpend, payoutsFor} from '../r/pool.mjs';

const path = process.argv[2] ?? '../prover/vectors/Q100/m1q100-pair-0-Q128.json';
const NC = +(process.argv[3] ?? 2), QPQ = +(process.argv[4] ?? 2);
const v = readVector(path);
const pis = v.public_values.flat().map(BigInt);
const rows = [];
for (const p of v.proofs) {
  const pv = {...v, proof_hex: p.proof_hex, set: p.set, ds: p.ds};
  const vk = vkxA(pv);
  const hl = vk.h / 8;
  const groups = Math.ceil(vk.Q / QPQ);
  const TXS = +(process.env.TXS ?? (vk.m1n > 1 ? 4 : 2));   // m1n: the sized pads + the bigger per-query data need the 4-tx spread for the 100-KB whole-tx gate
  const counts = Array.from({length: TXS}, (_, t) => Array.from({length: Math.floor(groups / TXS) + (t < groups % TXS ? 1 : 0)}, () => QPQ));
  const plan = {...makePlanA(vk, counts, {w: true, ds: p.ds, nc: NC, ctx: 'witness'})};   // ctx witness: the vector's proven CTX is not the t-9 payout recipe — the ctxCode() production check is row 8 with the real outputs
  if (process.env.PARTS) { plan.parts = JSON.parse(process.env.PARTS); if (plan.parts.length !== NC || plan.parts.reduce((a, x) => a + (x[1] - x[0]), 0) !== vk.C || plan.parts[0][0] !== 0 || plan.parts.some((x, j) => j && x[0] !== plan.parts[j - 1][1]) || plan.parts[NC - 1][1] !== vk.C) throw new Error('bad PARTS'); }
  const PADS = process.env.PADS_OFF ? {} : {padFin: vk.m1n > 1, padQry: vk.m1n > 1};
  const pg = programA(vk, pis, plan, {padBlobs: true, ...PADS});
  const pool = poolOf(pg);
  const ws = wSpend(pool, genesisState(), pis.slice(0, hl), pis.slice(hl, 2 * hl));
  const outputs = [ws.out0, ...payoutsFor(0)];
  const sp = spendA(vk, plan, Buffer.from(pv.proof_hex, 'hex'), pis, outputs, {w: ws.w, gen: {padBlobs: true, ...PADS}});
  const roleOf = (i, final) => (final && i === pg.wIdx ? 'W' : i === 0 ? 'HEAD' : i <= NC ? `CODE${i}` : i === NC + 1 ? 'FIN' : 'QRY');
  console.log(`\n=== proof ds=${p.ds}: R ${pg.redeem.length} B (SHA-256 ${pg.redeem.length <= 201 ? 'ok' : 'OVER'}), code ${pg.code.map((c) => c.length).join('/')} B, defineBytes ${pg.defineBytes}, plan ${plan.txs.map((tx) => tx.qry.length).join('|')} QRY inputs, nc=${NC}, parts ${JSON.stringify(plan.parts)}`);
  let rOk = true;
  for (const [t, tx] of sp.txs.entries()) {
    const final = t === sp.txs.length - 1;
    const std = evaluateTxA(tx, 'bchStd'), cons = evaluateTxA(tx, 'bchCons');
    const whole = verifyTxA(tx, 'bchStd');
    for (const [i, r] of std.entries()) {
      const role = roleOf(i, final), isW = role === 'W';
      const def = isW ? 0 : pg.defineBytes;
      const opB = Math.max(r.opCost, cons[i].opCost) + def, pct = +(100 * opB / r.budget).toFixed(1);
      const ok = r.accepted && cons[i].accepted && r.unlocking <= 10_000 && opB <= r.budget;
      if (!isW && !ok) rOk = false;
      console.log(`  tx${t} in${i} ${role.padEnd(6)} unl ${String(r.unlocking).padStart(5)} B  op ${(opB / 1e6).toFixed(2)}M  budget ${(r.budget / 1e6).toFixed(2)}M  ${String(pct).padStart(5)}%  ${isW ? (r.accepted && cons[i].accepted ? 'W-accept (old ring: informational)' : 'W-reject (expected: the S2 ring holds 32-B roots — row 8)') : ok ? 'ok' : 'OVER/BAD: ' + (r.error ?? cons[i].error ?? (opB > r.budget ? 'op budget' : 'unlocking'))}`);
    }
    console.log(`  tx${t}: ${tx.txBytes} B, whole-tx ${whole === true ? 'ok' : String(whole).slice(0, 60)}`);
    if (tx.txBytes > 100_000) rOk = false;
  }
  const total = sp.txs.reduce((a, t) => a + t.txBytes, 0);
  console.log(`proof ds=${p.ds}: ${rOk ? 'R-SIDE GREEN' : 'R-SIDE FAIL'} — total ${total} B over ${sp.txs.length} tx`);
  rows.push({ds: p.ds, ok: rOk, total, txs: sp.txs.map((t) => t.txBytes)});
}
console.log('\nSUMMARY:', JSON.stringify(rows));
process.exit(rows.every((r) => r.ok) ? 0 : 1);
