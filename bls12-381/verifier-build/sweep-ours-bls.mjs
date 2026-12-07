// sweep-ours-bls.mjs — the REAL-KEY liveness sweep: N snarkjs-minted proofs through the verifier on the
// real bch-2026 VM, consensus + standard. The gen-sweep-proofs pattern (the BN254 precedent): under a
// ceremony VK no trapdoor exists, so the sweep consumes the snarkjs-minted proof set instead of the
// synthetic mints. Run under BLS_VK_FIXTURES (the VK-derived program constants + the converter).
//   BLS_VK_FIXTURES=<file> SWEEP_PROOFS=<dir> [SWEEP_OUT=ours-sweep-report.json] node sweep-ours-bls.mjs
// with <dir>/proof-<i>.json + public-<i>.json for i = 0.. (stops at the first gap).
import assert from 'node:assert/strict';
import {readFileSync, writeFileSync} from 'node:fs';
import {fromSnarkjs} from './math.mjs';
import {pushesFor, unlockingsOf, ctxOf} from './transaction.mjs';
import {evalTx, verifyTx, txSize} from './vm.mjs';

const dir = process.env.SWEEP_PROOFS;
assert.ok(dir, 'usage: BLS_VK_FIXTURES=<file> SWEEP_PROOFS=<proofs dir> node sweep-ours-bls.mjs [out.json]');
const out = process.env.SWEEP_OUT ?? 'ours-sweep-report.json';
const cases = [];
for (let i = 0; ; i++) {
  try {
    const proof = JSON.parse(readFileSync(`${dir}/proof-${i}.json`, 'utf8'));
    const inputs = JSON.parse(readFileSync(`${dir}/public-${i}.json`, 'utf8'));
    cases.push({label: `sweep #${i}`, fx: fromSnarkjs({inputs, proof})});
  } catch (e) { if (e.code === 'ENOENT') break; throw e; }
}
assert.ok(cases.length >= 1, 'no proofs found in ' + dir);
const results = [];
for (const c of cases) {
  const {w, pushes} = pushesFor(c.fx); const unl = unlockingsOf(pushes); const ctx = ctxOf(unl);
  const row = {label: c.label, inputs: c.fx.inputs.map(String), nq: w.nq, unlocking: unl.map((u) => u.length), txBytes: txSize(ctx)};
  for (const mode of ['consensus', 'standard']) {
    const v = verifyTx(ctx, mode); const rs = evalTx(ctx, mode);
    row[mode] = {valid: v === true, error: v === true ? null : String(v), op: rs.map((x) => x.op), budget: rs.map((x) => x.budget), margin: rs.map((x) => x.budget - x.op), marginPct: rs.map((x) => +(100 * (1 - x.op / x.budget)).toFixed(3))};
  }
  row.standardSize = unl.every((u) => u.length <= 10000) && row.txBytes <= 100000;
  results.push(row);
  console.log(`${c.label.padEnd(12)} n_q ${String(w.nq).padStart(3)} U ${row.unlocking.join(',')} | cons ${row.consensus.valid ? 'ok' : 'FAIL'} ${row.consensus.marginPct.map((x) => x.toFixed(2)).join('/')}% | std ${row.standard.valid ? 'ok' : 'FAIL'} ${row.standard.marginPct.map((x) => x.toFixed(2)).join('/')}%`);
}
writeFileSync(out, JSON.stringify({kind: 'real-key liveness sweep (snarkjs-minted proofs)', n: results.length, results}, null, 1) + '\n');
const failed = results.filter((x) => !x.consensus.valid || !x.standard.valid || !x.standardSize);
const nqs = results.map((x) => Number(x.nq));
console.log(`cases ${results.length}, failed ${failed.length}; n_q range ${Math.min(...nqs)}..${Math.max(...nqs)}`);
for (const mode of ['consensus', 'standard']) for (let i = 0; i < 4; i++) {
  const m = results.reduce((a, x) => (x[mode].marginPct[i] < a[mode].marginPct[i] ? x : a));
  console.log(`min ${mode} margin input ${i}: ${m[mode].marginPct[i].toFixed(2)}% (${m[mode].margin[i]} op of ${m[mode].budget[i]}) at ${m.label}`);
}
assert.equal(failed.length, 0, `failed: ${failed.map((x) => x.label).join(', ')}`);
