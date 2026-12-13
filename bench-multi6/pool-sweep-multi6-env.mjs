// pool-sweep-multi6-env.mjs — the FUNDED-SCENARIO liveness sweep under the ENVELOPE-REVISION
// program (design v2: the float-scriptSig carrier — MULTI6-ENVELOPE-CARRIER-DESIGN.md).
//
// The port of pool-sweep-multi6.mjs (the pool-sweep-v3/bls pattern: the snarkjs-minted random
// scenario proofs, 64 cases — the fee carve, the two-category zero-fee multi2, the BCH topup),
// each spent as a REAL pool action through THE ENVELOPE-REISED program: every case's float
// input 6 carries the packet push; the topup's user input does not (the self-selector).
// Every input evaluated on the real bch-2026 VM, consensus + standard, with the per-input
// margins, the 10,000-B unlocking cap and the 100,000-B tx cap checked per case.
// The ORIGINAL sweep stays byte-pinned as the deployed-generation oracle.
//
// Usage (VPS, from the bench dir):
//   BLS_VK_FIXTURES=/root/bls-test/build_multi/our-multi6.fixtures.json \
//   SWEEP_MULTI6_INPUTS=/root/bls-test/sweep-multi6 SWEEP_MULTI6_PROOFS=/root/bls-test/sweep-multi6/proofs \
//     node pool-sweep-multi6-env.mjs
import assert from 'node:assert/strict';
import {readFileSync, writeFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
const LAYOUT = JSON.parse(readFileSync(new URL('./layout.json', import.meta.url), 'utf8'));
process.env.NATIVE_PLACE = JSON.stringify({...LAYOUT.place, blob: [1, 2, 3], blobLens: [4229, 2200]});
const {buildAll, setCovenant} = await import('./script.mjs');
const {prove, txPushes} = await import('./protocol.mjs');
const {fromSnarkjs} = await import('./math.mjs');
const {evalTx, verifyTx, p2sh32, unlockingsFor, txSize} = await import('./vm.mjs');
const {covenantParamsMulti6, carrierOfMulti6, carrierOutputMulti6, actionHashOfMulti6} = await import('./pool-hook-multi6.mjs');
const {covenantHookMulti6Env} = await import('./pool-hook-multi6-env.mjs');
const {buildWalkScriptsMulti6} = await import('./walk-scripts-multi6.mjs');
const {hLockPinsEnv, envPayload, envPinsFor, floatUnlocking, dummyPackets} = await import('./envelope-multi6.mjs');
const {nullSetFor} = await import('./smt-nullset.mjs');
const {pushData} = await import('./asm.mjs');

const sha = (b) => createHash('sha256').update(Buffer.from(b)).digest();
const CATEGORY_DISPLAY = process.env.POOL_CATEGORY_DISPLAY ?? '1111111111111111111111111111111111111111111111111111111111111111'; /* env-overridable: the F1 lesson */
const CATEGORY_ONCHAIN = Buffer.from(CATEGORY_DISPLAY, 'hex').reverse().toString('hex');

/* the walks + THE ENV H-locking + the ENVELOPE-revised hooked program */
const {walkA, walkB} = buildWalkScriptsMulti6(CATEGORY_ONCHAIN);
const WALK_LOCKS = [p2sh32(Uint8Array.from(walkA)), p2sh32(Uint8Array.from(walkB))];
const [walkAHash, walkBHash] = WALK_LOCKS.map((l) => sha(Uint8Array.from(l)));
const H = hLockPinsEnv(p2sh32, CATEGORY_ONCHAIN);
const envPins = envPinsFor(envPayload(dummyPackets(0xB0)), H);
process.env.POOL_NULLDATA_HASHES = JSON.stringify([walkAHash.toString('hex'), walkBHash.toString('hex')]);
process.env.POOL_TXIN_RANGE = JSON.stringify([7, 10]);
setCovenant(covenantHookMulti6Env(covenantParamsMulti6({categoryOnChain: CATEGORY_ONCHAIN}), {walkAHash, walkBHash, hLockHash: H.lockingHash, ...envPins}));
const hooked = buildAll();
const RD = Uint8Array.from(hooked.R), blob = Uint8Array.from(hooked.blob), lock = Uint8Array.from(p2sh32(RD));
console.log(`hooked(env) program: ${blob.length} B, R ${RD.length} B, walkA ${walkA.length} B / walkB ${walkB.length} B, env-H-lock ${H.script.length} B`);

/* ── the cases: input-sweep-<i>.json + proof/public-<i>.json (minted under the FINAL chain) ── */
const INDIR = process.env.SWEEP_MULTI6_INPUTS ?? '/root/bls-test/sweep-multi6';
const PDIR = process.env.SWEEP_MULTI6_PROOFS ?? '/root/bls-test/sweep-multi6/proofs';
const OUT = process.env.POOL_SWEEP_MULTI6_OUT ?? 'pool-sweep-multi6-env-report.json';
const cases = [];
for (let i = 0; ; i++) {
    try {
        const input = JSON.parse(readFileSync(`${INDIR}/input-sweep-${i}.json`, 'utf8'));
        const proof = JSON.parse(readFileSync(`${PDIR}/proof-${i}.json`, 'utf8'));
        const publicSignals = JSON.parse(readFileSync(`${PDIR}/public-${i}.json`, 'utf8'));
        const kind = BigInt(input.bchSign) === 1n ? 'fee' : (BigInt(input.bchAbs) > 0n ? 'topup' : 'multi');   /* derived — the inputs carry no extra fields */
        cases.push({label: `sweep #${i}`, kind, input, fx: fromSnarkjs({inputs: publicSignals, proof})});
    } catch (e) { if (e.code === 'ENOENT') break; throw e; }
}
assert.ok(cases.length >= 1, 'no sweep proofs found');
console.log(`${cases.length} sweep cases loaded (${cases.filter((c) => c.kind === 'fee').length} fee, ${cases.filter((c) => c.kind === 'multi').length} multi, ${cases.filter((c) => c.kind === 'topup').length} topup)`);

const U = (x) => new Uint8Array(x);
const cat = U(Buffer.from(CATEGORY_DISPLAY, 'hex'));
const le32 = (v) => { const b = Buffer.alloc(32); let x = BigInt(v); for (let i = 0; i < 32; i++) { b[i] = Number(x & 0xffn); x >>= 8n; } return b; };
const TRUE = U(Buffer.from([0x51]));
const EMPTY = new Uint8Array(0);
/* THE ENVELOPE: each case's float carries a packet push (the per-case tag varies the packets) */
const pkFor = (tag) => floatUnlocking(envPayload(dummyPackets(tag)), H);
const poolSources = (stateCommit, floatSats) => [
    {lockingBytecode: lock, valueSatoshis: 1000n},
    {lockingBytecode: lock, valueSatoshis: 1000n},
    {lockingBytecode: lock, valueSatoshis: 1000n},
    {lockingBytecode: lock, valueSatoshis: 1000n, token: {category: cat, amount: 0n, nft: {capability: 'mutable', commitment: U(stateCommit)}}},
    {lockingBytecode: U(WALK_LOCKS[0]), valueSatoshis: 1000n},
    {lockingBytecode: U(WALK_LOCKS[1]), valueSatoshis: 1000n},
    {lockingBytecode: U(H.locking), valueSatoshis: floatSats},
];
const wrapO = (o) => ({...o, lockingBytecode: U(o.lockingBytecode), ...(o.token ? {token: {category: U(o.token.category), amount: o.token.amount, ...(o.token.nft ? {nft: {capability: o.token.nft.capability, commitment: U(o.token.nft.commitment)}} : {})}} : {})});

const results = [];
for (const [ci, c] of cases.entries()) {
    const I = c.input;
    const sc = {nf0: BigInt(I.nf[0]), nf1: BigInt(I.nf[1]), cm0: BigInt(I.cm[0]), cm1: BigInt(I.cm[1]), cm2: BigInt(I.cm[2]),
        depCatHi: BigInt(I.depCatHi), depCatLo: BigInt(I.depCatLo),
        pv: BigInt(I.publicValueAbs), pvSign: BigInt(I.publicValueSign),
        bch: BigInt(I.bchAbs), bchSign: BigInt(I.bchSign), newRoot: BigInt(I.newMerkleRoot)};
    const n0 = BigInt(c.fx.inputs[0]), n1 = BigInt(c.fx.inputs[1]);
    assert.equal(actionHashOfMulti6(sc).toString(), n1.toString(), c.label + ': actionHash mismatch — input/proof inconsistent');

    /* the SMT walks from the empty root (the fresh-pool model — smt-nullset's own checks) */
    const ns = nullSetFor(sc.nf0, sc.nf1);
    const carr = carrierOfMulti6(sc);
    const stateCommit = Buffer.concat([le32(n0), ns.nullSetRootBefore]);
    const newCommit = Buffer.concat([le32(sc.newRoot), ns.finalNullRoot]);

    /* the witness + the class-shaped tx */
    const w = prove(c.fx);
    const pushes = txPushes(w, blob);
    const program = unlockingsFor(pushes, RD).map((u) => U(u));
    const walkW = [
        U([...pushData(ns.midRoot), ...pushData(Buffer.concat(ns.sibsA)), ...pushData(U(walkA))]),
        U([...pushData(Buffer.concat(ns.sibsB)), ...pushData(U(walkB))]),
    ];
    /* the float is sized PER CASE (the production model): fee cases carry fIn = fee + a
       2000-sat buffer so the carved float' stays above the standard dust floor. */
    const fIn = sc.bchSign === 1n ? sc.bch + 2000n : 5000n, fOut = fIn + sc.bch - 2n * sc.bch * sc.bchSign;
    const inputs = [...program, ...walkW, pkFor(0xC0 + ci)];
    const sources = poolSources(stateCommit, fIn);
    const outputs = [
        {lockingBytecode: U(carrierOutputMulti6(carr)), valueSatoshis: 0n},
        {lockingBytecode: lock, valueSatoshis: 1000n, token: {category: cat, amount: 0n, nft: {capability: 'mutable', commitment: U(newCommit)}}},
        {lockingBytecode: lock, valueSatoshis: 1000n}, {lockingBytecode: lock, valueSatoshis: 1000n}, {lockingBytecode: lock, valueSatoshis: 1000n},
        {lockingBytecode: U(WALK_LOCKS[0]), valueSatoshis: 1000n},
        {lockingBytecode: U(WALK_LOCKS[1]), valueSatoshis: 1000n},
        {lockingBytecode: U(H.locking), valueSatoshis: fOut},
    ];
    if (sc.bchSign === 0n && sc.bch > 0n) {   /* the TOPUP class: the user's sats input + the change */
        sources.push({lockingBytecode: TRUE, valueSatoshis: sc.bch + 1000n});
        inputs.push(EMPTY);
        outputs.push({lockingBytecode: TRUE, valueSatoshis: 1000n});
    }
    const ctxP = {sourceOutputs: sources.map(wrapO),
        transaction: {version: 2, locktime: 0, inputs: inputs.map((u, n) => ({outpointIndex: n, outpointTransactionHash: new Uint8Array(32), sequenceNumber: 0, unlockingBytecode: U(u)})), outputs: outputs.map(wrapO)}};

    const row = {label: c.label, kind: c.kind, nq: w.nq, unlocking: inputs.map((u) => u.length), txBytes: txSize(ctxP)};
    for (const mode of ['consensus', 'standard']) {
        const v = verifyTx(ctxP, mode); const rs = evalTx(ctxP, mode);
        row[mode] = {valid: v === true, error: v === true ? null : String(v), op: rs.map((x) => x.op), budget: rs.map((x) => x.budget), marginPct: rs.map((x) => +(100 * (1 - x.op / x.budget)).toFixed(3))};
    }
    row.standardSize = inputs.every((u) => u.length <= 10000) && row.txBytes <= 100000;
    results.push(row);
    console.log(`${c.label.padEnd(10)} ${c.kind.padEnd(6)} n_q ${String(w.nq).padStart(3)} U ${row.unlocking.join(',')} | cons ${row.consensus.valid ? 'ok' : 'FAIL'} ${row.consensus.marginPct.map((x) => x.toFixed(2)).join('/')}% | std ${row.standard.valid ? 'ok' : 'FAIL'} ${row.standard.marginPct.map((x) => x.toFixed(2)).join('/')}%`);
}

writeFileSync(OUT, JSON.stringify({kind: 'funded-scenario liveness sweep under the ENVELOPE-REVISION program (the float-scriptSig carrier, design v2)', n: results.length, results}, null, 1) + '\n');
const failed = results.filter((x) => !x.consensus.valid || !x.standard.valid || !x.standardSize);
const nqs = results.map((x) => Number(x.nq));
console.log(`cases ${results.length}, failed ${failed.length}; n_q range ${Math.min(...nqs)}..${Math.max(...nqs)}`);
for (const mode of ['consensus', 'standard']) for (let i = 0; i < 8; i++) {
    const m = results.reduce((a, x) => (x[mode].marginPct.length > i && x[mode].marginPct[i] < (a[mode].marginPct[i] ?? Infinity) ? x : a));
    if (m[mode].marginPct[i] === undefined) break;
    console.log(`min ${mode} margin input ${i}: ${m[mode].marginPct[i].toFixed(2)}% at ${m.label} (${m.kind})`);
}
assert.equal(failed.length, 0, `failed: ${failed.map((x) => x.label).join(', ')}`);
console.log('POOL-SWEEP-MULTI6-ENV COMPLETE');
