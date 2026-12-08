// pool-sweep-bls.mjs — the FUNDED-SCENARIO liveness sweep under the HOOKED BLS program.
//
// The pool-sweep-v3 pattern (the BN254 69/0 precedent): the 64 snarkjs-minted transfer-class
// proofs, each spent as a REAL six-input pool action — the tagged fuel pair, the tokenless
// step, the state NFT, the two P2SH32-wrapped walk inputs — every input evaluated on the real
// bch-2026 VM, consensus + standard, with the per-input margins, the 10,000-B unlocking cap
// and the 100,000-B tx cap checked per case. The acceptance suite already covers the four
// action classes (transfer/shield/unshield/deposit) at the fixtures; this sweep measures the
// random-statement spread of the transfer class at the funded pool shape.
//
// Usage (VPS, from the bench dir):
//   BLS_VK_FIXTURES=/root/bls-test/our-bls.fixtures.json SWEEP_INPUTS=/root/bls-test/sweep-ws/sweep-inputs \
//   SWEEP_PROOFS=/root/bls-test/sweep-ws/sweep-proofs [POOL_SWEEP_OUT=pool-sweep-bls-report.json] \
//     node pool-sweep-bls.mjs
import assert from 'node:assert/strict';
import {readFileSync, writeFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
const LAYOUT = JSON.parse(readFileSync(new URL('./layout.json', import.meta.url), 'utf8'));
process.env.NATIVE_PLACE = JSON.stringify({...LAYOUT.place, blob: [1, 2, 3], blobLens: [4229, 2200]});
const {buildAll, setCovenant} = await import('./script.mjs');
const {prove, txPushes} = await import('./protocol.mjs');
const {fromSnarkjs} = await import('./math.mjs');
const {VMS, p2sh32, unlockingsFor, evalTx, verifyTx, txSize} = await import('./vm.mjs');
const {covenantHook, covenantParams, carrierOf, carrierOutput, actionHashOf} = await import('./pool-hook-bls.mjs');
const {buildWalkScripts, walkAWitness, walkBWitness} = await import('./walk-scripts.mjs');
const {pushData} = await import('./asm.mjs');

const sha = (b) => createHash('sha256').update(Buffer.from(b)).digest();
const CATEGORY_DISPLAY = process.env.POOL_CATEGORY_DISPLAY ?? '2469acc5afa4b10cb5b5c04afb89c3a3ffd61c5da9c01e26d00951cae2a02544'; /* env-overridable: set POOL_CATEGORY_DISPLAY to the DEPLOYED category (the F1 lesson) */
const CATEGORY_ONCHAIN = Buffer.from(CATEGORY_DISPLAY, 'hex').reverse().toString('hex');

/* the walk scripts + their P2SH32 wraps (v3.1: the 4w pins hash the WRAPPED lockings) */
const {walkA, walkB} = buildWalkScripts(CATEGORY_ONCHAIN, {idx: {state: 3, walkA: 4, walkB: 5}});
const WALK_LOCKS = [p2sh32(Uint8Array.from(walkA)), p2sh32(Uint8Array.from(walkB))];
const [walkAHash, walkBHash] = WALK_LOCKS.map((l) => sha(Uint8Array.from(l)));
process.env.POOL_NULLDATA_HASHES = JSON.stringify([walkAHash.toString('hex'), walkBHash.toString('hex')]);
setCovenant(covenantHook(covenantParams({categoryOnChain: CATEGORY_ONCHAIN}), 3, {walkAHash, walkBHash, walkAIndex: 4, walkBIndex: 5}));
const hooked = buildAll();
const RD = Uint8Array.from(hooked.R), blob = Uint8Array.from(hooked.blob), lock = Uint8Array.from(p2sh32(RD));
console.log(`hooked program: ${blob.length} B, R ${RD.length} B, walkA ${walkA.length} B / walkB ${walkB.length} B`);

/* ── the hook-level nullifier SMT helpers (SHA256, D=254) — copied verbatim from the
   fixture generator gen-our-fixtures-bls12381.mjs (the curve-independent walk machinery) ── */
const NULL_D = 254;
const sha256b = (b) => createHash('sha256').update(b).digest();
const szh = [Buffer.alloc(32)]; for (let i = 1; i <= NULL_D; i++) szh.push(sha256b(Buffer.concat([szh[i - 1], szh[i - 1]])));
const MARKER = Buffer.from([1, ...Array(31).fill(0)]);
const bitOf = (k, i) => (k[i >> 3] >> (i & 7)) & 1;
function smtWalkJS(leaf, key, sibs) { let cur = Buffer.from(leaf); for (let i = 0; i < NULL_D; i++) { const bit = bitOf(key, i); const left = bit ? sibs[i] : cur; const right = bit ? cur : sibs[i]; cur = sha256b(Buffer.concat([left, right])); } return cur; }
function makeSmt(keysHex) {
    const S = keysHex.map(h => Buffer.from(h, 'hex')); const memo = new Map();
    function subtree(mk, h) {
        const id = mk.toString('hex') + '|' + h; if (memo.has(id)) return memo.get(id);
        let any = false; for (const k of S) { let ok = true; for (let b = h; b < NULL_D; b++) if (bitOf(k, b) !== bitOf(mk, b)) { ok = false; break; } if (ok) { any = true; break; } }
        let r; if (!any) r = szh[h]; else if (h === 0) r = MARKER; else {
            const mk0 = Buffer.from(mk); mk0[(h - 1) >> 3] &= ~(1 << ((h - 1) & 7)) & 0xff; const mk1 = Buffer.from(mk); mk1[(h - 1) >> 3] |= 1 << ((h - 1) & 7);
            r = sha256b(Buffer.concat([subtree(mk0, h - 1), subtree(mk1, h - 1)]));
        }
        memo.set(id, r); return r;
    }
    return {
        root: () => subtree(Buffer.alloc(32), NULL_D),
        siblingsFor: k => Array.from({length: NULL_D}, (_, i) => { const mk = Buffer.from(k); mk[i >> 3] ^= 1 << (i & 7); return subtree(mk, i); })
    };
}
const be32 = (bi) => { const b = Buffer.alloc(32, 0); let x = BigInt(bi); for (let i = 31; i >= 0 && x > 0n; i--) { b[i] = Number(x & 0xffn); x >>= 8n; } return b; };
const le32b = (bi) => Buffer.from(be32(bi)).reverse();   // the carrier's 32-B LE slice = the SMT key
function actionHashSHA256(nf0, nf1, cm0, cm1, cm2, pvAbs, pvSign, category, newRoot) {
    const pre = Buffer.concat([be32(nf0), be32(nf1), be32(cm0), be32(cm1), be32(cm2), be32(pvAbs), be32(pvSign), be32(category), be32(newRoot)]);
    const h = sha256b(pre); h[0] &= 0x1f; return BigInt('0x' + h.toString('hex'));
}
const to32LE = (v) => { const b = Buffer.alloc(32); let x = BigInt(v); for (let i = 0; i < 32; i++) { b[i] = Number(x & 0xffn); x >>= 8n; } return b; };

/* ── the cases: input-sweep-<i>.json (the scenario limbs) + proof/public-<i>.json ── */
const INDIR = process.env.SWEEP_INPUTS ?? '/root/bls-test/sweep-ws/sweep-inputs';
const PDIR = process.env.SWEEP_PROOFS ?? '/root/bls-test/sweep-ws/sweep-proofs';
const OUT = process.env.POOL_SWEEP_OUT ?? 'pool-sweep-bls-report.json';
const cases = [];
for (let i = 0; ; i++) {
    try {
        const input = JSON.parse(readFileSync(`${INDIR}/input-sweep-${i}.json`, 'utf8'));
        const proof = JSON.parse(readFileSync(`${PDIR}/proof-${i}.json`, 'utf8'));
        const publicSignals = JSON.parse(readFileSync(`${PDIR}/public-${i}.json`, 'utf8'));
        cases.push({label: `sweep #${i}`, input, fx: fromSnarkjs({inputs: publicSignals, proof})});
    } catch (e) { if (e.code === 'ENOENT') break; throw e; }
}
assert.ok(cases.length >= 1, 'no sweep proofs found');
console.log(`${cases.length} sweep cases loaded`);

const cat = Uint8Array.from(Buffer.from(CATEGORY_DISPLAY, 'hex'));
const balance = 1000n;
const results = [];
for (const c of cases) {
    const I = c.input;
    const nf0 = BigInt(I.nf[0]), nf1 = BigInt(I.nf[1]);
    const cm0 = BigInt(I.cm[0]), cm1 = BigInt(I.cm[1]), cm2 = BigInt(I.cm[2]);
    const newRoot = BigInt(I.newMerkleRoot), pv = BigInt(I.publicValueAbs), sign = BigInt(I.publicValueSign);
    const n0 = BigInt(c.fx.inputs[0]), n1 = BigInt(c.fx.inputs[1]);
    assert.equal(actionHashSHA256(nf0, nf1, cm0, cm1, cm2, pv, sign, BigInt('0x' + CATEGORY_DISPLAY.replace(/^0x/, '')), newRoot).toString()  /* category from the env const — the F1 lesson: no second hardcoded category anywhere */, n1.toString(), c.label + ': actionHash mismatch — input/proof inconsistent');

    /* the nullSet walk data from the EMPTY root (the fresh-pool model) + the 4-check discipline */
    const kA = le32b(nf0), kB = le32b(nf1);
    const smt0 = makeSmt([]); const emptyRoot = smt0.root();
    const sibsA = smt0.siblingsFor(kA);
    assert.ok(smtWalkJS(Buffer.alloc(32), kA, sibsA).equals(emptyRoot), c.label + ': SMT old-walk A mismatch');
    const midRoot = smtWalkJS(MARKER, kA, sibsA);
    const smt1 = makeSmt([kA.toString('hex')]);
    assert.ok(smt1.root().equals(midRoot), c.label + ': midRoot mismatch');
    const sibsB = smt1.siblingsFor(kB);
    assert.ok(smtWalkJS(Buffer.alloc(32), kB, sibsB).equals(midRoot), c.label + ': SMT old-walk B mismatch');
    const finalNullRoot = smtWalkJS(MARKER, kB, sibsB);
    const smt2 = makeSmt([kA.toString('hex'), kB.toString('hex')]);
    assert.ok(smt2.root().equals(finalNullRoot), c.label + ': finalNullRoot mismatch');

    /* the scenario: carrier, tag, commitments */
    const sc = {nf0, nf1, cm0, cm1, cm2, newRoot, pv, sign};
    const carr = carrierOf(sc, 3);
    const tag = sha(carr.subarray(0, 64));
    const newBal = balance + pv - 2n * sign * pv;
    const stateCommit = Buffer.concat([to32LE(n0), emptyRoot]);
    const newCommit = Buffer.concat([to32LE(newRoot), finalNullRoot]);

    /* the witness + the six-input tx — prove + txPushes against the HOOKED blob (transaction.mjs's
       pushesFor embeds the on-disk STOCK program — the measured trap this sweep's first run hit) */
    const w = prove(c.fx);
    const pushes = txPushes(w, blob);
    const program = unlockingsFor(pushes, RD).map((u) => Uint8Array.from(u));
    const walkW = [
        Uint8Array.from([...walkAWitness(midRoot, sibsA), ...pushData(Uint8Array.from(walkA))]),
        Uint8Array.from([...walkBWitness(sibsB), ...pushData(Uint8Array.from(walkB))]),
    ];
    const unlockings = [...program, ...walkW];
    const token = (commitment, amount) => ({category: cat, amount, nft: {capability: 'mutable', commitment: Uint8Array.from(commitment)}});
    const sourceOutputs = [
        {lockingBytecode: lock, valueSatoshis: 1000n, token: token(tag, sign === 0n ? pv : 0n)},
        {lockingBytecode: lock, valueSatoshis: 1000n, token: token(tag, 0n)},
        {lockingBytecode: lock, valueSatoshis: 1000n},
        {lockingBytecode: lock, valueSatoshis: 1000n, token: token(stateCommit, balance)},
        {lockingBytecode: Uint8Array.from(WALK_LOCKS[0]), valueSatoshis: 300n},
        {lockingBytecode: Uint8Array.from(WALK_LOCKS[1]), valueSatoshis: 300n},
    ];
    const outputs = [
        {lockingBytecode: Uint8Array.from(carrierOutput(carr)), valueSatoshis: 0n},
        {lockingBytecode: lock, valueSatoshis: 1000n, token: token(newCommit, newBal)},
    ];
    if (sign === 1n) outputs.push({lockingBytecode: Uint8Array.from([0x76, 0xa9, 0x14, ...new Uint8Array(20), 0x88, 0xac]), valueSatoshis: 546n, token: {category: cat, amount: pv}});
    const ctxP = {sourceOutputs: sourceOutputs.map((o) => ({...o, lockingBytecode: new Uint8Array(o.lockingBytecode), ...(o.token ? {token: {category: new Uint8Array(o.token.category), amount: o.token.amount, nft: {capability: o.token.nft.capability, commitment: new Uint8Array(o.token.nft.commitment)}}} : {})})),
        transaction: {version: 2, locktime: 0, inputs: unlockings.map((u, n) => ({outpointIndex: n, outpointTransactionHash: new Uint8Array(32), sequenceNumber: 0, unlockingBytecode: new Uint8Array(u)})), outputs: outputs.map((o) => ({...o, lockingBytecode: new Uint8Array(o.lockingBytecode), ...(o.token ? {token: {category: new Uint8Array(o.token.category), amount: o.token.amount, nft: {capability: o.token.nft.capability, commitment: new Uint8Array(o.token.nft.commitment)}}} : {})}))}};

    const row = {label: c.label, nq: w.nq, unlocking: unlockings.map((u) => u.length), txBytes: txSize(ctxP)};
    for (const mode of ['consensus', 'standard']) {
        const v = verifyTx(ctxP, mode); const rs = evalTx(ctxP, mode);
        row[mode] = {valid: v === true, error: v === true ? null : String(v), op: rs.map((x) => x.op), budget: rs.map((x) => x.budget), marginPct: rs.map((x) => +(100 * (1 - x.op / x.budget)).toFixed(3))};
    }
    row.standardSize = unlockings.every((u) => u.length <= 10000) && row.txBytes <= 100000;
    results.push(row);
    console.log(`${c.label.padEnd(12)} n_q ${String(w.nq).padStart(3)} U ${row.unlocking.join(',')} | cons ${row.consensus.valid ? 'ok' : 'FAIL'} ${row.consensus.marginPct.map((x) => x.toFixed(2)).join('/')}% | std ${row.standard.valid ? 'ok' : 'FAIL'} ${row.standard.marginPct.map((x) => x.toFixed(2)).join('/')}%`);
}

writeFileSync(OUT, JSON.stringify({kind: 'funded-scenario liveness sweep under the HOOKED BLS program (the six-input pool shape)', n: results.length, results}, null, 1) + '\n');
const failed = results.filter((x) => !x.consensus.valid || !x.standard.valid || !x.standardSize);
const nqs = results.map((x) => Number(x.nq));
console.log(`cases ${results.length}, failed ${failed.length}; n_q range ${Math.min(...nqs)}..${Math.max(...nqs)}`);
for (const mode of ['consensus', 'standard']) for (let i = 0; i < 6; i++) {
    const m = results.reduce((a, x) => (x[mode].marginPct[i] < a[mode].marginPct[i] ? x : a));
    console.log(`min ${mode} margin input ${i}: ${m[mode].marginPct[i].toFixed(2)}% at ${m.label}`);
}
assert.equal(failed.length, 0, `failed: ${failed.map((x) => x.label).join(', ')}`);
console.log('POOL-SWEEP-BLS COMPLETE');
