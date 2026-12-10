// pool-build-multi6.mjs — the MULTI-ASSET pool program BUILD RECORD (plain + hooked) + the
// first class smokes (BLS12-381, the fee-from-pool generation).
//
// The port of pool-build-bls.mjs. Emits the record fields for BOTH programs, then runs THREE of
// the five action classes through the FULL program on the real bch-2026 VM (consensus + standard,
// every input evaluated): the zero-user-IO TRANSFER-FEE (7 inputs — the fee carve from the
// float), the DEPOSIT-SPAWN (8 inputs — the user's signed deposit, the deposit-category binding,
// the spawned holdings), and the UNSHIELD (8 inputs — the tokH legs + the payout). The remaining
// classes (multi2, bch-topup, deposit-existing) + the full rejection battery = the acceptance
// suite (pool-test-multi6.mjs, the next tranche).
//
// THE SHAPES (MULTI6-COVENANT-PORT-DESIGN.md §2, corrected):
//   inputs  0,1,2 = program dust (tokenless, R)   3 = the state NFT   4,5 = walkA/walkB
//           6 = the BCH float (H-locking — the 7th input)   7 = tokH | the user   8 = the user
//   outputs 0 = carrier   1 = state'   2,3,4 = dust'   5,6 = walks'   7 = float'
//           8 = tokH'   9 = the payout (unshield)   +1 = the user change (deposit/topup)
//
// Usage (VPS, from the bench dir):
//   BLS_VK_FIXTURES=/root/bls-test/build_multi/our-multi6.fixtures.json \
//   MULTI6_FIXDIR=/root/bls-test/fixtures-multi6-bls12381 \
//   POOL_CATEGORY_DISPLAY=<the pool category hex> node pool-build-multi6.mjs
import assert from 'node:assert/strict';
import {readFileSync, writeFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
const LAYOUT = JSON.parse(readFileSync(new URL('./layout.json', import.meta.url), 'utf8'));
process.env.NATIVE_PLACE = JSON.stringify({...LAYOUT.place, blob: [1, 2, 3], blobLens: [4229, 2200]});
const {buildAll, setCovenant} = await import('./script.mjs');
const {prove, txPushes} = await import('./protocol.mjs');
const {evalTx, verifyTx, p2sh32, unlockingsFor, txSize, VMS} = await import('./vm.mjs');
const {covenantHookMulti6, covenantParamsMulti6, carrierOfMulti6, carrierOutputMulti6, actionHashOfMulti6} = await import('./pool-hook-multi6.mjs');
const {buildWalkScriptsMulti6} = await import('./walk-scripts-multi6.mjs');
const {hLockPins} = await import('./hlock-multi6.mjs');
const {nullSetFor} = await import('./smt-nullset.mjs');
const {pushData} = await import('./asm.mjs');
const {FIXTURES} = await import('./math.mjs');

const sha = (b) => createHash('sha256').update(Buffer.from(b)).digest();
const shaHex = (b) => sha(b).toString('hex');
const CATEGORY_DISPLAY = process.env.POOL_CATEGORY_DISPLAY ?? '1111111111111111111111111111111111111111111111111111111111111111';
const CATEGORY_ONCHAIN = Buffer.from(CATEGORY_DISPLAY, 'hex').reverse().toString('hex');
const FIXDIR = process.env.MULTI6_FIXDIR ?? '/root/bls-test/fixtures-multi6-bls12381';

/* the walks (the ONLY delta: the 242-B carrier) + the H-locking (the state-pin covenant) */
const {walkA, walkB} = buildWalkScriptsMulti6(CATEGORY_ONCHAIN);
const WALK_LOCKS = [p2sh32(Uint8Array.from(walkA)), p2sh32(Uint8Array.from(walkB))];
const [walkAHash, walkBHash] = WALK_LOCKS.map((l) => sha(Uint8Array.from(l)));
const H = hLockPins(p2sh32, CATEGORY_ONCHAIN);
console.log(`walks: A ${walkA.length} B (wrap ${WALK_LOCKS[0].length} sha ${shaHex(Uint8Array.from(WALK_LOCKS[0])).slice(0, 12)}…), B ${walkB.length} B; H-lock ${H.script.length} B (wrap ${H.locking.length} sha ${shaHex(H.locking).slice(0, 12)}…)`);

/* the PLAIN program under the multi VK (no hook, no pool pins) */
const plain = buildAll();
console.log(`plain: program ${plain.blob.length} B ${shaHex(plain.blob)}, R ${plain.R.length} B ${shaHex(plain.R)}`);

/* the HOOKED program: the graph pins (the walk hashes + the TXIN RANGE) + the multi hook */
process.env.POOL_NULLDATA_HASHES = JSON.stringify([walkAHash.toString('hex'), walkBHash.toString('hex')]);
process.env.POOL_TXIN_RANGE = JSON.stringify([7, 10]);
setCovenant(covenantHookMulti6(covenantParamsMulti6({categoryOnChain: CATEGORY_ONCHAIN}), {walkAHash, walkBHash, hLockHash: H.lockingHash}));
const hooked = buildAll();
const R = Uint8Array.from(hooked.R), blob = Uint8Array.from(hooked.blob), lock = Uint8Array.from(p2sh32(R));
console.log(`hooked: program ${blob.length} B ${shaHex(blob)}, R ${R.length} B ${shaHex(R)}, locking ${shaHex(lock)}`);

/* ── the smoke machinery ─────────────────────────────────────────────────── */
const le32 = (v) => { const b = Buffer.alloc(32); let x = BigInt(v); for (let i = 0; i < 32; i++) { b[i] = Number(x & 0xffn); x >>= 8n; } return b; };
const U = (x) => new Uint8Array(x);
const cat = U(Buffer.from(CATEGORY_DISPLAY, 'hex'));
const PUSD_DISPLAY = '2469acc5afa4b10cb5b5c04afb89c3a3ffd61c5da9c01e26d00951cae2a02544';
const pusd = U(Buffer.from(PUSD_DISPLAY, 'hex'));

/* the shared six pool sources: prog dust ×3, the state, the walks, the float */
const poolSources = (stateCommit, floatSats) => [
    {lockingBytecode: lock, valueSatoshis: 1000n},
    {lockingBytecode: lock, valueSatoshis: 1000n},
    {lockingBytecode: lock, valueSatoshis: 1000n},
    {lockingBytecode: lock, valueSatoshis: 1000n, token: {category: cat, amount: 0n, nft: {capability: 'mutable', commitment: U(stateCommit)}}},
    {lockingBytecode: U(WALK_LOCKS[0]), valueSatoshis: 1000n},
    {lockingBytecode: U(WALK_LOCKS[1]), valueSatoshis: 1000n},
    {lockingBytecode: U(H.locking), valueSatoshis: floatSats},
];

function smoke(label, slot, build) {
    const inp = JSON.parse(readFileSync(`${FIXDIR}/input-${label}.json`, 'utf8'));
    const nf0 = BigInt(inp.nf[0]), nf1 = BigInt(inp.nf[1]);
    const cm = inp.cm.map(BigInt);
    const sc = {
        nf0, nf1, cm0: cm[0], cm1: cm[1], cm2: cm[2],
        depCatHi: BigInt(inp.depCatHi), depCatLo: BigInt(inp.depCatLo),
        pv: BigInt(inp.publicValueAbs), pvSign: BigInt(inp.publicValueSign),
        bch: BigInt(inp.bchAbs), bchSign: BigInt(inp.bchSign),
        newRoot: BigInt(inp.newMerkleRoot),
    };
    const n0 = BigInt(inp.merkleRoot);
    const fx = FIXTURES[slot];
    assert.equal(fx.inputs[0].toString(), n0.toString(), `${label}: n0 == the input merkleRoot`);
    const ah = actionHashOfMulti6(sc);
    assert.equal(fx.inputs[1].toString(), ah.toString(), `${label}: n1 == the packed actionHash`);

    const carr = carrierOfMulti6(sc);
    const ns = nullSetFor(nf0, nf1);
    const stateCommit = Buffer.concat([le32(n0), ns.nullSetRootBefore]);
    const newCommit = Buffer.concat([le32(sc.newRoot), ns.finalNullRoot]);

    /* the witness: 4 program unlockings + the 2 walk unlockings (+ the class inputs) */
    const w = prove(fx);
    const pushes = txPushes(w, blob);
    const un4 = unlockingsFor(pushes, R);
    const walkW = [
        Uint8Array.from([...pushData(ns.midRoot), ...pushData(Buffer.concat(ns.sibsA)), ...pushData(Uint8Array.from(walkA))]),
        Uint8Array.from([...pushData(Buffer.concat(ns.sibsB)), ...pushData(Uint8Array.from(walkB))]),
    ];
    const inputs = [...un4, ...walkW, ...build.extraInputs(H, ns)];
    const {sources, outputs} = build.shape(sc, carr, stateCommit, newCommit, ns, H);
    const ctx = {
        sourceOutputs: sources,
        transaction: {version: 2, locktime: 0, inputs: inputs.map((u, n) => ({outpointIndex: n, outpointTransactionHash: new Uint8Array(32), sequenceNumber: 0, unlockingBytecode: u})), outputs},
    };
    /* EVERY byte into the VM is a PLAIN Uint8Array (the Buffer-aliasing landmine) */
    const ctxP = {sourceOutputs: sources.map((o) => ({...o, lockingBytecode: U(o.lockingBytecode), ...(o.token ? {token: {category: U(o.token.category), amount: o.token.amount, ...(o.token.nft ? {nft: {capability: o.token.nft.capability, commitment: U(o.token.nft.commitment)}} : {})}} : {})})),
        transaction: {...ctx.transaction, inputs: ctx.transaction.inputs.map((i) => ({...i, unlockingBytecode: U(i.unlockingBytecode)})), outputs: outputs.map((o) => ({...o, lockingBytecode: U(o.lockingBytecode), ...(o.token ? {token: {category: U(o.token.category), amount: o.token.amount, ...(o.token.nft ? {nft: {capability: o.token.nft.capability, commitment: U(o.token.nft.commitment)}} : {})}} : {})}))}};
    console.log(`\n=== ${label}: ${txSize(ctxP)} B, ${inputs.length} inputs (${inputs.map((u) => u.length).join(',')}), ${outputs.length} outputs ===`);
    for (const mode of ['consensus', 'standard']) {
        const rs = evalTx(ctxP, mode);
        if (rs.some((x) => !x.ok)) {
            try {
                const st = VMS[mode].debug({inputIndex: 0, sourceOutputs: ctxP.sourceOutputs, transaction: ctxP.transaction});
                const trace = Array.isArray(st) ? st : [st];
                const last = trace.at(-1);
                console.error(`DEBUG(${label}/${mode}): trace ${trace.length}, FAIL ip=${last?.ip} err=${last?.error} stackLen=${last?.stack?.length}`);
                if (last?.stack) console.error('  stack top:', last.stack.slice(-8).map((b) => Buffer.from(b).toString('hex').slice(0, 30)).join(' | '));
                if (process.env.MULTI6_DEBUG_DUMP) {
                    const b = Buffer.from(blob);
                    const ip = last?.ip ?? 0;
                    console.error('  blob len', b.length, 'prefix-literal at', b.indexOf(Buffer.from([0x03, 0x6a, 0x4c, 0xd2])), 'bytes@', ip, ':', b.subarray(Math.max(0, ip - 12), ip + 12).toString('hex'));
                    for (let i = Math.max(0, trace.length - 14); i < trace.length; i++) {
                        const s = trace[i];
                        const top = s.stack?.slice(-3).map((x) => Buffer.from(x).toString('hex').slice(0, 20));
                        console.error(`   t[${i}] ip=${s.ip} sl=${s.stack?.length} top3=[${top}]`);
                    }
                }
                console.error('  stack top:', (st.stack ?? []).slice(-12).map((b) => Buffer.from(b).toString('hex').slice(0, 24)).join(' | '));
            } catch (e) { console.error('debug failed:', e.message); }
        }
        const v = verifyTx(ctxP, mode);
        console.log(mode, 'per-input:', rs.map((x) => `${x.ok ? 'ok' : 'FAIL'} ${x.op} of ${x.budget}`).join(' | '));
        console.log(mode, 'verifyTx:', v === true ? 'VALID' : 'INVALID ' + v);
        assert.ok(rs.every((x) => x.ok), `${label} ${mode}: every input accepted`);
        assert.equal(v, true, `${label} ${mode}: verifyTx`);
    }
    return {ctx: ctxP, sc, carr, stateCommit, newCommit, ns, w};
}

/* ── CLASS 1: TRANSFER-FEE (7 in / 8 out — the zero-user-IO fee carve) ── */
const t1 = smoke('transfer-fee', 'committed', {
    extraInputs: (H) => [Uint8Array.from(H.unlocking)],
    shape: (sc, carr, stateCommit, newCommit) => {
        const sources = poolSources(stateCommit, 5000n);
        const outputs = [
            {lockingBytecode: U(carrierOutputMulti6(carr)), valueSatoshis: 0n},
            {lockingBytecode: lock, valueSatoshis: 1000n, token: {category: cat, amount: 0n, nft: {capability: 'mutable', commitment: U(newCommit)}}},
            {lockingBytecode: lock, valueSatoshis: 1000n},
            {lockingBytecode: lock, valueSatoshis: 1000n},
            {lockingBytecode: lock, valueSatoshis: 1000n},
            {lockingBytecode: U(WALK_LOCKS[0]), valueSatoshis: 1000n},
            {lockingBytecode: U(WALK_LOCKS[1]), valueSatoshis: 1000n},
            {lockingBytecode: U(H.locking), valueSatoshis: 5000n - sc.bch},   /* the carve: the shortfall IS the fee */
        ];
        return {sources, outputs};
    },
});

/* ── CLASS 2: DEPOSIT-SPAWN (8 in / 9 out — the user's deposit + the spawned holdings) ── */
const t2 = smoke('deposit', 'proof1', {
    extraInputs: (H) => [Uint8Array.from(H.unlocking), new Uint8Array(0)],   /* + the user input: OP_TRUE in the smoke (the hook pins its TOKEN, not its locking; the real client signs P2PKH) */
    shape: (sc, carr, stateCommit, newCommit) => {
        const sources = [...poolSources(stateCommit, 5000n),
            {lockingBytecode: U(Buffer.from([0x51])), valueSatoshis: 2000n, token: {category: pusd, amount: sc.pv}}];
        const outputs = [
            {lockingBytecode: U(carrierOutputMulti6(carr)), valueSatoshis: 0n},
            {lockingBytecode: lock, valueSatoshis: 1000n, token: {category: cat, amount: 0n, nft: {capability: 'mutable', commitment: U(newCommit)}}},
            {lockingBytecode: lock, valueSatoshis: 1000n},
            {lockingBytecode: lock, valueSatoshis: 1000n},
            {lockingBytecode: lock, valueSatoshis: 1000n},
            {lockingBytecode: U(WALK_LOCKS[0]), valueSatoshis: 1000n},
            {lockingBytecode: U(WALK_LOCKS[1]), valueSatoshis: 1000n},
            {lockingBytecode: U(H.locking), valueSatoshis: 5000n + sc.bch},   /* the BCH topup rides the same deposit input */
            {lockingBytecode: U(H.locking), valueSatoshis: 1000n, token: {category: pusd, amount: sc.pv}},   /* the SPAWNED holdings */
        ];
        return {sources, outputs};
    },
});

/* ── CLASS 3: UNSHIELD (8 in / 10 out — the tokH legs + the payout) ── */
const t3 = smoke('unshield', 'dense', {
    extraInputs: (H) => [Uint8Array.from(H.unlocking), Uint8Array.from(H.unlocking)],   /* the float + the tokH (both H-locked) */
    shape: (sc, carr, stateCommit, newCommit) => {
        const sources = [...poolSources(stateCommit, 5000n),
            {lockingBytecode: U(H.locking), valueSatoshis: 1000n, token: {category: pusd, amount: 50n + sc.pv}}];   /* tokH: 300 PUSD in */
        const outputs = [
            {lockingBytecode: U(carrierOutputMulti6(carr)), valueSatoshis: 0n},
            {lockingBytecode: lock, valueSatoshis: 1000n, token: {category: cat, amount: 0n, nft: {capability: 'mutable', commitment: U(newCommit)}}},
            {lockingBytecode: lock, valueSatoshis: 1000n},
            {lockingBytecode: lock, valueSatoshis: 1000n},
            {lockingBytecode: lock, valueSatoshis: 1000n},
            {lockingBytecode: U(WALK_LOCKS[0]), valueSatoshis: 1000n},
            {lockingBytecode: U(WALK_LOCKS[1]), valueSatoshis: 1000n},
            {lockingBytecode: U(H.locking), valueSatoshis: 5000n - sc.bch},
            {lockingBytecode: U(H.locking), valueSatoshis: 1000n, token: {category: pusd, amount: 50n}},   /* tokH' */
            {lockingBytecode: U(Buffer.from('76a914000000000000000000000000000000000000000088ac', 'hex')), valueSatoshis: 1000n, token: {category: pusd, amount: sc.pv}},   /* the payout */
        ];
        return {sources, outputs};
    },
});

/* ── the tamper gates (the hook must BITE) ──────────────────────────────── */
function retx(t, mutSrc, mutOut) {
    const sources = t.ctx.sourceOutputs.map((o, j) => mutSrc(o, j) ?? o);
    const outputs = t.ctx.transaction.outputs.map((o, j) => mutOut(o, j) ?? o);
    const wrap = (os) => os.map((o) => ({...o, lockingBytecode: U(o.lockingBytecode), ...(o.token ? {token: {category: U(o.token.category), amount: o.token.amount, nft: o.token.nft ? {capability: o.token.nft.capability, commitment: U(o.token.nft.commitment)} : undefined}} : {})}));
    return {sourceOutputs: wrap(sources), transaction: {...t.ctx.transaction, inputs: t.ctx.transaction.inputs.map((i) => ({...i, unlockingBytecode: U(i.unlockingBytecode)})), outputs: wrap(outputs)}};
}
const mustReject = (name, ctx) => { const v = verifyTx(ctx, 'consensus'); console.log(`tamper ${name}:`, v === true ? 'ACCEPTED — THE HOOK IS VACUOUS' : `rejected ✓ (${String(v).slice(0, 60)}…)`); assert.notEqual(v, true, name); };
/* 1. the state commitment flip — check 5 */
{ const bad = retx(t1, (o, j) => j === 3 && o.token ? {...o, token: {...o.token, nft: {capability: 'mutable', commitment: U(Buffer.from(t1.stateCommit.map((x, i) => i === 3 ? x ^ 1 : x)))}}} : undefined, () => undefined); mustReject('the state commitment byte 3 flipped (check 5)', bad); }
/* 2. THE FEE OVER-CARVE — the float pays out 1 extra sat beyond the proof-declared bchAbs */
{ const bad = retx(t1, () => undefined, (o, j) => j === 7 ? {...o, valueSatoshis: o.valueSatoshis - 1n} : undefined); mustReject('the float over-carve: 1 sat beyond the declared bchAbs (the exact-equality)', bad); }
/* 3. the deposit-category binding — the user input carries the WRONG category */
{ const bad = retx(t2, (o, j) => j === 7 && o.token ? {...o, token: {...o.token, category: U(Buffer.from('9999999999999999999999999999999999999999999999999999999999999999', 'hex'))}} : undefined, () => undefined); mustReject('the deposit input carries the wrong category (the introspection binding)', bad); }
/* 4. the wrong-unshield — the payout amount ≠ pvAbs */
{ const bad = retx(t3, () => undefined, (o, j) => j === 9 && o.token ? {...o, token: {...o.token, amount: o.token.amount + 1n}} : undefined); mustReject('the payout overpays by 1 (the wrong-unshield pin)', bad); }

/* ── the record ─────────────────────────────────────────────────────────── */
const hexOf = (b) => Buffer.from(b).toString('hex');
const out = {
    /* the byte dumps (the Nito 2026-12-12 ask): the full constant set for a client-side
       program.js pin — regenerated per POOL_CATEGORY_DISPLAY, so the manifest IS the
       per-pool dump; the lengths/shas stay the verification fields. NOTE: the printed
       "locking" digest above is sha256 OF the 39-B locking bytes (a diagnostic), while
       lockingHex below is the locking itself — the form that must match the chain. */
    plain: {program: plain.blob.length, programHex: hexOf(plain.blob), programSha256: shaHex(plain.blob), R: plain.R.length, RHex: hexOf(plain.R), RSha256: shaHex(plain.R)},
    hooked: {program: blob.length, programHex: hexOf(blob), programSha256: shaHex(blob), R: R.length, RHex: hexOf(R), RSha256: shaHex(R), locking: shaHex(lock), lockingHex: hexOf(lock)},
    walk: {walkA: walkA.length, walkAHex: hexOf(walkA), walkB: walkB.length, walkBHex: hexOf(walkB), walkALock: shaHex(U(WALK_LOCKS[0])), walkALockHex: hexOf(U(WALK_LOCKS[0])), walkBLock: shaHex(U(WALK_LOCKS[1])), walkBLockHex: hexOf(U(WALK_LOCKS[1]))},
    hlock: {script: H.script.length, scriptHex: hexOf(H.script), locking: shaHex(U(H.locking)), lockingHex: hexOf(U(H.locking))},
    smokes: ['transfer-fee', 'deposit', 'unshield'].map((L) => ({fixture: L})),
};
writeFileSync(new URL('./pool-build-multi6.json', import.meta.url), JSON.stringify(out, null, 1) + '\n');
console.log('\nPOOL-BUILD-MULTI6 COMPLETE — three action classes ACCEPTED in both modes + four tamper gates rejected');
