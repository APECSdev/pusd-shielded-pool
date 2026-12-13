// pool-build-multi6-env.mjs — THE ENVELOPE-REVISION BUILD RECORD + the first class smokes
// (design v2: the float-scriptSig carrier — MULTI6-ENVELOPE-CARRIER-DESIGN.md).
//
// The port of pool-build-multi6.mjs to the envelope revision. The ORIGINAL script stays
// byte-pinned as the deployed-generation reproduction oracle; this variant runs the SAME
// three smokes (transfer-fee / deposit-spawn / unshield) against the ENVELOPE-REVISED hook:
//   · the H-locking is the env variant (the 6-B INPUTINDEX-6 IF DROP self-selector prefix);
//   · the BCH-float input 6's unlocking carries THE ENVELOPE PUSH (the 3 encrypted-note
//     packets) ahead of the redeem push — input 6 is the one input present in EVERY class
//     with 42 B used of the 10,000-B unlocking cap;
//   · the hook pins the push's presence + shape (header/magic/version/exact size/redeem
//     tail) and NEVER hashes the packet content — bytes [8..608) are opaque;
//   · NO class count pins move, NO output changes, NO walk changes, NO circuit/witness
//     changes — the SAME fixtures, the SAME proofs, the SAME ceremony assets.
//
// The tamper gates: the original four + THE ENVELOPE BATTERY (the push removed / the magic
// flipped / the redeem tail tampered / the push oversized — all must be REJECTED; the
// content-swap must be ACCEPTED — the covenant is content-BLIND by design, the tampering
// dies at trial-decryption client-side).
//
// Usage (the pinned bench tree, g16cs-bench/chunked/bls12-381/bls-native-sound):
//   BLS_VK_FIXTURES=<our-multi6.fixtures.json> \
//   MULTI6_FIXDIR=<fixtures-multi6-bls12381> \
//   POOL_CATEGORY_DISPLAY=<the pool category hex> node pool-build-multi6-env.mjs
import assert from 'node:assert/strict';
import {readFileSync, writeFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
const LAYOUT = JSON.parse(readFileSync(new URL('./layout.json', import.meta.url), 'utf8'));
process.env.NATIVE_PLACE = JSON.stringify({...LAYOUT.place, blob: [1, 2, 3], blobLens: [4229, 2200]});
const {buildAll, setCovenant} = await import('./script.mjs');
const {prove, txPushes} = await import('./protocol.mjs');
const {evalTx, verifyTx, p2sh32, unlockingsFor, txSize, VMS} = await import('./vm.mjs');
const {covenantParamsMulti6, carrierOfMulti6, carrierOutputMulti6, actionHashOfMulti6} = await import('./pool-hook-multi6.mjs');
const {covenantHookMulti6Env} = await import('./pool-hook-multi6-env.mjs');
const {buildWalkScriptsMulti6} = await import('./walk-scripts-multi6.mjs');
const {hLockPinsEnv, envPayload, envPinsFor, floatUnlocking, dummyPackets} = await import('./envelope-multi6.mjs');
const {nullSetFor} = await import('./smt-nullset.mjs');
const {pushData} = await import('./asm.mjs');
const {FIXTURES} = await import('./math.mjs');

const sha = (b) => createHash('sha256').update(Buffer.from(b)).digest();
const shaHex = (b) => sha(b).toString('hex');
const CATEGORY_DISPLAY = process.env.POOL_CATEGORY_DISPLAY ?? '1111111111111111111111111111111111111111111111111111111111111111';
const CATEGORY_ONCHAIN = Buffer.from(CATEGORY_DISPLAY, 'hex').reverse().toString('hex');
const FIXDIR = process.env.MULTI6_FIXDIR ?? '/root/bls-test/fixtures-multi6-bls12381';

/* the walks (unchanged by the envelope) + THE ENV H-LOCKING (the self-selector prefix) */
const {walkA, walkB} = buildWalkScriptsMulti6(CATEGORY_ONCHAIN);
const WALK_LOCKS = [p2sh32(Uint8Array.from(walkA)), p2sh32(Uint8Array.from(walkB))];
const [walkAHash, walkBHash] = WALK_LOCKS.map((l) => sha(Uint8Array.from(l)));
const H = hLockPinsEnv(p2sh32, CATEGORY_ONCHAIN);
console.log(`walks: A ${walkA.length} B ${walkB.length} B; env-H-lock ${H.script.length} B (wrap ${H.locking.length} sha ${shaHex(Uint8Array.from(H.locking)).slice(0, 12)}…)`);

/* THE ENVELOPE PINS (computed — no hand-maintained numbers; the bench payload is a
   deterministic dummy set — the content is covenant-opaque, the real crypto is client-side) */
const envPk = envPayload(dummyPackets(0xA1));
const envPins = envPinsFor(envPk, H);
console.log(`envelope: payload ${envPk.length} B, float unlocking ${envPins.floatUnlockLen} B (the push ${3 + envPk.length} + the redeem push ${H.unlocking.length})`);

/* the PLAIN program under the multi VK (no hook, no pool pins) */
const plain = buildAll();
console.log(`plain: program ${plain.blob.length} B ${shaHex(plain.blob)}, R ${plain.R.length} B ${shaHex(plain.R)}`);

/* the HOOKED program: the graph pins (the walk hashes + the TXIN RANGE — UNCHANGED [7, 10)) +
   the ENVELOPE hook (the Me block pins input 6's unlocking) */
process.env.POOL_NULLDATA_HASHES = JSON.stringify([walkAHash.toString('hex'), walkBHash.toString('hex')]);
process.env.POOL_TXIN_RANGE = JSON.stringify([7, 10]);
setCovenant(covenantHookMulti6Env(covenantParamsMulti6({categoryOnChain: CATEGORY_ONCHAIN}), {
    walkAHash, walkBHash, hLockHash: H.lockingHash,
    ...envPins,
}));
const hooked = buildAll();
const R = Uint8Array.from(hooked.R), blob = Uint8Array.from(hooked.blob), lock = Uint8Array.from(p2sh32(R));
console.log(`hooked: program ${blob.length} B ${shaHex(blob)}, R ${R.length} B ${shaHex(R)}, locking ${shaHex(lock)}`);

/* ── the smoke machinery (the original's, + the envelope push on the float) ─────────── */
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
    const inputs = [...un4, ...walkW, ...build.extraInputs()];
    const {sources, outputs} = build.shape(sc, carr, stateCommit, newCommit, ns);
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

/* ── CLASS 1: TRANSFER-FEE (7 in / 8 out — the zero-user-IO fee carve + THE ENVELOPE) ── */
const t1 = smoke('transfer-fee', 'committed', {
    extraInputs: () => [floatUnlocking(envPayload(dummyPackets(0xA1)), H)],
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
    extraInputs: () => [floatUnlocking(envPayload(dummyPackets(0xA2)), H), new Uint8Array(0)],   /* + the user input: OP_TRUE in the smoke */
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
    extraInputs: () => [floatUnlocking(envPayload(dummyPackets(0xA3)), H), Uint8Array.from(H.unlocking)],   /* the float (WITH pk) + the tokH (no pk — the self-selector skips) */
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
function retxIn(t, mutIn) {
    const inputs = t.ctx.transaction.inputs.map((i, j) => mutIn(i, j) ?? i);
    return {sourceOutputs: t.ctx.sourceOutputs, transaction: {...t.ctx.transaction, inputs}};
}
const mustReject = (name, ctx) => { const v = verifyTx(ctx, 'consensus'); console.log(`tamper ${name}:`, v === true ? 'ACCEPTED — THE HOOK IS VACUOUS' : `rejected ✓ (${String(v).slice(0, 60)}…)`); assert.notEqual(v, true, name); };
const mustAccept = (name, ctx) => { const v = verifyTx(ctx, 'consensus'); console.log(`opacity ${name}:`, v === true ? 'accepted ✓ (content-BLIND by design — the tamper dies at trial-decryption, client-side)' : `REJECTED — THE HOOK HASHES CONTENT (a design violation): ${String(v).slice(0, 60)}…`); assert.equal(v, true, name); };

/* 1. the state commitment flip — check 5 */
{ const bad = retx(t1, (o, j) => j === 3 && o.token ? {...o, token: {...o.token, nft: {capability: 'mutable', commitment: U(Buffer.from(t1.stateCommit.map((x, i) => i === 3 ? x ^ 1 : x)))}}} : undefined, () => undefined); mustReject('the state commitment byte 3 flipped (check 5)', bad); }
/* 2. THE FEE OVER-CARVE — the float pays out 1 extra sat beyond the proof-declared bchAbs */
{ const bad = retx(t1, () => undefined, (o, j) => j === 7 ? {...o, valueSatoshis: o.valueSatoshis - 1n} : undefined); mustReject('the float over-carve: 1 sat beyond the declared bchAbs (the exact-equality)', bad); }
/* 3. the deposit-category binding — the user input carries the WRONG category */
{ const bad = retx(t2, (o, j) => j === 7 && o.token ? {...o, token: {...o.token, category: U(Buffer.from('9999999999999999999999999999999999999999999999999999999999999999', 'hex'))}} : undefined, () => undefined); mustReject('the deposit input carries the wrong category (the introspection binding)', bad); }
/* 4. the wrong-unshield — the payout amount ≠ pvAbs */
{ const bad = retx(t3, () => undefined, (o, j) => j === 9 && o.token ? {...o, token: {...o.token, amount: o.token.amount + 1n}} : undefined); mustReject('the payout overpays by 1 (the wrong-unshield pin)', bad); }

/* ── THE ENVELOPE BATTERY (the Me block) ────────────────────────────────── */
/* 5. THE PUSH REMOVED — the float's unlocking = the bare redeem push (the deployed shape) */
{ const bad = retxIn(t1, (i, j) => j === 6 ? {...i, unlockingBytecode: Uint8Array.from(H.unlocking)} : undefined); mustReject('the envelope push REMOVED from the float (the Me presence pin)', bad); }
/* 6. THE MAGIC FLIPPED — byte 3 of the unlocking (the payload's first magic byte) */
{ const bad = retxIn(t1, (i, j) => { if (j !== 6) return undefined; const b = Buffer.from(i.unlockingBytecode); b[3] ^= 1; return {...i, unlockingBytecode: U(b)}; }); mustReject('the envelope magic flipped (the Me shape pin)', bad); }
/* 7. THE VERSION FLIPPED — byte 7 (the magic's last byte + 1) */
{ const bad = retxIn(t1, (i, j) => { if (j !== 6) return undefined; const b = Buffer.from(i.unlockingBytecode); b[7] ^= 1; return {...i, unlockingBytecode: U(b)}; }); mustReject('the envelope version flipped (the Me shape pin)', bad); }
/* 8. THE REDEEM TAIL TAMPERED — the unlocking's LAST byte */
{ const bad = retxIn(t1, (i, j) => { if (j !== 6) return undefined; const b = Buffer.from(i.unlockingBytecode); b[b.length - 1] ^= 1; return {...i, unlockingBytecode: U(b)}; }); mustReject('the float redeem tail tampered (the Me tail byte-compare)', bad); }
/* 9. THE PUSH OVERSIZED — one extra byte appended */
{ const bad = retxIn(t1, (i, j) => { if (j !== 6) return undefined; const b = Buffer.from(i.unlockingBytecode); return {...i, unlockingBytecode: U(Buffer.concat([b, Buffer.from([0x00])]))}; }); mustReject('the float unlocking oversized by 1 byte (the Me exact-size pin)', bad); }
/* 10. THE CONTENT SWAP — a byte INSIDE the opaque window [8..608): must be ACCEPTED
       (the covenant is content-BLIND by design; the tamper dies at trial-decryption —
       the client recomputes cm from the decrypted opening and accepts only known leaves) */
{ const ok = retxIn(t1, (i, j) => { if (j !== 6) return undefined; const b = Buffer.from(i.unlockingBytecode); b[100] ^= 0xff; return {...i, unlockingBytecode: U(b)}; }); mustAccept('the envelope CONTENT swapped (the opacity window)', ok); }
/* 11. THE tokH LEG UNAFFECTED — the unshield's input 7 carries NO push (the self-selector
        skips): removing bytes there breaks the redeem, proving the IF branch discipline */
{ const bad = retxIn(t3, (i, j) => { if (j !== 7) return undefined; return {...i, unlockingBytecode: new Uint8Array(0)}; }); mustReject('the tokH unlocking emptied (the redeem spend)', bad); }

/* ── the record ─────────────────────────────────────────────────────────── */
const hexOf = (b) => Buffer.from(b).toString('hex');
const out = {
    design: 'MULTI6-ENVELOPE-CARRIER-DESIGN.md v2 (the float-scriptSig carrier)',
    plain: {program: plain.blob.length, programHex: hexOf(plain.blob), programSha256: shaHex(plain.blob), R: plain.R.length, RHex: hexOf(plain.R), RSha256: shaHex(plain.R)},
    hooked: {program: blob.length, programHex: hexOf(blob), programSha256: shaHex(blob), R: R.length, RHex: hexOf(R), RSha256: shaHex(R), locking: shaHex(lock), lockingHex: hexOf(lock)},
    walk: {walkA: walkA.length, walkAHex: hexOf(walkA), walkB: walkB.length, walkBHex: hexOf(walkB), walkALock: shaHex(U(WALK_LOCKS[0])), walkALockHex: hexOf(U(WALK_LOCKS[0])), walkBLock: shaHex(U(WALK_LOCKS[1])), walkBLockHex: hexOf(U(WALK_LOCKS[1]))},
    hlock: {script: H.script.length, scriptHex: hexOf(H.script), locking: shaHex(U(H.locking)), lockingHex: hexOf(U(H.locking))},
    envelope: {payloadLen: envPk.length, floatUnlockLen: envPins.floatUnlockLen, headerHex: hexOf(envPins.envHeader), contentLen: envPins.envContentLen},
    smokes: ['transfer-fee', 'deposit', 'unshield'].map((L) => ({fixture: L})),
};
writeFileSync(new URL('./pool-build-multi6-env.json', import.meta.url), JSON.stringify(out, null, 1) + '\n');
console.log('\nPOOL-BUILD-MULTI6-ENV COMPLETE — three classes + THE ENVELOPE ACCEPTED in both modes + four tamper gates + the six-gate envelope battery (5 rejected, 1 opacity-accepted)');
