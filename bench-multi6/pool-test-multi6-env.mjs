// pool-test-multi6-env.mjs — THE ENVELOPE-REVISION ACCEPTANCE SUITE (design v2: the
// float-scriptSig carrier — MULTI6-ENVELOPE-CARRIER-DESIGN.md).
//
// The port of pool-test-multi6.mjs to the envelope revision: all SEVEN positive class shapes
// through the FULL envelope-revised program on the real bch-2026 VM (consensus + standard,
// every input evaluated) + the FULL 21-gate rejection battery + THE ENVELOPE BATTERY across
// classes. The ORIGINAL suite stays byte-pinned as the deployed-generation oracle.
//
// THE ENVELOPE DELTAS (everything else byte-stable):
//   · the H-locking is the env variant (the 6-B INPUTINDEX-6 self-selector prefix);
//   · the float input 6's unlocking carries the envelope push in EVERY class (incl. multi2 —
//     the Me check is unconditional, before the class dispatch);
//   · the tokH/user inputs (7/8) carry NO push (the self-selector skips) — proven positive
//     in the DE/U shapes.
//
// Usage (the pinned bench tree):
//   BLS_VK_FIXTURES=/root/bls-test/build_multi/our-multi6.fixtures.json \
//   MULTI6_FIXDIR=/root/bls-test/fixtures-multi6-bls12381 \
//   POOL_CATEGORY_DISPLAY=<the pool category hex> node pool-test-multi6-env.mjs
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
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

/* the walks + THE ENV H-locking + the ENVELOPE-revised hooked program under the multi VK */
const {walkA, walkB} = buildWalkScriptsMulti6(CATEGORY_ONCHAIN);
const WALK_LOCKS = [p2sh32(Uint8Array.from(walkA)), p2sh32(Uint8Array.from(walkB))];
const [walkAHash, walkBHash] = WALK_LOCKS.map((l) => sha(Uint8Array.from(l)));
const H = hLockPinsEnv(p2sh32, CATEGORY_ONCHAIN);
const envPins = envPinsFor(envPayload(dummyPackets(0xB0)), H);
process.env.POOL_NULLDATA_HASHES = JSON.stringify([walkAHash.toString('hex'), walkBHash.toString('hex')]);
process.env.POOL_TXIN_RANGE = JSON.stringify([7, 10]);
setCovenant(covenantHookMulti6Env(covenantParamsMulti6({categoryOnChain: CATEGORY_ONCHAIN}), {walkAHash, walkBHash, hLockHash: H.lockingHash, ...envPins}));
const hooked = buildAll();
const R = Uint8Array.from(hooked.R), blob = Uint8Array.from(hooked.blob), lock = Uint8Array.from(p2sh32(R));
console.log(`hooked(env): program ${blob.length} B ${shaHex(blob)}, R ${R.length} B, locking ${shaHex(p2sh32(R))}`);

/* ── the class machinery ────────────────────────────────────────────────── */
const le32 = (v) => { const b = Buffer.alloc(32); let x = BigInt(v); for (let i = 0; i < 32; i++) { b[i] = Number(x & 0xffn); x >>= 8n; } return b; };
const U = (x) => new Uint8Array(x);
const cat = U(Buffer.from(CATEGORY_DISPLAY, 'hex'));
const PUSD_DISPLAY = '2469acc5afa4b10cb5b5c04afb89c3a3ffd61c5da9c01e26d00951cae2a02544';
const pusd = U(Buffer.from(PUSD_DISPLAY, 'hex'));
const OTHER = U(Buffer.from('9999999999999999999999999999999999999999999999999999999999999999', 'hex'));
const P2PKH0 = U(Buffer.from('76a914000000000000000000000000000000000000000088ac', 'hex'));
const TRUE = U(Buffer.from([0x51]));
const EMPTY = new Uint8Array(0);

/* the per-class envelope payloads (distinct tags so the battery can target specific classes) */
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

/* the witness bundle for a fixture: the sc, the carrier, the SMT state, the program unlockings */
function bundle(label, slot) {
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
    const ns = nullSetFor(nf0, nf1);
    const w = prove(fx);
    const pushes = txPushes(w, blob);
    const un4 = unlockingsFor(pushes, R);
    const walkW = [
        Uint8Array.from([...pushData(ns.midRoot), ...pushData(Buffer.concat(ns.sibsA)), ...pushData(Uint8Array.from(walkA))]),
        Uint8Array.from([...pushData(Buffer.concat(ns.sibsB)), ...pushData(Uint8Array.from(walkB))]),
    ];
    return {label, sc, n0, ah, ns,
        carr: carrierOfMulti6(sc),
        stateCommit: Buffer.concat([le32(n0), ns.nullSetRootBefore]),
        newCommit: Buffer.concat([le32(sc.newRoot), ns.finalNullRoot]),
        un4, walkW};
}

/* assemble a tx from a bundle + a class SHAPE: {floatIn, pkTag, extraInputs, extraSources, extraOutputs}
   (the class legs are APPENDED after the 7 pool legs, in the hook's pinned order) */
function assemble(b, shape) {
    const fIn = shape.floatIn;
    const fOut = fIn + b.sc.bch - 2n * b.sc.bch * b.sc.bchSign;
    const sources = [...poolSources(b.stateCommit, fIn), ...shape.extraSources ?? []];
    const base = [
        {lockingBytecode: U(carrierOutputMulti6(b.carr)), valueSatoshis: 0n},
        {lockingBytecode: lock, valueSatoshis: 1000n, token: {category: cat, amount: 0n, nft: {capability: 'mutable', commitment: U(b.newCommit)}}},
        {lockingBytecode: lock, valueSatoshis: 1000n},
        {lockingBytecode: lock, valueSatoshis: 1000n},
        {lockingBytecode: lock, valueSatoshis: 1000n},
        {lockingBytecode: U(WALK_LOCKS[0]), valueSatoshis: 1000n},
        {lockingBytecode: U(WALK_LOCKS[1]), valueSatoshis: 1000n},
        {lockingBytecode: U(H.locking), valueSatoshis: fOut},
    ];
    const outputs = [...base, ...(shape.extraOutputs ?? [])];
    /* THE ENVELOPE: the float (input 6) carries the packet push; the tokH/user legs do not */
    const inputs = [...b.un4, ...b.walkW, pkFor(shape.pkTag ?? 0xB1), ...(shape.extraInputs ?? [])];
    const ctx = {sourceOutputs: sources,
        transaction: {version: 2, locktime: 0, inputs: inputs.map((u, n) => ({outpointIndex: n, outpointTransactionHash: new Uint8Array(32), sequenceNumber: 0, unlockingBytecode: u})), outputs}};
    return plain(ctx);
}
/* EVERY byte into the VM is a PLAIN Uint8Array (the Buffer-aliasing landmine) */
function plain(ctx) {
    const wrapO = (o) => ({...o, lockingBytecode: U(o.lockingBytecode), ...(o.token ? {token: {category: U(o.token.category), amount: o.token.amount, ...(o.token.nft ? {nft: {capability: o.token.nft.capability, commitment: U(o.token.nft.commitment)}} : {})}} : {})});
    return {sourceOutputs: ctx.sourceOutputs.map(wrapO),
        transaction: {...ctx.transaction, inputs: ctx.transaction.inputs.map((i) => ({...i, unlockingBytecode: U(i.unlockingBytecode)})), outputs: ctx.transaction.outputs.map(wrapO)}};
}
function mustAccept(name, ctx) {
    console.log(`\n=== ${name}: ${txSize(ctx)} B, ${ctx.transaction.inputs.length} inputs, ${ctx.transaction.outputs.length} outputs ===`);
    for (const mode of ['consensus', 'standard']) {
        const rs = evalTx(ctx, mode);
        if (rs.some((x) => !x.ok)) {
            try {
                const st = VMS[mode].debug({inputIndex: 0, sourceOutputs: ctx.sourceOutputs, transaction: ctx.transaction});
                const trace = Array.isArray(st) ? st : [st];
                const last = trace.at(-1);
                console.error(`DEBUG(${name}/${mode}): trace ${trace.length}, FAIL ip=${last?.ip} err=${last?.error} stackLen=${last?.stack?.length}`);
                if (last?.stack) console.error('  stack top:', last.stack.slice(-8).map((x) => Buffer.from(x).toString('hex').slice(0, 30)).join(' | '));
            } catch (e) { console.error('debug failed:', e.message); }
        }
        const v = verifyTx(ctx, mode);
        console.log(mode, 'per-input:', rs.map((x) => `${x.ok ? 'ok' : 'FAIL'} ${x.op}`).join(' | '));
        console.log(mode, 'verifyTx:', v === true ? 'VALID' : 'INVALID ' + v);
        assert.ok(rs.every((x) => x.ok), `${name} ${mode}: every input accepted`);
        assert.equal(v, true, `${name} ${mode}: verifyTx`);
    }
}
function mustReject(name, ctx) {
    const v = verifyTx(ctx, 'consensus');
    console.log(`REJECT ${name}:`, v === true ? 'ACCEPTED — THE PIN IS VACUOUS' : `rejected ✓ (${String(v).slice(0, 60)}…)`);
    assert.notEqual(v, true, `the gate failed to bite: ${name}`);
}
function mustAcceptOpaque(name, ctx) {
    const v = verifyTx(ctx, 'consensus');
    console.log(`OPAQUE ${name}:`, v === true ? 'accepted ✓ (content-BLIND — the tamper dies at trial-decryption, client-side)' : `REJECTED — THE HOOK HASHES CONTENT (a design violation): ${String(v).slice(0, 60)}…`);
    assert.equal(v, true, `the opacity gate failed: ${name}`);
}
function retx(ctx, mutSrc, mutOut) {
    const wrapO = (o) => ({...o, lockingBytecode: U(o.lockingBytecode), ...(o.token ? {token: {category: U(o.token.category), amount: o.token.amount, ...(o.token.nft ? {nft: {capability: o.token.nft.capability, commitment: U(o.token.nft.commitment)}} : {})}} : {})});
    return {sourceOutputs: ctx.sourceOutputs.map((o, j) => wrapO(mutSrc(o, j) ?? o)),
        transaction: {...ctx.transaction, inputs: ctx.transaction.inputs.map((i) => ({...i, unlockingBytecode: U(i.unlockingBytecode)})), outputs: ctx.transaction.outputs.map((o, j) => wrapO(mutOut(o, j) ?? o))}};
}
function retxIn(ctx, mutIn) {
    /* the mutator returns a COMPLETE input object ({...i, unlockingBytecode: X}) or undefined —
       a bare {unlockingBytecode} here once dropped the outpoint fields and tx encoding crashed */
    return {sourceOutputs: ctx.sourceOutputs,
        transaction: {...ctx.transaction, inputs: ctx.transaction.inputs.map((i, j) => { const m = mutIn(i, j) ?? i; return {...m, unlockingBytecode: U(m.unlockingBytecode)}; })}};
}

/* ── the seven POSITIVE class shapes (with THE ENVELOPE on the float in every one) ── */
/* E-1 transfer-fee: the zero-user-IO carve (7 in / 8 out) */
const bT = bundle('transfer-fee', 'committed');
const tFee = assemble(bT, {floatIn: 5000n, pkTag: 0xB1});
mustAccept('transfer-fee (E) + ENVELOPE', tFee);

/* E-2 multi2: TWO note categories inside one proof, pv=0, bch=0 — the Me check fires on the
   zero-flow class too (it is unconditional, before the dispatch) (7 in / 8 out) */
const bM = bundle('multi2', 'zero');
const tM2 = assemble(bM, {floatIn: 5000n, pkTag: 0xB2});
mustAccept('multi2 (E, zero-flow) + ENVELOPE', tM2);

/* T bch-topup: pv=0, bch>0 in — the user's sats input (8 in / 9 out) */
const bX = bundle('bch-topup', 'max');
const tTop = assemble(bX, {floatIn: 5000n, pkTag: 0xB3,
    extraSources: [{lockingBytecode: TRUE, valueSatoshis: 7000n}],
    extraInputs: [EMPTY],
    extraOutputs: [{lockingBytecode: TRUE, valueSatoshis: 2000n}],   /* the user's change (out8) */
});
mustAccept('bch-topup (T) + ENVELOPE', tTop);

/* DS deposit-SPAWN: the user's first shield of a category — the holdings BORN (8 in / 9 out) */
const bD = bundle('deposit', 'proof1');
const tDS = assemble(bD, {floatIn: 5000n, pkTag: 0xB4,
    extraSources: [{lockingBytecode: TRUE, valueSatoshis: 2000n, token: {category: pusd, amount: bD.sc.pv}}],
    extraInputs: [EMPTY],
    extraOutputs: [{lockingBytecode: U(H.locking), valueSatoshis: 1000n, token: {category: pusd, amount: bD.sc.pv}}],
});
mustAccept('deposit-SPAWN (DS) + ENVELOPE', tDS);

/* DS + change: the upper outCount bound (8 in / 10 out) */
const tDSc = assemble(bD, {floatIn: 5000n, pkTag: 0xB4,
    extraSources: [{lockingBytecode: TRUE, valueSatoshis: 3000n, token: {category: pusd, amount: bD.sc.pv}}],
    extraInputs: [EMPTY],
    extraOutputs: [{lockingBytecode: U(H.locking), valueSatoshis: 1000n, token: {category: pusd, amount: bD.sc.pv}},
                   {lockingBytecode: TRUE, valueSatoshis: 1000n}],   /* the user's sats change (out9) */
});
mustAccept('deposit-SPAWN + change (DS, outCount 10) + ENVELOPE', tDSc);

/* DE deposit-EXISTING: the holdings grow — tokH in + the user in (9 in / 10 out); BOTH H-locked
   inputs share the env redeem: the float carries the push (input 6), the tokH does not (input 7) */
const tDE = assemble(bD, {floatIn: 5000n, pkTag: 0xB6,
    extraSources: [
        {lockingBytecode: U(H.locking), valueSatoshis: 1000n, token: {category: pusd, amount: 300n}},   /* tokH in@7 */
        {lockingBytecode: TRUE, valueSatoshis: 2000n, token: {category: pusd, amount: bD.sc.pv}},       /* user in@8 */
    ],
    extraInputs: [Uint8Array.from(H.unlocking), EMPTY],
    extraOutputs: [
        {lockingBytecode: U(H.locking), valueSatoshis: 1000n, token: {category: pusd, amount: 300n + bD.sc.pv}},   /* tokH' out8 */
        {lockingBytecode: TRUE, valueSatoshis: 1000n},   /* the user's change (out9) */
    ],
});
mustAccept('deposit-EXISTING (DE) + ENVELOPE (the tokH self-selector)', tDE);

/* U unshield: the tokH legs + the payout (8 in / 10 out) */
const bU = bundle('unshield', 'dense');
const tU = assemble(bU, {floatIn: 5000n, pkTag: 0xB5,
    extraSources: [{lockingBytecode: U(H.locking), valueSatoshis: 1000n, token: {category: pusd, amount: 50n + bU.sc.pv}}],
    extraInputs: [Uint8Array.from(H.unlocking)],
    extraOutputs: [
        {lockingBytecode: U(H.locking), valueSatoshis: 1000n, token: {category: pusd, amount: 50n}},
        {lockingBytecode: P2PKH0, valueSatoshis: 1000n, token: {category: pusd, amount: bU.sc.pv}},
    ],
});
mustAccept('unshield (U) + ENVELOPE', tU);

/* ── the REJECTION BATTERY (the original 21, byte-stable) ─────────────────── */
console.log('\n── the rejection battery ──');
/* 1. the state commitment flip — check 5 */
mustReject('1. state commitment byte 3 flipped (check 5)', retx(tFee, (o, j) => j === 3 && o.token ? {...o, token: {...o.token, nft: {capability: 'mutable', commitment: U(Buffer.from(bT.stateCommit.map((x, i) => i === 3 ? x ^ 1 : x)))}}} : undefined, () => undefined));
/* 2. the fee over-carve — 1 sat beyond the proof-declared bchAbs (M4 exact-equality) */
mustReject('2. float over-carve: 1 sat beyond bchAbs (M4)', retx(tFee, () => undefined, (o, j) => j === 7 ? {...o, valueSatoshis: o.valueSatoshis - 1n} : undefined));
/* 3. the cross-category converter — the deposit input carries the WRONG category */
mustReject('3. wrong-category deposit (the introspection binding)', retx(tDS, (o, j) => j === 7 && o.token ? {...o, token: {...o.token, category: OTHER}} : undefined, () => undefined));
/* 4. the payout overpay — 1 token beyond pvAbs (the wrong-unshield pin) */
mustReject('4. payout overpays by 1 (the U pin)', retx(tU, () => undefined, (o, j) => j === 9 && o.token ? {...o, token: {...o.token, amount: o.token.amount + 1n}} : undefined));
/* 5. THE DC KILL — a deposit-class carrier at count 7 (nothing on chain provides the pv) */
mustReject('5. deposit-class carrier at count 7 (the DC completeness kill)', assemble(bD, {floatIn: 5000n, pkTag: 0xB4}));
/* 6. spawn-vs-existing confusion — the DE shape with the USER's input at in7 (pinHLock in7) */
mustReject('6. DE shape with the user input at in7 (pinHLock)', assemble(bD, {floatIn: 5000n, pkTag: 0xB6,
    extraSources: [{lockingBytecode: TRUE, valueSatoshis: 2000n, token: {category: pusd, amount: bD.sc.pv}}, {lockingBytecode: TRUE, valueSatoshis: 1000n}],
    extraInputs: [EMPTY, EMPTY],
    extraOutputs: [{lockingBytecode: U(H.locking), valueSatoshis: 1000n, token: {category: pusd, amount: 300n + bD.sc.pv}}, {lockingBytecode: TRUE, valueSatoshis: 1000n}],
}));
/* 7. walk theft — walkA's output redirected to the attacker (M3 inByte(4)==outByte(5)) */
mustReject('7. walkA output redirected (M3 dust-pair pin)', retx(tFee, () => undefined, (o, j) => j === 5 ? {...o, lockingBytecode: P2PKH0} : undefined));
/* 8. float redirect — out7 not H-locked (pinHLock out 7) */
mustReject('8. float output redirected (pinHLock out)', retx(tFee, () => undefined, (o, j) => j === 7 ? {...o, lockingBytecode: P2PKH0} : undefined));
/* 9. dust-pair tamper — one dust output value +1 (M3 inVal==outVal) */
mustReject('9. dust output +1 sat (M3 value pin)', retx(tFee, () => undefined, (o, j) => j === 4 ? {...o, valueSatoshis: o.valueSatoshis + 1n} : undefined));
/* 10. the tokH' sats skim — out8 +1 sat (U inVal(7)==outVal(8)) */
mustReject('10. tokH sats skim +1 (U value pin)', retx(tU, () => undefined, (o, j) => j === 8 ? {...o, valueSatoshis: o.valueSatoshis + 1n} : undefined));
/* 11. unshield at count 7 — the class-count confusion (U's count pin) */
mustReject('11. unshield carrier at count 7 (U count pin)', assemble(bU, {floatIn: 5000n, pkTag: 0xB5}));
/* 12. topup at count 7 — no user input, the float would grow from nothing (T's count pin) */
mustReject('12. topup carrier at count 7 (T count pin)', assemble(bX, {floatIn: 5000n, pkTag: 0xB3}));
/* 13. transfer at count 9 — extra inputs smuggled (E's count pin) */
{ const junk = {lockingBytecode: TRUE, valueSatoshis: 1000n};
  const bad = assemble(bT, {floatIn: 5000n, extraSources: [junk, junk], extraInputs: [EMPTY, EMPTY]});
  mustReject('13. transfer carrier at count 9 (E count pin)', bad); }
/* 14. carrier cm0 tamper — the wire no longer matches the proof (check 6 actionHash) */
mustReject('14. carrier cm0 byte flipped (check 6)', retx(tFee, () => undefined, (o, j) => j === 0 ? {...o, lockingBytecode: U(carrierOutputMulti6(Buffer.from(bT.carr.map((x, i) => i === 64 ? x ^ 1 : x))))} : undefined));
/* 15. carrier nf1 tamper — the walk key changes (check 3/4 + 6) */
mustReject('15. carrier nf1 byte flipped (the walk keys)', retx(tFee, () => undefined, (o, j) => j === 0 ? {...o, lockingBytecode: U(carrierOutputMulti6(Buffer.from(bT.carr.map((x, i) => i === 40 ? x ^ 1 : x))))} : undefined));
/* 16. the state-NFT FT smuggle — out1 carries fungible tokens (check 9 amount pin) */
mustReject('16. state output carries FT (check 9 amount pin)', retx(tFee, () => undefined, (o, j) => j === 1 && o.token ? {...o, token: {...o.token, amount: 5n}} : undefined));
/* 17. walkB's target flip — the commitment's SECOND half (finalNullRoot) ≠ the walk's result */
mustReject('17. new-state finalNullRoot flipped (walkB target pin)', retx(tFee, () => undefined, (o, j) => j === 1 && o.token ? {...o, token: {...o.token, nft: {capability: 'mutable', commitment: U(Buffer.from(bT.newCommit.map((x, i) => i === 40 ? x ^ 1 : x)))}}} : undefined));
/* 18. the payout's wrong category (U pinCat out 9) */
mustReject('18. payout carries the wrong category (U pinCat)', retx(tU, () => undefined, (o, j) => j === 9 && o.token ? {...o, token: {...o.token, category: OTHER}} : undefined));
/* 19. tokH' wrong category (U pinCat out 8) */
mustReject('19. tokH output wrong category (U pinCat)', retx(tU, () => undefined, (o, j) => j === 8 && o.token ? {...o, token: {...o.token, category: OTHER}} : undefined));
/* 20. the spawned holdings underpaid by 1 (DS outAmt==pv) */
mustReject('20. spawned holdings underpaid (DS amount pin)', retx(tDS, () => undefined, (o, j) => j === 8 && o.token ? {...o, token: {...o.token, amount: o.token.amount - 1n}} : undefined));
/* 21. the graph TXIN range — counts 6 and 10 die at the WITHIN pin (before the hook) */
{ const ctx6 = {sourceOutputs: tFee.sourceOutputs.slice(0, 6),
    transaction: {...tFee.transaction, inputs: tFee.transaction.inputs.slice(0, 6)}};
  mustReject('21a. count 6 (the graph TXIN range)', ctx6); }
{ const junk = {lockingBytecode: TRUE, valueSatoshis: 1000n};
  const ctx10 = assemble(bT, {floatIn: 5000n, extraSources: [junk, junk, junk], extraInputs: [EMPTY, EMPTY, EMPTY]});
  mustReject('21b. count 10 (the graph TXIN range)', ctx10); }

/* ── THE ENVELOPE BATTERY across the classes (the Me block) ──────────────── */
console.log('\n── the envelope battery ──');
/* E1. the push REMOVED on the U class — the Me presence pin */
mustReject('E1. envelope push removed from the float (U class, Me presence)', retxIn(tU, (i, j) => j === 6 ? {...i, unlockingBytecode: Uint8Array.from(H.unlocking)} : undefined));
/* E2. the magic flipped on the DS class */
mustReject('E2. envelope magic flipped (DS class, Me shape)', retxIn(tDS, (i, j) => { if (j !== 6) return undefined; const b = Buffer.from(i.unlockingBytecode); b[3] ^= 1; return {...i, unlockingBytecode: b}; }));
/* E3. the redeem tail tampered on the T class */
mustReject('E3. float redeem tail tampered (T class, Me tail byte-compare)', retxIn(tTop, (i, j) => { if (j !== 6) return undefined; const b = Buffer.from(i.unlockingBytecode); b[b.length - 1] ^= 1; return {...i, unlockingBytecode: b}; }));
/* E4. the push oversized on the DE class */
mustReject('E4. float unlocking oversized (DE class, Me exact-size)', retxIn(tDE, (i, j) => { if (j !== 6) return undefined; const b = Buffer.from(i.unlockingBytecode); return {...i, unlockingBytecode: Buffer.concat([b, Buffer.from([0x00])])}; }));
/* E5. THE CONTENT SWAP on the U class — ACCEPTED (the opacity window; the covenant is
       content-BLIND by design — the tamper dies at trial-decryption, client-side) */
mustAcceptOpaque('E5. envelope content swapped (U class, the opacity window)', retxIn(tU, (i, j) => { if (j !== 6) return undefined; const b = Buffer.from(i.unlockingBytecode); b[100] ^= 0xff; return {...i, unlockingBytecode: b}; }));
/* E6. the tokH input (7) carries NO push in DE/U — a push THERE breaks the redeem (the
        self-selector's INPUTINDEX pin: at input 7 the IF is false, the extra item survives,
        the clean-stack discipline fails) — proving the selector's exactness */
mustReject('E6. a push smuggled onto the tokH input (the self-selector)', retxIn(tU, (i, j) => { if (j !== 7) return undefined; const b = Buffer.from(i.unlockingBytecode); return {...i, unlockingBytecode: Buffer.concat([Buffer.from([0x00]), b])}; }));

console.log('\nPOOL-TEST-MULTI6-ENV COMPLETE — seven positive class shapes + THE ENVELOPE ACCEPTED in both modes + 21 rejection gates + the 6-gate envelope battery (5 rejected, 1 opacity-accepted)');
