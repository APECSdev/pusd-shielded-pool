// pool-test-bls.mjs — the BLS acceptance suite: the pool hook WITH the nullifier-SMT
// walk inputs, on the BCH-2026 VM, under the pool4 BLS12-381 ceremony VK.
//
// pool-build-bls.mjs — the BLS port of pool-test-v3.mjs (the deployed v3.1 suite, 29/29):
//   the SIX-input action shape (the BLS premium: 4 miller-chunk carriers vs the BN254's 3):
//     [fuel0-tagged, fuel1-tagged, plain-step@2 (tokenless, burn-by-omission), state-NFT@3,
//      walkA@4, walkB@5] → out0 = the 201-B carrier, out1 = the new state, out2 = payout-if-unshield.
//   The GRAPH pin is NIN+2 = 6; the 4w pins hash the P2SH32-wrapped walk lockings.
//   The hook rides the HEAD = INPUT 0 (the injection sits after the statement decode; STATE_INDEX=3
//     names where the state NFT rides, an introspection TARGET); the walk evals run inputs 4/5's own scripts.
//
// Classes (identical to the v3.1 suite):
//   controls: transfer (pv=0), shield (pv=250), unshield (pv=400, the payout branch),
//             DEPOSIT (pv=125, onboarding at the empty genesis tree);
//   the walk inputs themselves (their own script evaluations);
//   carrier tampering ×5 (newRoot/pv/sign/nf0/cm2);
//   state + out1 ×5 (wrong category / wrong stored root / out1 category / commitment / amount);
//   payout rules ×2 (unshield missing its payout; shield minting one);
//   deposit tagging 4c/4g ×5 (tokenless fuel ×2, wrong tags, THE THEFT replay, asymmetric tags);
//   the v3 nullifier-set classes ×6 (the REPLAY, the state nullSetRoot half, the new commitment's
//     finalNullRoot half, the GRAPH shape pin, the 4w hash pins ×2).
//
// Usage (VPS, from the bench dir):
//   BLS_VK_FIXTURES=/root/bls-test/our-bls.fixtures.json METADATA=/root/bls-test/fixtures-bls12381/metadata.json \
//     node pool-test-bls.mjs
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
const LAYOUT = JSON.parse(readFileSync(new URL('./layout.json', import.meta.url), 'utf8'));
process.env.NATIVE_PLACE = JSON.stringify({...LAYOUT.place, blob: [1, 2, 3], blobLens: [4229, 2200]});
const {buildAll, setCovenant} = await import('./script.mjs');
const {prove, txPushes} = await import('./protocol.mjs');
const {VMS, p2sh32, unlockingsFor} = await import('./vm.mjs');
const {covenantHook, covenantParams, carrierOf, carrierOutput, actionHashOf} = await import('./pool-hook-bls.mjs');
const {buildWalkScripts, walkAWitness, walkBWitness} = await import('./walk-scripts.mjs');
const {pushData} = await import('./asm.mjs');
const {FIXTURES} = await import('./math.mjs');

const sha = (b) => createHash('sha256').update(Buffer.from(b)).digest();
const CATEGORY_DISPLAY = process.env.POOL_CATEGORY_DISPLAY ?? '2469acc5afa4b10cb5b5c04afb89c3a3ffd61c5da9c01e26d00951cae2a02544'; /* env-overridable: set POOL_CATEGORY_DISPLAY to the DEPLOYED category (the F1 lesson) */
const CATEGORY_ONCHAIN = Buffer.from(CATEGORY_DISPLAY, 'hex').reverse().toString('hex');
const METADATA = process.env.METADATA ?? '/root/bls-test/fixtures-bls12381/metadata.json';
const FIXTURE_KEY = {transfer: 'committed', shield: 'proof1', unshield: 'dense', transfer2: 'zero', deposit: 'max'};

/* the walk scripts + their P2SH32 wraps (v3.1: the 4w pins hash the WRAPPED lockings) */
const {walkA, walkB} = buildWalkScripts(CATEGORY_ONCHAIN, {idx: {state: 3, walkA: 4, walkB: 5}});
const WALK_LOCKS = [p2sh32(Uint8Array.from(walkA)), p2sh32(Uint8Array.from(walkB))];
const [walkAHash, walkBHash] = WALK_LOCKS.map((l) => sha(Uint8Array.from(l)));

/* the v3-HOOKED program: the graph pin (POOL_NULLDATA_HASHES) + the role-hook covenant */
process.env.POOL_NULLDATA_HASHES = JSON.stringify([walkAHash.toString('hex'), walkBHash.toString('hex')]);
setCovenant(covenantHook(covenantParams({categoryOnChain: CATEGORY_ONCHAIN}), 3, {walkAHash, walkBHash, walkAIndex: 4, walkBIndex: 5}));
const hooked = buildAll();
const RD = Uint8Array.from(hooked.R), blob = Uint8Array.from(hooked.blob), lock = Uint8Array.from(p2sh32(RD));
console.log(`hooked program: ${blob.length} B, R ${RD.length} B, walkA ${walkA.length} B / walkB ${walkB.length} B`);

/* the proofs: the metadata (covenant limbs + nullSet walk data) merged with the fixtures'
   public signals; each entry: {label, covenant, nullSet, n0, n1, publicSignals} */
const md = JSON.parse(readFileSync(METADATA, 'utf8'));
const proofs = md.map((m) => ({...m, publicSignals: FIXTURES[FIXTURE_KEY[m.label]].inputs}));
const leToBig = (hex) => BigInt('0x' + Buffer.from(hex, 'hex').reverse().toString('hex') || '0');
const to32LE = (v) => { const b = Buffer.alloc(32); let x = BigInt(v); for (let i = 0; i < 32; i++) { b[i] = Number(x & 0xffn); x >>= 8n; } return b; };

const scenarioOf = (p) => {
    const c = p.covenant;
    const s = {
        nf0: leToBig(c.nf0), nf1: leToBig(c.nf1), cm0: leToBig(c.cm0), cm1: leToBig(c.cm1), cm2: leToBig(c.cm2),
        newRoot: leToBig(c.newMerkleRoot), pv: BigInt(c.publicValueAbs), sign: BigInt(c.isUnshield),
    };
    const n0 = BigInt(p.publicSignals[0]);
    assert.equal(actionHashOf({...s, categoryDisplay: CATEGORY_DISPLAY}, 3).toString(), BigInt(p.publicSignals[1]).toString(), 'actionHash mismatch — fixture is not self-consistent');
    return {s, n0};
};
const foreignTag = (idx) => new Uint8Array(sha(carrierOf(scenarioOf(proofs[idx]).s, 3).subarray(0, 64)));

/* the per-fixture unlockings cache: the 4 program unlockings (prove once — ~9 s each) + the
   2 walk unlockings (the witnesses depend only on the fixture's nullSet data, never on the
   scenario mutations — the tamper classes test the program's introspection, not the proof). */
const UN = {};
const unlockingsOf = (i) => {
    if (UN[i]) return UN[i];
    const p = proofs[i];
    const fx = FIXTURES[FIXTURE_KEY[p.label]];
    const w = prove(fx);
    const pushes = txPushes(w, blob);
    const program = unlockingsFor(pushes, RD).map((u) => Uint8Array.from(u));
    const ns = p.nullSet;
    const walkW = [
        Uint8Array.from([...walkAWitness(Buffer.from(ns.midRoot, 'hex'), ns.sibsA.map((h) => Buffer.from(h, 'hex'))), ...pushData(Uint8Array.from(walkA))]),
        Uint8Array.from([...walkBWitness(ns.sibsB.map((h) => Buffer.from(h, 'hex'))), ...pushData(Uint8Array.from(walkB))]),
    ];
    return (UN[i] = {program, walkW});
};

/* run(label, expect, {proofIdx, mutate, txMutate, evalInput, dropWalkB, lockA, lockB, replayNf0, ...})
   — evalInput: which input to evaluate (default 0 = the HEAD, where the hook rides on BLS —
     the injection sits in the head right after the statement decode; the BN254 v3 rode role 2,
     the BLS port enforces the same global-introspection checks at input 0's evaluation);
     dropWalkB: build a 5-input tx (input 5 + its source output omitted) — the GRAPH pin;
     lockA/lockB: substitute the raw lockings of inputs 4/5 — the 4w hash pins;
     replayNf0: the state's nullSetRoot half := the fixture's midRoot (nf0 already spent). */
const run = (label, expect, {proofIdx, mutate = {}, txMutate = {}, evalInput = 0, dropWalkB = false, lockA = null, lockB = null, replayNf0 = false, tamperStateNull = false, tamperNewNull = false}) => {
    const {s, n0} = scenarioOf(proofs[proofIdx]);
    const sc = {...s, ...mutate};
    const balance = 1000n;
    const fx = proofs[proofIdx].nullSet;
    const nullSetRoot = Buffer.from(fx.nullSetRootBefore, 'hex');
    const midRoot = Buffer.from(fx.midRoot, 'hex');
    const finalNullRoot = Buffer.from(fx.finalNullRoot, 'hex');
    const storedNull = replayNf0 ? midRoot : (tamperStateNull ? Buffer.from([...nullSetRoot.slice(0, 3), nullSetRoot[3] ^ 0x20, ...nullSetRoot.slice(4)]) : nullSetRoot);
    const stateCommit = Buffer.concat([to32LE(n0), storedNull]);
    const newCommitTail = tamperNewNull ? Buffer.from([...finalNullRoot.slice(0, 2), finalNullRoot[2] ^ 0x40, ...finalNullRoot.slice(3)]) : finalNullRoot;
    const newCommit = Buffer.concat([to32LE(sc.newRoot), newCommitTail]);
    const carr = carrierOf(sc, 3);
    const newBal = balance + sc.pv - 2n * sc.sign * sc.pv;
    const tag = sha(carr.subarray(0, 64));
    const tx = {
        sourceCategory: Uint8Array.from(Buffer.from(CATEGORY_DISPLAY, 'hex')),
        stateCommit: Uint8Array.from(stateCommit),
        out1Category: Uint8Array.from(Buffer.from(CATEGORY_DISPLAY, 'hex')),
        newCommit: Uint8Array.from(newCommit),
        out1Amount: newBal,
        payout: sc.sign === 1n,
        fuelCat0: Uint8Array.from(Buffer.from(CATEGORY_DISPLAY, 'hex')),
        fuelCat1: Uint8Array.from(Buffer.from(CATEGORY_DISPLAY, 'hex')),
        fuelTag0: Uint8Array.from(tag),
        fuelTag1: Uint8Array.from(tag),
        fuelNaked0: false,
        fuelNaked1: false,
        ...txMutate,
    };

    const {program, walkW} = unlockingsOf(proofIdx);
    const inputs = program.map((u, n) => ({outpointIndex: n, outpointTransactionHash: new Uint8Array(32), sequenceNumber: 0, unlockingBytecode: new Uint8Array(u)}));
    inputs.push({outpointIndex: 4, outpointTransactionHash: new Uint8Array(32), sequenceNumber: 0, unlockingBytecode: new Uint8Array(walkW[0])});
    if (!dropWalkB) inputs.push({outpointIndex: 5, outpointTransactionHash: new Uint8Array(32), sequenceNumber: 0, unlockingBytecode: new Uint8Array(walkW[1])});
    const fuelOut = (n) => (tx['fuelNaked' + n]
        ? {lockingBytecode: lock, valueSatoshis: 1000n}
        : {lockingBytecode: lock, valueSatoshis: 1000n, token: {category: tx['fuelCat' + n], amount: n === 0 && sc.sign === 0n ? sc.pv : 0n, nft: {capability: 'mutable', commitment: tx['fuelTag' + n]}}});
    const sourceOutputs = [
        fuelOut(0),
        fuelOut(1),
        {lockingBytecode: lock, valueSatoshis: 1000n}, /* input 2: the plain tokenless step (burn-by-omission) */
        {lockingBytecode: lock, valueSatoshis: 1000n, token: {category: tx.sourceCategory, amount: balance, nft: {capability: 'mutable', commitment: tx.stateCommit}}},
        {lockingBytecode: new Uint8Array(lockA ?? WALK_LOCKS[0]), valueSatoshis: 300n},
    ];
    if (!dropWalkB) sourceOutputs.push({lockingBytecode: new Uint8Array(lockB ?? WALK_LOCKS[1]), valueSatoshis: 300n});
    const outputs = [
        {lockingBytecode: Uint8Array.from(carrierOutput(carr)), valueSatoshis: 0n},
        {lockingBytecode: lock, valueSatoshis: 1000n, token: {category: tx.out1Category, amount: tx.out1Amount, nft: {capability: 'mutable', commitment: tx.newCommit}}},
    ];
    if (tx.payout) outputs.push({lockingBytecode: Uint8Array.from([0x76, 0xa9, 0x14, ...new Uint8Array(20), 0x88, 0xac]), valueSatoshis: 546n, token: {category: Uint8Array.from(Buffer.from(CATEGORY_DISPLAY, 'hex')), amount: sc.pv}});

    const res = {};
    for (const mode of ['consensus', 'standard']) {
        const st = VMS[mode].evaluate({inputIndex: evalInput, sourceOutputs, transaction: {version: 2, locktime: 0, inputs, outputs}});
        const top = st.stack[st.stack.length - 1];
        res[mode] = {ok: st.error === undefined && st.stack.length === 1 && top && top.length === 1 && top[0] === 1, err: st.error, op: st.metrics?.operationCost ?? 0};
    }
    const acc = res.consensus.ok && res.standard.ok;
    const pass = acc === expect;
    console.log(`${pass ? 'ok  ' : 'FAIL'} ${acc ? 'ACCEPT' : 'REJECT'} (want ${expect ? 'ACCEPT' : 'REJECT'})  [in ${evalInput}] ${label}`);
    console.log(`       ${res.consensus.err ? String(res.consensus.err).slice(0, 96) : 'no error'} · op ${res.standard.op}`);
    return pass;
};

const R = [];
console.log('--- controls: real pool transitions (six-input shape) ---');
R.push(run('fixture 0 transfer (pv=0)', true, {proofIdx: 0}));
R.push(run('fixture 1 shield (pv=250)', true, {proofIdx: 1}));
R.push(run('fixture 2 unshield (pv=400)', true, {proofIdx: 2}));
R.push(run('fixture 4 DEPOSIT (onboarding, pv=125)', true, {proofIdx: 4}));

console.log('\n--- the walk inputs themselves (their own script evaluations) ---');
R.push(run('walkA honest (input 4 evaluates the walk)', true, {proofIdx: 0, evalInput: 4}));
R.push(run('walkB honest (input 5 evaluates the walk)', true, {proofIdx: 0, evalInput: 5}));

console.log('\n--- rejections: carrier tampering ---');
R.push(run('carrier newRoot changed (actionHash mismatch)', false, {proofIdx: 0, mutate: {newRoot: 0x1234n}}));
R.push(run('carrier pv changed', false, {proofIdx: 0, mutate: {pv: 1n}}));
R.push(run('carrier sign flipped', false, {proofIdx: 0, mutate: {sign: 1n}}));
R.push(run('carrier nf0 changed', false, {proofIdx: 0, mutate: {nf0: 7n}}));
R.push(run('carrier cm2 changed', false, {proofIdx: 0, mutate: {cm2: 0x1234n}}));

console.log('\n--- rejections: state input + out1 ---');
R.push(run('state input wrong category', false, {proofIdx: 0, txMutate: {sourceCategory: new Uint8Array(32)}}));
R.push(run('state input wrong stored root', false, {proofIdx: 0, txMutate: {stateCommit: new Uint8Array(64)}}));
R.push(run('out1 wrong category', false, {proofIdx: 0, txMutate: {out1Category: new Uint8Array(32)}}));
R.push(run('out1 wrong commitment (forged newRoot)', false, {proofIdx: 0, txMutate: {newCommit: new Uint8Array(64)}}));
R.push(run('out1 wrong amount (balance not conserved)', false, {proofIdx: 0, txMutate: {out1Amount: 1001n}}));

console.log('\n--- rejections: payout rules ---');
R.push(run('unshield missing its payout', false, {proofIdx: 2, txMutate: {payout: false}}));
R.push(run('shield minting a payout', false, {proofIdx: 0, txMutate: {payout: true}}));

console.log('\n--- rejections: deposit tagging (hook 4c/4g) ---');
R.push(run('fuel in0 tokenless', false, {proofIdx: 0, txMutate: {fuelNaked0: true}}));
R.push(run('fuel in1 tokenless', false, {proofIdx: 0, txMutate: {fuelNaked1: true}}));
R.push(run('fuel tags wrong (foreign nullifier-hash)', false, {proofIdx: 0, txMutate: {fuelTag0: new Uint8Array(sha(Buffer.alloc(64))), fuelTag1: new Uint8Array(sha(Buffer.alloc(64)))}}));
R.push(run('THEFT replay: fuel locked for ANOTHER action', false, {proofIdx: 0, txMutate: {fuelTag0: foreignTag(1), fuelTag1: foreignTag(1)}}));
R.push(run('fuel tags asymmetric', false, {proofIdx: 0, txMutate: {fuelTag1: foreignTag(1)}}));

console.log('\n--- rejections: the v3 nullifier-set classes ---');
R.push(run('REPLAY: nf0 already in the null set (walkA must reject)', false, {proofIdx: 0, evalInput: 4, replayNf0: true}));
R.push(run('state nullSetRoot half tampered (walkA must reject)', false, {proofIdx: 0, evalInput: 4, tamperStateNull: true}));
R.push(run('new commitment finalNullRoot half tampered (walkB must reject; role 2 accepts by design)', false, {proofIdx: 0, evalInput: 5, tamperNewNull: true}));
R.push(run('shape: input 5 dropped (5-input tx — GRAPH TXINPUTCOUNT pin)', false, {proofIdx: 0, dropWalkB: true}));
R.push(run('shape: input 4 locked to walkB (4w hash pin)', false, {proofIdx: 0, lockA: WALK_LOCKS[1]}));
R.push(run('shape: input 5 locked to junk (4w hash pin)', false, {proofIdx: 0, lockB: Uint8Array.from([0x51])}));

console.log(`\n${R.filter(Boolean).length}/${R.length} match expectation`);
process.exit(R.every(Boolean) ? 0 : 1);
