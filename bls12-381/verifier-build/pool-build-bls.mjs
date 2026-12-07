// pool-build-bls.mjs — the BLS pool program BUILD RECORD (plain + v3-hooked) + the first pool-shaped smoke.
//
// The BLS12-381 port of pool-build-v3.mjs: emits the record fields for BOTH programs, then runs
// the SIX-input pool action (the BLS v3.1 shape — 4 program inputs + 2 walk inputs) on fixture
// 'committed' (the transfer) with every input evaluated on the real bch-2026 VM, consensus and
// standard. NOT build.mjs's own smoke: the bench transaction is tokenless and the hook rejects
// that shape at check 4c by design (the same reason pool-build-v3 exists).
//
// The six-input shape (the BLS premium: 4 miller-chunk carriers vs the BN254's 3):
//   inputs  [fuel0-tagged, fuel1-tagged, plain-step@2 (tokenless), state-NFT@3, walkA@4, walkB@5]
//   source  outputs 0/1 = the tagged fuel pair (SHA256(nf0‖nf1) commitments), 2 = the tokenless
//           step, 3 = the state NFT (commitment = noteRoot ‖ nullSetRoot), 4/5 = the walk
//           scripts P2SH32-wrapped at dust.
//   out0    OP_RETURN <201-B carrier>;  out1 = the new state (newRoot ‖ finalNullRoot, newBal);
//   out2    (unshield only) the public payout.
//
// Usage (VPS, from the bench dir):
//   BLS_VK_FIXTURES=/root/bls-test/our-bls.fixtures.json METADATA=/root/bls-test/fixtures-bls12381/metadata.json \
//     node pool-build-bls.mjs
// The POOL BLOB LAYOUT: the stock split (part 0 = 4,229 B on input 1, part 1 = the remainder on input 2)
// overflows input 2's 10,000-B unlocking cap once the +~650-B hook code rides the blob (measured: 10,407 B).
// The pool layout adds a THIRD carrier (input 3, ~1.9 KB of headroom) and pins part 1 at 2,200 B — small
// enough for input 2 under the cap AND large enough that the stock 6,465-B plain blob still splits
// non-negatively (part 2 = 36 B). Injected via the bench's own NATIVE_PLACE override (PLACE is evaluated
// at module load — the env must precede the dynamic imports below). The stock bench (layout.json) is
// untouched: stock builds stay byte-identical.
import assert from 'node:assert/strict';
import {readFileSync, writeFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
const LAYOUT = JSON.parse(readFileSync(new URL('./layout.json', import.meta.url), 'utf8'));
process.env.NATIVE_PLACE = JSON.stringify({...LAYOUT.place, blob: [1, 2, 3], blobLens: [4229, 2200]});
const {buildAll, setCovenant} = await import('./script.mjs');
const {prove, txPushes} = await import('./protocol.mjs');
const {evalTx, verifyTx, p2sh32, unlockingsFor, encodeUnlocking, txSize} = await import('./vm.mjs');
const {covenantHook, covenantParams, carrierOf, carrierOutput} = await import('./pool-hook-bls.mjs');
const {buildWalkScripts, walkAWitness, walkBWitness} = await import('./walk-scripts.mjs');
const {pushData} = await import('./asm.mjs');
const {FIXTURES} = await import('./math.mjs');

const sha = (b) => createHash('sha256').update(Buffer.from(b)).digest();
const shaHex = (b) => sha(b).toString('hex');
const CATEGORY_DISPLAY = '2469acc5afa4b10cb5b5c04afb89c3a3ffd61c5da9c01e26d00951cae2a02544';
const CATEGORY_ONCHAIN = Buffer.from(CATEGORY_DISPLAY, 'hex').reverse().toString('hex');
const METADATA = process.env.METADATA ?? '/root/bls-test/fixtures-bls12381/metadata.json';

/* the walk scripts + their P2SH32 wraps (v3.1: the pins hash the WRAPPED lockings) */
const {walkA, walkB, sizes} = buildWalkScripts(CATEGORY_ONCHAIN, {idx: {state: 3, walkA: 4, walkB: 5}});
const WALK_LOCKS = [p2sh32(Uint8Array.from(walkA)), p2sh32(Uint8Array.from(walkB))];
const [walkAHash, walkBHash] = WALK_LOCKS.map((l) => sha(Uint8Array.from(l)));

/* the PLAIN program under our VK (no hook, no pool pins — the stock bench build) */
const plain = buildAll();
console.log(`plain: program ${plain.blob.length} B ${shaHex(plain.blob)}, R ${plain.R.length} B ${shaHex(plain.R)}`);

/* the v3-HOOKED program: the graph pin (POOL_NULLDATA_HASHES) + the role-hook covenant */
process.env.POOL_NULLDATA_HASHES = JSON.stringify([walkAHash.toString('hex'), walkBHash.toString('hex')]);
setCovenant(covenantHook(covenantParams({categoryOnChain: CATEGORY_ONCHAIN}), 3, {walkAHash, walkBHash, walkAIndex: 4, walkBIndex: 5}));
const hooked = buildAll();
const R = Uint8Array.from(hooked.R), blob = Uint8Array.from(hooked.blob), lock = Uint8Array.from(p2sh32(R));
console.log(`hooked: program ${blob.length} B ${shaHex(blob)}, R ${R.length} B ${shaHex(R)}, locking ${shaHex(lock)}`);
console.log(`walk scripts: A ${walkA.length} B (wrap ${WALK_LOCKS[0].length}), B ${walkB.length} B (wrap ${WALK_LOCKS[1].length}); sizes`, sizes);

/* ── the smoke: fixture 'committed' (the transfer) as the six-input pool action ── */
const md = JSON.parse(readFileSync(METADATA, 'utf8'));
const m0 = md.find((m) => m.label === 'transfer');
assert.ok(m0, 'the transfer fixture metadata');
const leToBig = (h) => BigInt('0x' + Buffer.from(h, 'hex').reverse().toString('hex') || '0');
const sc = {nf0: leToBig(m0.covenant.nf0), nf1: leToBig(m0.covenant.nf1), cm0: leToBig(m0.covenant.cm0), cm1: leToBig(m0.covenant.cm1), cm2: leToBig(m0.covenant.cm2), newRoot: leToBig(m0.covenant.newMerkleRoot), pv: BigInt(m0.covenant.publicValueAbs), sign: BigInt(m0.covenant.isUnshield)};
const fx = FIXTURES.committed;
assert.equal(fx.inputs[0].toString(), m0.n0, 'n0: the fixture public signal == the metadata merkleRoot');
assert.equal(fx.inputs[1].toString(), m0.n1, 'n1: the fixture public signal == the metadata actionHash');
const n0 = BigInt(m0.n0);

/* the scenario: the carrier, the fuel tag, the commitments */
const carr = carrierOf(sc, 3);
const tag = sha(carr.subarray(0, 64));
const balance = 1000n;
const newBal = balance + sc.pv - 2n * sc.sign * sc.pv;
const to32LE = (v) => { const b = Buffer.alloc(32); let x = BigInt(v); for (let i = 0; i < 32; i++) { b[i] = Number(x & 0xffn); x >>= 8n; } return b; };
const stateCommit = Buffer.concat([to32LE(n0), Buffer.from(m0.nullSet.nullSetRootBefore, 'hex')]);
const newCommit = Buffer.concat([to32LE(sc.newRoot), Buffer.from(m0.nullSet.finalNullRoot, 'hex')]);

/* the witness: 4 program unlockings (the hooked program + R) + 2 walk unlockings (P2SH32-wrapped) */
const w = prove(fx);
const pushes = txPushes(w, blob);
const un4 = unlockingsFor(pushes, R);
const walkW = [
  Uint8Array.from([...walkAWitness(Buffer.from(m0.nullSet.midRoot, 'hex'), m0.nullSet.sibsA.map((h) => Buffer.from(h, 'hex'))), ...pushData(Uint8Array.from(walkA))]),
  Uint8Array.from([...walkBWitness(m0.nullSet.sibsB.map((h) => Buffer.from(h, 'hex'))), ...pushData(Uint8Array.from(walkB))]),
];
const unlockings = [...un4, ...walkW];

/* the pool tx: 6 source outputs (fuel pair tagged, plain step, state NFT, walks) */
const cat = Uint8Array.from(Buffer.from(CATEGORY_DISPLAY, 'hex'));
const token = (commitment, amount) => ({category: cat, amount, nft: {capability: 'mutable', commitment: Uint8Array.from(commitment)}});
const sourceOutputs = [
  {lockingBytecode: lock, valueSatoshis: 1000n, token: {category: cat, amount: 0n, nft: {capability: 'mutable', commitment: Uint8Array.from(tag)}}},
  {lockingBytecode: lock, valueSatoshis: 1000n, token: {category: cat, amount: 0n, nft: {capability: 'mutable', commitment: Uint8Array.from(tag)}}},
  {lockingBytecode: lock, valueSatoshis: 1000n},
  {lockingBytecode: lock, valueSatoshis: 1000n, token: {category: cat, amount: balance, nft: {capability: 'mutable', commitment: Uint8Array.from(stateCommit)}}},
  {lockingBytecode: Uint8Array.from(WALK_LOCKS[0]), valueSatoshis: 300n},
  {lockingBytecode: Uint8Array.from(WALK_LOCKS[1]), valueSatoshis: 300n},
];
const outputs = [
  {lockingBytecode: Uint8Array.from(carrierOutput(carr)), valueSatoshis: 0n},
  {lockingBytecode: lock, valueSatoshis: 1000n, token: {category: cat, amount: newBal, nft: {capability: 'mutable', commitment: Uint8Array.from(newCommit)}}},
];
const ctx = {
  sourceOutputs,
  transaction: {version: 2, locktime: 0, inputs: unlockings.map((u, n) => ({outpointIndex: n, outpointTransactionHash: new Uint8Array(32), sequenceNumber: 0, unlockingBytecode: u})), outputs},
};

/* every byte passed to the VM is a PLAIN Uint8Array (the Buffer-aliasing landmine) */
const ctxP = {sourceOutputs: sourceOutputs.map((o) => ({...o, lockingBytecode: new Uint8Array(o.lockingBytecode), ...(o.token ? {token: {category: new Uint8Array(o.token.category), amount: o.token.amount, nft: {capability: o.token.nft.capability, commitment: new Uint8Array(o.token.nft.commitment)}}} : {})})),
  transaction: {...ctx.transaction, inputs: ctx.transaction.inputs.map((i) => ({...i, unlockingBytecode: new Uint8Array(i.unlockingBytecode)})), outputs: outputs.map((o) => ({...o, lockingBytecode: new Uint8Array(o.lockingBytecode), ...(o.token ? {token: {category: new Uint8Array(o.token.category), amount: o.token.amount, nft: {capability: o.token.nft.capability, commitment: new Uint8Array(o.token.nft.commitment)}}} : {})}))}};

console.log(`smoke tx: ${txSize(ctxP)} B, ${unlockings.length} inputs (${unlockings.map((u) => u.length).join(', ')}), ${outputs.length} outputs`);
for (const mode of ['consensus', 'standard']) {
  const rs = evalTx(ctxP, mode);
  const v = verifyTx(ctxP, mode);
  console.log(mode, 'per-input:', rs.map((x) => `${x.ok ? 'ok' : 'FAIL'} ${x.op} of ${x.budget}`).join(' | '));
  console.log(mode, 'verifyTx:', v === true ? 'VALID' : 'INVALID ' + v);
  assert.ok(rs.every((x) => x.ok), `${mode}: every input accepted`);
  assert.equal(v, true, `${mode}: verifyTx`);
}

/* the tamper rejection (the build.mjs pattern — the hook must BITE): a wrong stored root in the state
   NFT's commitment must die at check 5 (n0 == stored) on the consensus VM. */
{
  const badCommit = Uint8Array.from(stateCommit); badCommit[3] ^= 1;
  const badSources = sourceOutputs.map((o, j) => j === 3 ? {...o, token: {category: cat, amount: balance, nft: {capability: 'mutable', commitment: badCommit}}} : o);
  const ctxBad = {sourceOutputs: badSources.map((o) => ({...o, lockingBytecode: new Uint8Array(o.lockingBytecode), ...(o.token ? {token: {...o.token, category: new Uint8Array(o.token.category), nft: {...o.token.nft, commitment: new Uint8Array(o.token.nft.commitment)}}} : {})})),
    transaction: {...ctx.transaction, inputs: ctx.transaction.inputs.map((i) => ({...i, unlockingBytecode: new Uint8Array(i.unlockingBytecode)})), outputs: ctx.transaction.outputs.map((o) => ({...o, lockingBytecode: new Uint8Array(o.lockingBytecode), ...(o.token ? {token: {...o.token, category: new Uint8Array(o.token.category), nft: {...o.token.nft, commitment: new Uint8Array(o.token.nft.commitment)}}} : {})}))}};
  const vBad = verifyTx(ctxBad, 'consensus');
  console.log('tamper (state commitment byte 3 flipped):', vBad === true ? 'ACCEPTED — THE HOOK IS VACUOUS' : 'rejected ✓ (' + String(vBad).slice(0, 80) + '…)');
  assert.notEqual(vBad, true, 'the tampered state commitment must reject');
}

/* the record */
const out = {
  plain: {program: plain.blob.length, programSha256: shaHex(plain.blob), R: plain.R.length, RSha256: shaHex(plain.R)},
  hooked: {program: blob.length, programSha256: shaHex(blob), R: R.length, RSha256: shaHex(R), locking: shaHex(lock)},
  walk: {walkA: walkA.length, walkB: walkB.length, walkALock: shaHex(Uint8Array.from(WALK_LOCKS[0])), walkBLock: shaHex(Uint8Array.from(WALK_LOCKS[1]))},
  smoke: {fixture: 'committed (transfer)', txBytes: txSize(ctxP), unlocking: unlockings.map((u) => u.length), nq: w.nq,
    consensus: evalTx(ctxP, 'consensus').map((x) => ({op: x.op, budget: x.budget})), standard: evalTx(ctxP, 'standard').map((x) => ({op: x.op, budget: x.budget}))},
};
writeFileSync(new URL('./pool-build-bls.json', import.meta.url), JSON.stringify(out, null, 1) + '\n');
console.log('POOL-BUILD-BLS COMPLETE — the six-input hooked action ACCEPTED in both modes');
