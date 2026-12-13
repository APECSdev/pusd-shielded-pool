// pool-redteam-multi6-env.mjs — the stock red team, re-pointed at the ENVELOPE-REVISION program
// (design v2: the float-scriptSig carrier — MULTI6-ENVELOPE-CARRIER-DESIGN.md).
//
// The port of pool-redteam-multi6.mjs: every scenario's transaction carries the honest MULTI6
// POOL envelope — the four R-locked program dust, the state NFT, the two P2SH32-wrapped walk
// inputs, the H-locked BCH float — WITH THE ENVELOPE PUSH on the float's unlocking (input 6)
// and the tokH input (7, the unshield env) bare. The composition this suite exists to test:
//   adversarial proof + honest pool shape + THE ENVELOPE  → the graph/head must reject,
//   honest proof + adversarial pool shape                 → the hook must reject,
//   adversarial WALK data + honest rest                   → the walk scripts must reject.
// The stock case list is kept VERBATIM (controls, pins, layout, program, constants, transcript,
// statement, quotient, claims, canonical, points, staple, walks) — the only edits are the env
// hook + the env H-locking + the float's envelope push. The ORIGINAL stays byte-pinned.
//
// Usage (VPS, from the bench dir):
//   BLS_VK_FIXTURES=/root/bls-test/build_multi/our-multi6.fixtures.json \
//     MULTI6_FIXDIR=/root/bls-test/fixtures-multi6-bls12381 node pool-redteam-multi6-env.mjs [report.json]
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync, writeFileSync} from 'node:fs';
const LAYOUT = JSON.parse(readFileSync(new URL('./layout.json', import.meta.url), 'utf8'));
process.env.NATIVE_PLACE = JSON.stringify({...LAYOUT.place, blob: [1, 2, 3], blobLens: [4229, 2200]});
const {buildAll, setCovenant} = await import('./script.mjs');
const {prove, finishWitness, txPushes, pushesOf, ROLES, STMT, N_MIN, NQ_MAX, W, rdle, leN, K_BLOCKS, PLACE} = await import('./protocol.mjs');
const {encodeWith} = await import('./transaction.mjs');
const {FIXTURES, G1, G2, F2, f2, p, r, mod, randomTwistPoint} = await import('./math.mjs');
const {VMS, p2sh32, unlockingsFor, encodeUnlocking} = await import('./vm.mjs');
const {covenantParamsMulti6, carrierOfMulti6, carrierOutputMulti6} = await import('./pool-hook-multi6.mjs');
const {covenantHookMulti6Env} = await import('./pool-hook-multi6-env.mjs');
const {buildWalkScriptsMulti6} = await import('./walk-scripts-multi6.mjs');
import {hLockPinsEnv, envPayload, envPinsFor, floatUnlocking, dummyPackets} from './envelope-multi6.mjs';
import {nullSetFor} from './smt-nullset.mjs';
const {pushData} = await import('./asm.mjs');

const reportPath = process.argv[2] ?? 'pool-redteam-multi6-env-report.json';
const sha = (b) => createHash('sha256').update(b).digest();
const CATEGORY_DISPLAY = process.env.POOL_CATEGORY_DISPLAY ?? '1111111111111111111111111111111111111111111111111111111111111111'; /* env-overridable: set POOL_CATEGORY_DISPLAY to the DEPLOYED category (the F1 lesson) */
const CATEGORY_ONCHAIN = Buffer.from(CATEGORY_DISPLAY, 'hex').reverse().toString('hex');
const FIXDIR = process.env.MULTI6_FIXDIR ?? '/root/bls-test/fixtures-multi6-bls12381';
const PUSD_DISPLAY = '2469acc5afa4b10cb5b5c04afb89c3a3ffd61c5da9c01e26d00951cae2a02544';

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
const R = Uint8Array.from(hooked.R), blob = Uint8Array.from(hooked.blob), locking = Uint8Array.from(p2sh32(R));
console.log(`hooked(env) program: ${blob.length} B, R ${R.length} B, walkA ${walkA.length} B / walkB ${walkB.length} B, env-H-lock ${H.script.length} B`);

/* THE ENVELOPE: per-case packet pushes (the tag varies so cases are distinguishable) */
let envTag = 0xD0;
const pkFor = () => floatUnlocking(envPayload(dummyPackets(envTag++ & 0x2f)), H);

/* ── the honest MULTI6 POOL envelope, per fixture label ('transfer-fee' | 'unshield') ──
   built from the multi-asset fixture JSONs + the SMT helper (pool-test-multi6-env's machinery) */
const to32LE = (v) => { const b = Buffer.alloc(32); let x = BigInt(v); for (let i = 0; i < 32; i++) { b[i] = Number(x & 0xffn); x >>= 8n; } return b; };
const cat = Uint8Array.from(Buffer.from(CATEGORY_DISPLAY, 'hex'));
const pusd = Uint8Array.from(Buffer.from(PUSD_DISPLAY, 'hex'));
const token = (commitment, amount) => ({category: cat, amount, nft: {capability: 'mutable', commitment: Uint8Array.from(commitment)}});
const poolSources = (stateCommit, floatSats) => [
    {lockingBytecode: locking, valueSatoshis: 1000n},
    {lockingBytecode: locking, valueSatoshis: 1000n},
    {lockingBytecode: locking, valueSatoshis: 1000n},
    {lockingBytecode: locking, valueSatoshis: 1000n, token: token(stateCommit, 0n)},
    {lockingBytecode: Uint8Array.from(WALK_LOCKS[0]), valueSatoshis: 1000n},
    {lockingBytecode: Uint8Array.from(WALK_LOCKS[1]), valueSatoshis: 1000n},
    {lockingBytecode: Uint8Array.from(H.locking), valueSatoshis: floatSats},
];
const ENV = {};
const envOf = (label) => {
  if (ENV[label]) return ENV[label];
  const file = label === 'unshield' ? 'unshield' : 'transfer-fee';
  const inp = JSON.parse(readFileSync(`${FIXDIR}/input-${file}.json`, 'utf8'));
  const cm = inp.cm.map(BigInt);
  const sc = {nf0: BigInt(inp.nf[0]), nf1: BigInt(inp.nf[1]), cm0: cm[0], cm1: cm[1], cm2: cm[2],
      depCatHi: BigInt(inp.depCatHi), depCatLo: BigInt(inp.depCatLo),
      pv: BigInt(inp.publicValueAbs), pvSign: BigInt(inp.publicValueSign),
      bch: BigInt(inp.bchAbs), bchSign: BigInt(inp.bchSign), newRoot: BigInt(inp.newMerkleRoot)};
  const n0 = BigInt(inp.merkleRoot);
  const ns = nullSetFor(sc.nf0, sc.nf1);
  const fIn = 5000n, fOut = fIn + sc.bch - 2n * sc.bch * sc.bchSign;
  const sources = poolSources(Buffer.concat([to32LE(n0), ns.nullSetRootBefore]), fIn);
  const outputs = [
    {lockingBytecode: Uint8Array.from(carrierOutputMulti6(carrierOfMulti6(sc))), valueSatoshis: 0n},
    {lockingBytecode: locking, valueSatoshis: 1000n, token: token(Buffer.concat([to32LE(sc.newRoot), ns.finalNullRoot]), 0n)},
    ...[0, 0, 0].map(() => ({lockingBytecode: locking, valueSatoshis: 1000n})),
    {lockingBytecode: Uint8Array.from(WALK_LOCKS[0]), valueSatoshis: 1000n},
    {lockingBytecode: Uint8Array.from(WALK_LOCKS[1]), valueSatoshis: 1000n},
    {lockingBytecode: Uint8Array.from(H.locking), valueSatoshis: fOut},
  ];
  const extraInputs = [];
  if (label === 'unshield') {
    sources.push({lockingBytecode: Uint8Array.from(H.locking), valueSatoshis: 1000n, token: {category: pusd, amount: 50n + sc.pv}});
    outputs.push({lockingBytecode: Uint8Array.from(H.locking), valueSatoshis: 1000n, token: {category: pusd, amount: 50n}},
                 {lockingBytecode: Uint8Array.from([0x76, 0xa9, 0x14, ...new Uint8Array(20), 0x88, 0xac]), valueSatoshis: 1000n, token: {category: pusd, amount: sc.pv}});
    extraInputs.push(Uint8Array.from(H.unlocking));   /* the tokH input at index 7 — BARE (the self-selector) */
  }
  const walkW = [
    Uint8Array.from([...pushData(ns.midRoot), ...pushData(Buffer.concat(ns.sibsA)), ...pushData(Uint8Array.from(walkA))]),
    Uint8Array.from([...pushData(Buffer.concat(ns.sibsB)), ...pushData(Uint8Array.from(walkB))]),
  ];
  return (ENV[label] = {sources, outputs, walkW, extraInputs});
};

const honest = prove(FIXTURES.committed);
const basePushes = txPushes(honest, blob);
const idx = (h, name) => { const k = pushesOf(h).findIndex((x) => x.name === name); assert.ok(k >= 0, `no ${name} in input ${h}`); return k; };

/* run(name, kind, edit, {expect, owner}) — the case's transaction: the (possibly mutated) 4
   program unlockings + the 2 honest walk unlockings, against the honest pool sources/outputs;
   the float at 6 carries THE ENVELOPE PUSH, the class inputs stay honest/bare. */
const results = [];
function run(name, kind, edit, {expect = 'reject', owner = null} = {}) {
  const c = {ps: basePushes.map((x) => x.map((b) => Buffer.from(b))), red: [R, R, R, R].map((x) => Uint8Array.from(x)), raw: [null, null, null, null], order: null, extra: 0, lock: {}, walkA: null, walkB: null, swapWalks: false, env: 'transfer', floatBare: false, floatMut: null};
  edit?.(c);
  const env = envOf(c.env);
  let unl = c.ps.map((ps, i) => c.raw[i] ? Uint8Array.from(c.raw[i]) : Uint8Array.from(encodeWith(ps, c.red[i])));
  let src = env.sources.map((o) => ({...o, lockingBytecode: new Uint8Array(o.lockingBytecode), ...(o.token ? {token: {...o.token, category: new Uint8Array(o.token.category), ...(o.token.nft ? {nft: {...o.token.nft, commitment: new Uint8Array(o.token.nft.commitment)}} : {})}} : {})}));
  if (c.order) { const o = c.order; unl = o.map((j) => unl[j]); src = [...o.map((j) => src[j]), ...src.slice(o.length)]; }
  for (const [i, lk] of Object.entries(c.lock)) src[Number(i)] = {...src[Number(i)], lockingBytecode: new Uint8Array(lk)};
  for (let k = 0; k < c.extra; k++) { /* splice the copy at index 4 so the walks keep their sources */
    unl.splice(4, 0, unl[1]); src.splice(4, 0, {...src[1], lockingBytecode: new Uint8Array(src[1].lockingBytecode), ...(src[1].token ? {token: {...src[1].token, category: new Uint8Array(src[1].token.category), ...(src[1].token.nft ? {nft: {...src[1].token.nft, commitment: new Uint8Array(src[1].token.nft.commitment)}} : {})}} : {})}); }
  let wA = c.walkA ? Uint8Array.from(c.walkA) : Uint8Array.from(env.walkW[0]);
  let wB = c.walkB ? Uint8Array.from(c.walkB) : Uint8Array.from(env.walkW[1]);
  if (c.swapWalks) [wA, wB] = [wB, wA];
  let fU = pkFor();
  if (c.floatBare) fU = Uint8Array.from(H.unlocking);   /* the Me presence gate's case */
  if (c.floatMut) { const b = Buffer.from(fU); c.floatMut(b); fU = Uint8Array.from(b); }   /* the Me shape/tail/opacity gates */
  unl.push(wA, wB, fU, ...env.extraInputs.map((u) => Uint8Array.from(u)));   /* the float at 6 carries THE ENVELOPE PUSH + the class inputs */
  const inputs = unl.map((u, n) => ({outpointIndex: n, outpointTransactionHash: new Uint8Array(32), sequenceNumber: 0, unlockingBytecode: new Uint8Array(u)}));
  const outputs = env.outputs.map((o) => ({...o, lockingBytecode: new Uint8Array(o.lockingBytecode), ...(o.token ? {token: {...o.token, category: new Uint8Array(o.token.category), ...(o.token.nft ? {nft: {...o.token.nft, commitment: new Uint8Array(o.token.nft.commitment)}} : {})}} : {})}));

  const row = {name, kind};
  for (const mode of ['consensus', 'standard']) {
    const vm = VMS[mode];
    const tx = {version: 2, locktime: 0, inputs, outputs};
    let v; try { v = vm.verify({sourceOutputs: src, transaction: tx}); } catch (e) { v = String(e); }
    const per = inputs.map((_, i) => { const st = vm.evaluate({inputIndex: i, sourceOutputs: src, transaction: tx}); const top = st.stack.at(-1);
      return st.error === undefined && st.stack.length === 1 && top?.length === 1 && top[0] === 1 ? 'ok' : (st.error ?? `stack ${st.stack.length}`); });
    row[mode] = {valid: v === true, verifyError: v === true ? null : String(v), rejectingInputs: per.map((x, i) => (x === 'ok' ? null : i)).filter((x) => x !== null), errors: per};
  }
  row.ok = expect === 'accept' ? row.consensus.valid && row.standard.valid : !row.consensus.valid && !row.standard.valid;
  if (row.ok && expect === 'reject' && owner !== null) row.ownerRejects = row.consensus.rejectingInputs.includes(owner) && row.standard.rejectingInputs.includes(owner);
  results.push(row);
  const rej = row.standard.rejectingInputs; const e0 = rej.length ? row.standard.errors[rej[0]] : '';
  console.log(row.ok ? 'ok  ' : 'FAIL', kind.padEnd(14), name.padEnd(62), '->', (expect === 'accept' && row.ok) ? 'accepted' : `rejected by input(s) ${rej.join(',')}${owner !== null ? (row.ownerRejects ? ` (owner ${owner})` : ` (OWNER ${owner} DOES NOT REJECT)`) : ''}: ${String(e0).slice(0, 70)}`);
}
const flip = (b, at) => { b[at] ^= 1; };
const word = (b, o) => rdle(b, o, 48);
const setWord = (b, o, v) => leN(v, 48).copy(b, o);
const reproved = (mutRegions) => { const regions = honest.regions.map((g) => Buffer.from(g)); mutRegions(regions); return txPushes(finishWitness(honest, regions), blob); };
const proofWith = (fx) => txPushes(prove(fx, {forge: true}), blob);
const fxWith = (pts) => ({inputs: FIXTURES.committed.inputs, proof: {...FIXTURES.committed.proof, ...pts}});
const oS = (h) => (h === 0 ? 864 : 0);
const oSl = (h) => oS(h) + 288 * ROLES[h].states.length;

// ---- positive controls ----
run('honest transaction (fixture committed)', 'control', null, {expect: 'accept'});
run('honest transaction (fixture dense = the unshield, its own envelope)', 'control', (c) => { c.ps = txPushes(prove(FIXTURES.dense), blob); c.env = 'unshield'; }, {expect: 'accept'});
// ---- pins: input count, order, sibling code ----
run('a 5th program input (copy of input 1, after the walks)', 'pins', (c) => { c.extra = 1; });
run('inputs 1 and 2 swapped', 'pins', (c) => { c.order = [0, 2, 1, 3]; });
run('inputs 0 and 3 swapped', 'pins', (c) => { c.order = [3, 1, 2, 0]; });
run('input 2 spends a foreign locking (P2SH32 of another redeem)', 'pins', (c) => { const r2 = Buffer.from(R); r2[r2.length - 3] ^= 1; c.red[2] = r2; c.lock[2] = Buffer.from([0xaa, 0x20, ...createHash('sha256').update(createHash('sha256').update(r2).digest()).digest(), 0x87]); }, {owner: 0});
run('redeem byte changed in input 1 (P2SH32 mismatch)', 'pins', (c) => { const r2 = Buffer.from(R); flip(r2, 40); c.red[1] = r2; });
// ---- layout: push count and sizes ----
run('input 1: region one byte longer', 'layout', (c) => { c.ps[1][0] = Buffer.concat([c.ps[1][0], Buffer.of(0)]); }, {owner: 1});
run('input 3: an extra push before the witness', 'layout', (c) => { c.ps[3] = [Buffer.from([1, 2, 3]), ...c.ps[3]]; }, {owner: 3});
run('input 2: a non-push opcode in the unlocking', 'layout', (c) => { c.raw[2] = Buffer.concat([Buffer.of(0x61), Buffer.from(encodeWith(c.ps[2], R))]); });
run('input 0: claims push one byte short', 'layout', (c) => { c.ps[0][idx(0, 'CL')] = c.ps[0][idx(0, 'CL')].subarray(1); }, {owner: 0});
const pushTable = [0, 1, 2, 3].flatMap((h) => pushesOf(h).map((x, k) => ({h, k, ...x})));
const kPieces = pushTable.filter((x) => x.role !== undefined), relocated = kPieces.filter((x) => x.role !== x.h);
{ const h2 = [0, 1, 2, 3].find((h) => kPieces.filter((x) => x.h === h).length >= 2);
  if (h2 !== undefined) { const [x, y] = kPieces.filter((q) => q.h === h2); run(`constant pieces swapped in input ${h2} (${x.name} <-> ${y.name})`, 'layout', (c) => { [c.ps[h2][x.k], c.ps[h2][y.k]] = [c.ps[h2][y.k], c.ps[h2][x.k]]; }); }
  const blk = PLACE.K.findIndex((pcs) => pcs.length >= 2);
  if (blk >= 0) { const [a, b] = kPieces.filter((q) => q.role === blk); run(`relocated constant piece resized (48 B of ${b.name} moved into ${a.name})`, 'layout', (c) => { c.ps[a.h][a.k] = Buffer.concat([c.ps[a.h][a.k], c.ps[b.h][b.k].subarray(0, 48)]); c.ps[b.h][b.k] = c.ps[b.h][b.k].subarray(48); }, {owner: blk}); } }
for (const x of pushTable.filter((q) => q.name === 'PAD').slice(0, 1)) run(`filler push not zero (input ${x.h})`, 'layout', (c) => { c.ps[x.h][x.k] = Buffer.from(c.ps[x.h][x.k]); c.ps[x.h][x.k][x.size >> 1] = 1; }, {owner: x.h});
// ---- program and constants ----
for (const x of pushTable.filter((q) => q.name === 'BLOB')) run(`program part ${x.part} (input ${x.h}) tampered`, 'program', (c) => { c.ps[x.h][x.k] = Buffer.from(c.ps[x.h][x.k]); flip(c.ps[x.h][x.k], 100); });
{ const x = kPieces.find((q) => q.role === 2 && q.h === 2) ?? kPieces.find((q) => q.role === 2);
  run(`delta constant block K2 tampered (wrong K_const, push ${x.name} in input ${x.h})`, 'constants', (c) => { flip(c.ps[x.h][x.k], Math.min(500, x.size - 1)); }, {owner: 2}); }
for (const x of relocated.slice(0, 2)) run(`delta constant piece ${x.name} (hosted in input ${x.h}) tampered`, 'constants', (c) => { flip(c.ps[x.h][x.k], 7); }, {owner: x.role});
{ const x = kPieces.find((q) => q.role === 3 && q.piece === 0);
  run('delta start point of K3 replaced by K2\'s', 'constants', (c) => { c.ps[x.h][x.k] = Buffer.from(K_BLOCKS[2].subarray(0, x.size)); }, {owner: 3}); }
// ---- transcript: committed bytes changed after the challenges (claims no longer match) ----
run('statement x_A changed', 'transcript', (c) => { flip(c.ps[0][idx(0, 'G')], STMT.xA + 3); }, {owner: 0});
run('state word changed (region 2)', 'transcript', (c) => { flip(c.ps[2][0], oS(2) + 100); }, {owner: 0});
run('B slope changed (region 1, first slope)', 'transcript', (c) => { flip(c.ps[1][0], oSl(1) + 5); }, {owner: 0});
run('GLS nibble changed (N0[9] ^ 1)', 'transcript', (c) => { flip(c.ps[0][idx(0, 'G')], STMT.N0 + 9); }, {owner: 0});
run('residue root s^c changed', 'transcript', (c) => { flip(c.ps[0][idx(0, 'G')], STMT.sc + 50); }, {owner: 0});
run('public input n0 + 1', 'statement', (c) => { const g = c.ps[0][idx(0, 'G')]; leN(rdle(g, STMT.n0, 32) + 1n, 32).copy(g, STMT.n0); }, {owner: 0});
run('public input n1 = n1 + r', 'statement', (c) => { const g = c.ps[0][idx(0, 'G')]; leN(rdle(g, STMT.n1, 32) + r, 32).copy(g, STMT.n1); }, {owner: 0});
run('quotient word + 1 (middle)', 'quotient', (c) => { const q = c.ps[0][idx(0, 'WQ')]; const o = 48 * (q.length / 96 | 0); setWord(q, o, mod(word(q, o) + 1n)); }, {owner: 0});
// ---- quotient length and canonical form ----
run(`WQ with ${N_MIN - 1} words (below the floor)`, 'quotient', (c) => { const k = idx(0, 'WQ'); c.ps[0][k] = c.ps[0][k].subarray(48 * (c.ps[0][k].length / 48 - (N_MIN - 1))); }, {owner: 0});
run(`WQ with ${NQ_MAX + 1} words (above the cap, zero-padded)`, 'quotient', (c) => { const k = idx(0, 'WQ'); c.ps[0][k] = Buffer.concat([Buffer.alloc(48 * (NQ_MAX + 1) - c.ps[0][k].length), c.ps[0][k]]); }, {owner: 0});
run('WQ with a leading zero word above the floor', 'quotient', (c) => { const k = idx(0, 'WQ'); c.ps[0][k] = Buffer.concat([Buffer.alloc(48), c.ps[0][k]]); }, {owner: 0});
run('WQ length not a multiple of 48', 'quotient', (c) => { const k = idx(0, 'WQ'); c.ps[0][k] = Buffer.concat([Buffer.of(0), c.ps[0][k]]); }, {owner: 0});
// ---- claims: z~, rho~ (head), R~_i and T~_i (producers), aliases (consumers) ----
run('z~ + 1', 'claims', (c) => { const zr = c.ps[0][idx(0, 'ZR')]; setWord(zr, 0, word(zr, 0) + 1n); }, {owner: 0});
run('z~ + p (non-canonical alias)', 'claims', (c) => { const zr = c.ps[0][idx(0, 'ZR')]; setWord(zr, 0, word(zr, 0) + p); }, {owner: 0});
run('rho~ + 1', 'claims', (c) => { const zr = c.ps[0][idx(0, 'ZR')]; setWord(zr, 48, word(zr, 48) + 1n); }, {owner: 0});
run('rho~ + p (non-canonical alias)', 'claims', (c) => { const zr = c.ps[0][idx(0, 'ZR')]; setWord(zr, 48, word(zr, 48) + p); }, {owner: 0});
for (const h of [0, 1, 2, 3]) run(`R~_${h} + 1`, 'claims', (c) => { const cl = c.ps[h][idx(h, 'CL')]; setWord(cl, 0, mod(word(cl, 0) + 1n)); }, {owner: h});
run('R~_2 + p (non-canonical alias)', 'claims', (c) => { const cl = c.ps[2][idx(2, 'CL')]; setWord(cl, 0, word(cl, 0) + p); }, {owner: 2});
run('R~_3 one byte changed', 'claims', (c) => { flip(c.ps[3][idx(3, 'CL')], 20); }, {owner: 3});
for (const h of [0, 1, 2]) run(`T~_${h} x.c0 + 1`, 'claims', (c) => { const cl = c.ps[h][idx(h, 'CL')]; setWord(cl, W, mod(word(cl, W) + 1n)); }, {owner: h});
run('T~_1 y.c1 + p (non-canonical alias)', 'claims', (c) => { const cl = c.ps[1][idx(1, 'CL')]; setWord(cl, 4 * W, word(cl, 4 * W) + p); }, {owner: 1});
run('T~_0 one byte changed', 'claims', (c) => { flip(c.ps[0][idx(0, 'CL')], 100); }, {owner: 0});
// ---- canonical decoding: +p aliases with a re-derived consistent transcript ----
run('alias: B slope + p (region 1), consistent transcript', 'canonical', (c) => { c.ps = reproved((g) => setWord(g[1], oSl(1), word(g[1], oSl(1)) + p)); }, {owner: 1});
run('alias: state word + p (region 2), consistent transcript', 'canonical', (c) => { c.ps = reproved((g) => setWord(g[2], oS(2) + 48, word(g[2], oS(2) + 48) + p)); }, {owner: 2});
run('alias: last state of region 1 + p (read by input 2), consistent transcript', 'canonical', (c) => { const o = oS(1) + 288 * (ROLES[1].states.length - 1); c.ps = reproved((g) => setWord(g[1], o, word(g[1], o) + p)); });
run('alias: x_A + p, consistent transcript', 'canonical', (c) => { c.ps = reproved((g) => setWord(g[0], STMT.xA, word(g[0], STMT.xA) + p)); });
run('alias: s^c word + p, consistent transcript', 'canonical', (c) => { c.ps = reproved((g) => setWord(g[0], STMT.sc, word(g[0], STMT.sc) + p)); });
run('alias: n0 + r, consistent transcript', 'canonical', (c) => { c.ps = reproved((g) => leN(rdle(g[0], STMT.n0, 32) + r, 32).copy(g[0], STMT.n0)); }, {owner: 0});
run('nibble 0x10 (out of range), consistent transcript', 'canonical', (c) => { c.ps = reproved((g) => { g[0][STMT.N0 + 20] |= 0x10; }); }, {owner: 0});
// ---- malformed proof points (honest prover, forge mode): curve, twist, subgroup ----
{ const A = FIXTURES.committed.proof.a.toAffine(), C = FIXTURES.committed.proof.c.toAffine();
  const offA = {px: A.x, py: mod(A.y + 1n)}, offC = {px: C.x, py: mod(C.y + 1n)};
  const bad = (P, x, y) => { try { return P.fromAffine({x, y}); } catch { return null; } };
  const pa = bad(G1, offA.px, offA.py); if (pa) run('A off the curve (y + 1), consistent witness', 'points', (c) => { c.ps = proofWith(fxWith({a: pa})); }, {owner: 0});
  const pc = bad(G1, offC.px, offC.py); if (pc) run('C off the curve (y + 1), consistent witness', 'points', (c) => { c.ps = proofWith(fxWith({c: pc})); }, {owner: 0});
  run('A negated (-A), consistent witness', 'points', (c) => { c.ps = proofWith(fxWith({a: FIXTURES.committed.proof.a.negate()})); });
  const T = randomTwistPoint(3); const pb = G2.fromAffine({x: T.x, y: T.y});
  run('B on the twist but not in G2, consistent witness', 'points', (c) => { c.ps = proofWith(fxWith({b: pb})); }, {owner: 3});
  const B = FIXTURES.committed.proof.b.toAffine(); const pb2 = bad(G2, B.x, F2.add(B.y, f2(1n, 0n)));
  if (pb2) run('B off the twist (y + 1), consistent witness', 'points', (c) => { c.ps = proofWith(fxWith({b: pb2})); }, {owner: 0});
  run('a different valid proof\'s B (proof1) with this proof\'s A, C', 'points', (c) => { c.ps = proofWith(fxWith({b: FIXTURES.proof1.proof.b})); });
}
// ---- stapling: inputs from two different valid proofs in one transaction ----
{ const other = txPushes(prove(FIXTURES.proof1), blob);
  for (const k of [1, 2, 3]) run(`staple: inputs ${k}.. from proof1, 0..${k - 1} from committed`, 'staple', (c) => { for (let i = k; i < 4; i++) c.ps[i] = other[i]; }); }
// ---- the walk-input tamper surface (the v3.1 section 10 class, BLS shape) ----
{ const walkCase = (name, mut) => run(name, 'walks', (c) => { mut(c); }); const W = envOf('transfer').walkW;
  walkCase('walkA witness: a sibling byte flipped (the 0-walk root breaks)', (c) => { const w = Buffer.from(W[0]); w[32 + 127 * 32 + 5] ^= 1; c.walkA = w; });
  walkCase('walkB witness: a sibling byte flipped (the midRoot walk breaks)', (c) => { const w = Buffer.from(W[1]); w[100 * 32 + 7] ^= 1; c.walkB = w; });
  walkCase('walkA witness: the pinned midRoot flipped (the emit pin breaks)', (c) => { const w = Buffer.from(W[0]); w[10] ^= 1; c.walkA = w; });
  walkCase('walk witnesses swapped (walkA unlocking at input 5)', (c) => { c.swapWalks = true; });
}
// ---- THE ENVELOPE attack surface (the Me block — the new pins) ----
run('envelope push removed from the float (Me presence)', 'envelope', (c) => { c.floatBare = true; });
run('envelope magic flipped (Me shape)', 'envelope', (c) => { c.floatMut = (b) => { b[3] ^= 1; }; });
run('float redeem tail tampered (Me tail byte-compare)', 'envelope', (c) => { c.floatMut = (b) => { b[b.length - 1] ^= 1; }; });
run('envelope version flipped (Me shape)', 'envelope', (c) => { c.floatMut = (b) => { b[4] ^= 1; }; });   /* the payload: magic[0..4) ‖ ver at [4] */
run('envelope content swapped (the opacity window — ACCEPTED, the tamper dies client-side at trial-decryption)', 'envelope', (c) => { c.floatMut = (b) => { b[100] ^= 0xff; }; }, {expect: 'accept'});

const failed = results.filter((x) => !x.ok), ownerMiss = results.filter((x) => x.ownerRejects === false);
console.log(`${results.length - failed.length}/${results.length} as expected; owner checks: ${results.filter((x) => x.ownerRejects).length} ok, ${ownerMiss.length} missed`);
writeFileSync(reportPath, JSON.stringify({generator: 'pool-redteam-multi6-env.mjs', locking: locking.toString('hex'), results}, null, 1) + '\n');
assert.equal(failed.length, 0, 'unexpected: ' + failed.map((x) => x.name).join('; '));
console.log('POOL-REDTEAM-MULTI6-ENV COMPLETE');
