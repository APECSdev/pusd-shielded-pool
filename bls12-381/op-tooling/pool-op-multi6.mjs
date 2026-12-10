// pool-op-multi6.mjs — build, VM-eval (every input × both modes), broadcast and confirm a
// REAL MULTI-ASSET pool action; advance the state. THE ONE-COMMAND OP RUNNER for the
// fee-from-pool generation under the three-slot ceremony chain's multi6 VK.
//
// The class dispatch (pool-hook-multi6's M0, gated by the 7-positive/21-gate suite):
//   E  transfer-fee     --in i,j --outs v0,v1       pv=0, bchSign=1 — the fee carved from
//                          the float; ONE in-note must be the BCH sentinel (its value
//                          shrinks by exactly bch — the in-proof fee source), the other
//                          carries a token category. out2 = the sentinel note change.
//   DS deposit-SPAWN    --dep N --cat <hex> --user-utxo t:v [--bch sats] [--split a,b]
//                          phantom in-notes (isDeposit=1 — membership off), pv=N of depCat
//                          rides the user's FT input; the FIRST shield of the category
//                          BUILDS out8 = the holdings. --bch (default 0) tops the float and
//                          simultaneously shields a BCH note of the same value (the float is
//                          the BCH notes' backing). The user UTXO must carry EXACTLY pv FT
//                          (the count pin leaves room for at most ONE change output).
//   DE deposit-EXISTING the same + the existing tokH at in@7 — out8 grows by pv.
//   U  unshield         --in i,j --amount N --cat <hex> --payout <addr>
//                          pvSign=1 — out9 = the public payout (depCat, pv FT, 1000 sats);
//                          bch = fee + the payout dust (the float pays both).
//   T  topup            --in i,j --user-utxo t:v [--topup sats]   pv=0, bchSign=0 — the
//                          user's sats grow the float (bch); the BCH note absorbs bch.
//
// PROVE-FIRST, the two-pass fee: pass 1 proves with a fee ESTIMATE and MEASURES the exact
// tx size S; the fee F = S (the BARE 1-sat/B floor). If F differs: the deposit class is
// fee-proof-INDEPENDENT (bch is fixed by --bch; the fee is the tx-level sats remainder of
// the user's input) → rebuild only; every other class re-proves (its proof-bound bch
// changed). The size is fee-independent (fixed-width fields), so ≤ 2 proofs converge; a
// class-leg shape flip (the change output crossing the dust threshold) costs one more pass.
//
// Every input is VM-evaluated against the REAL source outputs in BOTH modes before
// broadcast (the standing rule); the state advances only after the confirmation poll.
//
// Usage (VPS, from the bench dir):
//   BLS_VK_FIXTURES=/root/bls-test/build_multi/our-multi6.fixtures.json node pool-op-multi6.mjs --class deposit …
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync, mkdtempSync } from 'node:fs';
import { createHash, randomBytes } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import tls from 'node:tls';
import { join } from 'node:path';
import {
    binToHex, cashAddressToLockingBytecode, encodeDataPush,
    encodeTransactionBCH, generateSigningSerializationBCH, hash256, hexToBin,
    instantiateSecp256k1, instantiateSha256, SigningSerializationTypeBCH,
} from '@bitauth/libauth';

const LAYOUT = JSON.parse(readFileSync(new URL('./layout.json', import.meta.url), 'utf8'));
process.env.NATIVE_PLACE = JSON.stringify({...LAYOUT.place, blob: [1, 2, 3], blobLens: [4229, 2200]});
const { buildAll, setCovenant } = await import('./script.mjs');
const { prove, txPushes } = await import('./protocol.mjs');
const { fromSnarkjs } = await import('./math.mjs');
const { evalTx, verifyTx, p2sh32, unlockingsFor } = await import('./vm.mjs');
const { covenantHookMulti6, covenantParamsMulti6, carrierOfMulti6, carrierOutputMulti6, actionHashOfMulti6 } = await import('./pool-hook-multi6.mjs');
const { buildWalkScriptsMulti6 } = await import('./walk-scripts-multi6.mjs');
const { hLockPins } = await import('./hlock-multi6.mjs');
const { nullSetWitnessFor } = await import('./smt-nullset.mjs');
const { pushData } = await import('./asm.mjs');
const { poseidonBls, zeroLadder } = await import('../../../../sweep-ws/poseidon-bls12381.mjs');

/* ── args ─────────────────────────────────────────────────────────────── */
const argOf = (n, d) => { const i = process.argv.indexOf(n); return i >= 0 ? process.argv[i + 1] : d; };
const has = (n) => process.argv.includes(n);
const CLASS = argOf('--class', null);
if (!['deposit', 'transfer', 'unshield', 'topup'].includes(CLASS)) throw new Error('--class must be deposit|transfer|unshield|topup');
const NETWORK = argOf('--network', 'chipnet');
const ELECTRUM_HOST = argOf('--electrum', NETWORK === 'mainnet' ? 'bch.soul-dev.com' : 'chipnet.bch.ninja');
const STATE = argOf('--state', '/root/bls-test/bls-pool-multi6-state.json');
const SECRETS = argOf('--secrets', '/root/bls-test/bls-wallet.json');
const NO_BROADCAST = has('--no-broadcast');
const SNARKJS = argOf('--snarkjs', '/root/bls-test/node_modules/snarkjs/build/cli.cjs');
const ZKEY = argOf('--zkey', '/root/bls-test/build_multi/pool-multi6_bls_final.zkey');
const WASM = argOf('--wasm', '/root/bls-test/build_multi/pool-multi6_bls12381_js/pool-multi6_bls12381.wasm');
const WORK = mkdtempSync(join(tmpdir(), 'm6op-'));

const rpc = (method, params) => new Promise((res, rej) => {
    const sock = tls.connect(50002, ELECTRUM_HOST, { timeout: 20000 });
    let buf = '';
    sock.on('secureConnect', () => sock.write(JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) + '\n'));
    sock.on('data', (d) => { buf += d.toString(); const line = buf.split('\n')[0];
        if (line) { try { const o = JSON.parse(line); if (o.error) rej(new Error(JSON.stringify(o.error))); else res(o.result); sock.destroy(); } catch { /* more */ } } });
    sock.on('error', rej);
    sock.on('timeout', () => { sock.destroy(); rej(new Error('electrum timeout: ' + method)); });
});
const sha256b = (b) => createHash('sha256').update(Buffer.from(b)).digest();
const U = (x) => new Uint8Array(x);

/* ── the wallet (the user legs are signed P2PKH — the demo user IS the operator wallet) ── */
const secrets = JSON.parse(readFileSync(SECRETS, 'utf8'));
const privateKey = hexToBin(String(secrets.privateKeyHex).replace(/^0x/, ''));
const PREFIX = NETWORK === 'mainnet' ? 'bitcoincash:' : 'bchtest:';
const address = secrets.addresses?.[NETWORK] ?? secrets.address;
const sha256a = await instantiateSha256();
const secp = await instantiateSecp256k1();
const publicKey = secrets.publicKeyHex ? hexToBin(secrets.publicKeyHex) : secp.derivePublicKeyCompressed(privateKey);
if (typeof publicKey === 'string') throw new Error('pubkey derivation failed: ' + publicKey);
const fundLocking = U(cashAddressToLockingBytecode(address).bytecode);
const txidOf = (transaction) => binToHex(new Uint8Array(hash256(encodeTransactionBCH(transaction), sha256a)).reverse());
const signInput = async (transaction, sourceOutputs, i, covered) => {
    const serialization = generateSigningSerializationBCH(
        { inputIndex: i, sourceOutputs, transaction },
        { coveredBytecode: covered, signingSerializationType: Uint8Array.of(SigningSerializationTypeBCH.allOutputs) },
        sha256a,
    );
    const digest = hash256(serialization, sha256a);
    const signature = secp.signMessageHashSchnorr(privateKey, digest);
    if (typeof signature === 'string') throw new Error('Schnorr signing failed: ' + signature);
    const sigWithType = Uint8Array.from([...signature, SigningSerializationTypeBCH.allOutputs]);
    transaction.inputs[i].unlockingBytecode = Uint8Array.from([...encodeDataPush(sigWithType), ...encodeDataPush(publicKey)]);
};

/* ── the state + the drift guards ─────────────────────────────────────── */
const state = JSON.parse(readFileSync(STATE, 'utf8'));
const CATEGORY = state.category;
const CATEGORY_ONCHAIN = binToHex(hexToBin(CATEGORY).slice().reverse());
const { walkA, walkB } = buildWalkScriptsMulti6(CATEGORY_ONCHAIN);
const WALK_LOCKS = [U(p2sh32(Uint8Array.from(walkA))), U(p2sh32(Uint8Array.from(walkB)))];
const [walkAHash, walkBHash] = WALK_LOCKS.map((l) => sha256b(l));
assert.equal(walkAHash.toString('hex'), state.program.walkAHash, 'walkA locking drifted');
assert.equal(walkBHash.toString('hex'), state.program.walkBHash, 'walkB locking drifted');
const H = hLockPins(p2sh32, CATEGORY_ONCHAIN);
assert.equal(binToHex(H.locking), state.program.hLockingHex, 'H locking drifted');
process.env.POOL_NULLDATA_HASHES = JSON.stringify([walkAHash.toString('hex'), walkBHash.toString('hex')]);
process.env.POOL_TXIN_RANGE = JSON.stringify([7, 10]);
setCovenant(covenantHookMulti6(covenantParamsMulti6({ categoryOnChain: CATEGORY_ONCHAIN }), { walkAHash, walkBHash, hLockHash: H.lockingHash }));
const prog = buildAll();
const RD = Uint8Array.from(prog.R), blob = Uint8Array.from(prog.blob), lock = Uint8Array.from(p2sh32(RD));
assert.equal(sha256b(blob).toString('hex'), state.program.codeSha256, 'program code drifted');
assert.equal(binToHex(lock), state.program.locking, 'program locking drifted');
console.log(`multi6 program verified: ${blob.length}B · class ${CLASS} · state root ${state.pool.root.slice(0, 14)}… (${state.pool.leafCount} leaves, ${state.pool.notes.filter((n) => !n.spent).length} live notes)`);

/* ── the note/tree machinery (the witness generator's math, factored for LIVE pools) ── */
const P = BigInt('0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001');
const TREE_DEPTH = 20;
const Hn = (...xs) => poseidonBls(xs.map(BigInt));
const commit6 = (catHi, catLo, v, o, rho, r) => Hn(catHi, catLo, v, o, rho, r);
const nullifierOf = (nk, rho) => Hn(nk, rho);
const zerosTree = [0n]; for (let d = 1; d <= TREE_DEPTH; d++) zerosTree.push(Hn(zerosTree[d - 1], zerosTree[d - 1]));
const zhLadder = zeroLadder(TREE_DEPTH);
if (zhLadder[TREE_DEPTH] !== zerosTree[TREE_DEPTH]) throw new Error('zero-ladder mismatch vs zeroLadder');
function merklePath(leaves, index) {
    const pe = [], pb = []; let idx = index, cur = new Map(leaves.map((v, i) => [i, v]));
    for (let d = 0; d < TREE_DEPTH; d++) {
        const s = idx % 2 === 0 ? idx + 1 : idx - 1; pe.push(cur.get(s) ?? zerosTree[d]); pb.push(idx % 2);
        const nx = new Map(), ks = new Set([...cur.keys()].map((k) => k >> 1)); ks.add(idx >> 1);
        for (const k of ks) nx.set(k, Hn(cur.get(2 * k) ?? zerosTree[d], cur.get(2 * k + 1) ?? zerosTree[d]));
        cur = nx; idx >>= 1;
    }
    return { pathElements: pe, pathBits: pb, root: cur.get(0) ?? zerosTree[TREE_DEPTH] };
}
const randField = () => BigInt('0x' + randomBytes(32).toString('hex')) % P;
const limbs = (x) => [BigInt(x) >> 128n, BigInt(x) & ((1n << 128n) - 1n)];
const SENTINEL = 0n;
const le32b = (bi) => { const b = Buffer.alloc(32); let x = BigInt(bi); for (let i = 31; i >= 0 && x > 0n; i--) { b[i] = Number(x & 0xffn); x >>= 8n; } return Buffer.from(b).reverse(); };

/* ── the class spec ───────────────────────────────────────────────────── */
const leaves = state.pool.leaves.map(BigInt);
const leafCount = state.pool.leafCount;
assert.equal(leaves.length, leafCount, 'state leafCount != leaves.length');
const noteByLeaf = new Map(state.pool.notes.map((n) => [n.leaf, n]));
const PAYOUT_DUST = 1000n, TOKH_DUST = 1000n;
const spec = { inNotes: [], outNotes: [], pv: 0n, pvSign: 0n, bch: 0n, bchSign: 0n, depCat: null, tokenSlot: null, bchSlot: null, assignOut: null, depositExisting: false, payoutAddress: null, payoutCat: null };
const catOf = (n) => (BigInt(n.catHi) === 0n && BigInt(n.catLo) === 0n ? SENTINEL : (BigInt(n.catHi) << 128n) | BigInt(n.catLo));
const newSecrets = () => ({ rho: randField(), r: randField(), nk: randField(), ownerPub: randField() });

if (CLASS === 'deposit') {
    spec.pv = BigInt(argOf('--dep', null) ?? (() => { throw new Error('--dep <amount> required'); })());
    const catHex = (argOf('--cat', null) ?? (() => { throw new Error('--cat <display hex> required'); })()).replace(/^0x/, '');
    spec.depCat = BigInt('0x' + catHex);
    spec.catKey = catHex;
    spec.bch = BigInt(argOf('--bch', '0') || '0');
    spec.bchSign = 0n;
    spec.tokenSlot = 2; spec.bchSlot = 1;
    spec.depositExisting = !!state.holdings[catHex];
    spec.inNotes = [   /* the phantoms: isDeposit=1 gates membership off, in-values pinned to zero */
        { phantom: true, value: 0n, cat: spec.depCat, ...newSecrets() },
        { phantom: true, value: 0n, cat: SENTINEL, ...newSecrets() },
    ];
    const split = String(argOf('--split', ''));
    const s0 = split ? BigInt(split.split(',')[0]) : spec.pv / 2n;
    if (s0 < 0n || spec.pv - s0 < 0n) throw new Error('--split must be two non-negative parts of --dep');
    spec.outNotes = [
        { value: s0, cat: spec.depCat, ...newSecrets() },
        { value: spec.pv - s0, cat: spec.depCat, ...newSecrets() },
        { value: spec.bch, cat: SENTINEL, ...newSecrets() },
    ];
    spec.assignOut = [2, 2, 1];
} else {
    const ins = String(argOf('--in', '')).split(',').map((x) => parseInt(x, 10));
    if (ins.length !== 2 || ins.some((x) => !Number.isInteger(x))) throw new Error('--in must be two leaf indices');
    const n0 = noteByLeaf.get(ins[0]), n1 = noteByLeaf.get(ins[1]);
    if (!n0 || !n1) throw new Error('in-notes not found in the registry (leaves ' + ins.join(',') + ')');
    if (n0.spent || n1.spent) throw new Error('an in-note is already spent');
    spec.inNotes = [n0, n1].map((n) => ({...n, cat: catOf(n)}));   /* state notes carry catHi/catLo — buildWitness needs the assembled .cat */
    const c0 = catOf(n0), c1 = catOf(n1);
    const sentinelIdx = c0 === SENTINEL ? 0 : c1 === SENTINEL ? 1 : -1;
    if (sentinelIdx < 0) throw new Error(CLASS + ' requires ONE BCH-sentinel in-note (the fee/topup source) — leaves ' + ins.join(','));
    const tokenIdx = 1 - sentinelIdx;
    const tokCat = sentinelIdx === 0 ? c1 : c0;
    spec.bchSlot = sentinelIdx; spec.tokenSlot = tokenIdx;
    spec.depCat = tokCat;
    const sentinelNote = spec.inNotes[sentinelIdx], tokenNote = spec.inNotes[tokenIdx];
    if (CLASS === 'transfer') {
        const outs = String(argOf('--outs', '')).split(',').map((x) => BigInt(x));
        if (outs.length !== 2 || outs.some((x) => x < 0n)) throw new Error('--outs must be two non-negative token values (the token split); out2 = the sentinel note − the fee, auto');
        if (outs[0] + outs[1] > tokenNote.value) throw new Error('the token outs exceed the in-note');
        spec.pv = 0n; spec.pvSign = 0n; spec.bchSign = 1n; spec.bch = 0n;   /* the measured fee, patched per pass */
        spec.outNotes = [
            { value: outs[0], cat: tokCat, ...newSecrets() },
            { value: outs[1], cat: tokCat, ...newSecrets() },
            { value: 0n, cat: SENTINEL, ...newSecrets() },   /* sentinel − fee, patched per pass */
        ];
        spec.assignOut = [tokenIdx, tokenIdx, sentinelIdx];
    } else if (CLASS === 'unshield') {
        spec.pv = BigInt(argOf('--amount', null) ?? (() => { throw new Error('--amount required'); })());
        spec.pvSign = 1n; spec.bchSign = 1n; spec.bch = 0n;   /* = fee + PAYOUT_DUST, patched per pass */
        const tokChange = BigInt(tokenNote.value) - spec.pv;   /* state-note values are JSON strings */
        if (tokChange < 0n) throw new Error('the token in-note (' + tokenNote.value + ') cannot cover the unshield (' + spec.pv + ')');
        spec.outNotes = [
            { value: tokChange, cat: tokCat, ...newSecrets() },
            { value: 0n, cat: SENTINEL, ...newSecrets() },   /* sentinel − bch, patched per pass */
            { value: 0n, cat: tokCat, ...newSecrets() },
        ];
        spec.assignOut = [tokenIdx, sentinelIdx, tokenIdx];
        spec.payoutAddress = argOf('--payout', null) ?? (() => { throw new Error('--payout <cashaddr> required'); })();
        spec.payoutCat = tokCat;
        if (!state.holdings[tokCat.toString(16).padStart(64, '0')]) throw new Error('no holdings for ' + tokCat.toString(16));
    } else {   /* topup */
        spec.pv = 0n; spec.pvSign = 0n; spec.bchSign = 0n;
        spec.bch = argOf('--topup', null) ? BigInt(argOf('--topup')) : null;   /* null = auto per pass */
        spec.outNotes = [
            { value: 0n, cat: SENTINEL, ...newSecrets() },   /* sentinel + bch, patched per pass */
            { value: tokenNote.value, cat: tokCat, ...newSecrets() },
            { value: 0n, cat: SENTINEL, ...newSecrets() },
        ];
        spec.assignOut = [sentinelIdx, tokenIdx, sentinelIdx];
    }
    if (spec.bchSign === 1n && sentinelNote.value <= 0n) throw new Error('the sentinel in-note carries no BCH for the carve');
}

/* ── the user UTXO (deposit/topup) ────────────────────────────────────── */
let userUtxo = null;
if (CLASS === 'deposit' || CLASS === 'topup') {
    const u = String(argOf('--user-utxo', '')).split(':');
    if (u.length !== 2) throw new Error('--user-utxo <txid:vout> required for deposit/topup');
    const lu = await rpc('blockchain.address.listunspent', [address, 'include_tokens']);
    const found = lu.find((x) => x.tx_hash === u[0] && x.tx_pos === parseInt(u[1], 10));
    if (!found) throw new Error('the user UTXO is not at the operator wallet (or already spent): ' + u.join(':'));
    userUtxo = { txid: u[0], vout: parseInt(u[1], 10), sats: BigInt(found.value),
        token: found.token_data ? { category: found.token_data.category, amount: BigInt(found.token_data.amount ?? '0') } : null, locking: fundLocking };
    if (CLASS === 'deposit') {
        if (!userUtxo.token) throw new Error('the deposit user UTXO carries no FT');
        if (userUtxo.token.category !== spec.catKey) throw new Error('the user UTXO category ' + userUtxo.token.category.slice(0, 12) + '… != --cat');
        if (userUtxo.token.amount !== spec.pv) throw new Error('the user UTXO carries ' + userUtxo.token.amount + ' FT — must be EXACTLY --dep (' + spec.pv + '); pre-consolidate (the count pin allows at most one change output)');
    } else if (userUtxo.token) throw new Error('the topup user UTXO must be PLAIN sats');
}

/* ── the witness builder ──────────────────────────────────────────────── */
const fullprove = (inputJson) => {
    const iFile = join(WORK, 'input.json'), pFile = join(WORK, 'proof.json'), pubFile = join(WORK, 'public.json');
    writeFileSync(iFile, JSON.stringify(inputJson));
    execFileSync('node', [SNARKJS, 'groth16', 'fullprove', iFile, WASM, ZKEY, pFile, pubFile], { stdio: 'pipe', timeout: 180000 });
    return { proof: JSON.parse(readFileSync(pFile, 'utf8')), publicSignals: JSON.parse(readFileSync(pubFile, 'utf8')) };
};
const oneHot = (n, x) => Array.from({ length: n }, (_, k) => k === Number(x) ? '1' : '0');
const beN = (bi, n) => { const b = Buffer.alloc(n, 0); let x = BigInt(bi); for (let i = n - 1; i >= 0 && x > 0n; i--) { b[i] = Number(x & 0xffn); x >>= 8n; } return b; };
const actionHashPacked = (nf0, nf1, cm0, cm1, cm2, depCatHi, depCatLo, pvAbs, pvSign, bchAbs, bchSign, newRoot) => {
    const pre = Buffer.concat([beN(nf0, 32), beN(nf1, 32), beN(cm0, 32), beN(cm1, 32), beN(cm2, 32), beN(depCatHi, 16), beN(depCatLo, 16), beN(pvAbs, 8), beN(pvSign, 1), beN(bchAbs, 8), beN(bchSign, 1), beN(newRoot, 32)]);
    if (pre.length !== 242) throw new Error('preimage ' + pre.length);
    const h = sha256b(pre); h[0] &= 0x1f;
    return BigInt('0x' + h.toString('hex'));
};

function buildWitness(fee, userSats) {
    /* the per-pass fee patch (the class-specific bch) */
    if (CLASS === 'transfer') { spec.bch = fee; spec.outNotes[2].value = BigInt(spec.inNotes[spec.bchSlot].value) - fee; }
    if (CLASS === 'unshield') { spec.bch = fee + PAYOUT_DUST; spec.outNotes[1].value = BigInt(spec.inNotes[spec.bchSlot].value) - spec.bch; }
    if (CLASS === 'topup') {
        if (spec.bch === null) spec.bch = userSats - fee - TOKH_DUST;
        spec.outNotes[0].value = BigInt(spec.inNotes[spec.bchSlot].value) + spec.bch;
    }
    if (CLASS === 'deposit') { /* bch fixed by --bch; the fee is the user-leg remainder */ }

    const inCm = spec.inNotes.map((n) => commit6(...limbs(n.cat), BigInt(n.value), BigInt(n.ownerPub), BigInt(n.rho), BigInt(n.r)));
    const outCm = spec.outNotes.map((n) => commit6(...limbs(n.cat), BigInt(n.value), BigInt(n.ownerPub), BigInt(n.rho), BigInt(n.r)));
    const nf0v = nullifierOf(BigInt(spec.inNotes[0].nk), BigInt(spec.inNotes[0].rho));
    const nf1v = nullifierOf(BigInt(spec.inNotes[1].nk), BigInt(spec.inNotes[1].rho));
    const inPathElements = [], inPathBits = [];
    for (let j = 0; j < 2; j++) {
        if (spec.inNotes[j].phantom) { inPathElements.push(Array(TREE_DEPTH).fill('0')); inPathBits.push(Array(TREE_DEPTH).fill('0')); }
        else { const p = merklePath(leaves, spec.inNotes[j].leaf); inPathElements.push(p.pathElements.map(String)); inPathBits.push(p.pathBits.map(String)); }
    }
    const appendSibs = [];
    let tree = [...leaves];
    for (let k = 0; k < 3; k++) {
        const slot = leafCount + k;
        const p = merklePath(tree, slot);
        for (let d = 0; d < TREE_DEPTH; d++) {
            const bit = (slot >> d) & 1, isZh = p.pathElements[d] === zerosTree[d];
            if (bit === 0 && !isZh) throw new Error(`append ${slot} L${d}: bit=0 sibling!=zh (sparse tree?)`);
            if (bit === 1 && isZh) throw new Error(`append ${slot} L${d}: bit=1 sibling==zh`);
        }
        appendSibs.push(p.pathElements.map(String));
        tree.push(outCm[k]);
    }
    const newRoot = merklePath([...leaves, ...outCm], 0).root;
    const rootNow = leafCount === 0 ? zerosTree[TREE_DEPTH] : merklePath(leaves, 0).root;
    if (rootNow.toString() !== state.pool.root) throw new Error('the state root does not match the recomputed live root — state drift');

    const [depHi, depLo] = limbs(spec.depCat);
    const ah = actionHashPacked(nf0v, nf1v, outCm[0], outCm[1], outCm[2], depHi, depLo, spec.pv, spec.pvSign, spec.bch, spec.bchSign, newRoot);
    const ns = nullSetWitnessFor(state.nullSet, nf0v, nf1v);
    const input = {
        merkleRoot: rootNow.toString(), actionHash: ah.toString(),
        nf: [nf0v.toString(), nf1v.toString()], cm: outCm.map(String),
        publicValueAbs: spec.pv.toString(), publicValueSign: spec.pvSign.toString(),
        depCatHi: depHi.toString(), depCatLo: depLo.toString(),
        bchAbs: spec.bch.toString(), bchSign: spec.bchSign.toString(),
        newMerkleRoot: newRoot.toString(),
        inCatHi: spec.inNotes.map((n) => limbs(n.cat)[0].toString()), inCatLo: spec.inNotes.map((n) => limbs(n.cat)[1].toString()),
        inValue: spec.inNotes.map((n) => String(n.value)), inOwnerPub: spec.inNotes.map((n) => String(n.ownerPub)),
        inRho: spec.inNotes.map((n) => String(n.rho)), inR: spec.inNotes.map((n) => String(n.r)),
        nk: [String(spec.inNotes[0].nk), String(spec.inNotes[1].nk)],
        inPathElements, inPathBits,
        outCatHi: spec.outNotes.map((n) => limbs(n.cat)[0].toString()), outCatLo: spec.outNotes.map((n) => limbs(n.cat)[1].toString()),
        outValue: spec.outNotes.map((n) => String(n.value)), outOwnerPub: spec.outNotes.map((n) => String(n.ownerPub)),
        outRho: spec.outNotes.map((n) => String(n.rho)), outR: spec.outNotes.map((n) => String(n.r)),
        isDeposit: CLASS === 'deposit' ? '1' : '0', appendIndex: String(leafCount),
        appendSiblings: appendSibs,
        assignOut: spec.assignOut.map((x) => oneHot(3, x)),
        tokenSlot: oneHot(3, spec.tokenSlot), bchSlot: oneHot(3, spec.bchSlot),
    };
    /* the JS conservation pre-check (the generator's own gate) */
    const slotCat = (k) => k < 2 ? limbs(spec.inNotes[k].cat) : [depHi, depLo];
    const pvIn = spec.pv * (1n - spec.pvSign), pvOut = spec.pv * spec.pvSign;
    const bchIn = spec.bch * (1n - spec.bchSign), bchOut = spec.bch * spec.bchSign;
    for (let k = 0; k < 3; k++) {
        let supply = (k < 2 ? BigInt(spec.inNotes[k].value) : 0n) + (spec.tokenSlot === k ? pvIn : 0n) + (spec.bchSlot === k ? bchIn : 0n);
        let demand = 0n;
        for (let j = 0; j < 3; j++) if (spec.assignOut[j] === k) demand += BigInt(spec.outNotes[j].value);
        demand += (spec.tokenSlot === k ? pvOut : 0n) + (spec.bchSlot === k ? bchOut : 0n);
        if (supply !== demand) throw new Error(`slot ${k} conservation ${supply} != ${demand}`);
        if (spec.bchAbs !== 0n && spec.bchSlot === k) { const [h, l] = slotCat(k); if (h !== 0n || l !== 0n) throw new Error(`bchSlot ${k} category != SENTINEL`); }
    }
    return { input, ns, outCm, newRoot, nf0v, nf1v, ah };
}

/* ── the envelope builder ─────────────────────────────────────────────── */
const wrapO = (o) => ({...o, lockingBytecode: U(o.lockingBytecode), ...(o.token ? {token: {category: U(o.token.category), amount: o.token.amount, ...(o.token.nft ? {nft: {capability: o.token.nft.capability, commitment: U(o.token.nft.commitment)}} : {})}} : {})});
const le32 = (v) => { const b = Buffer.alloc(32); let x = BigInt(v); for (let i = 0; i < 32; i++) { b[i] = Number(x & 0xffn); x >>= 8n; } return b; };

function buildTx(wit, fx, fee) {
    const sc = {nf0: wit.nf0v, nf1: wit.nf1v, cm0: wit.outCm[0], cm1: wit.outCm[1], cm2: wit.outCm[2],
        depCatHi: limbs(spec.depCat)[0], depCatLo: limbs(spec.depCat)[1],
        pv: spec.pv, pvSign: spec.pvSign, bch: spec.bch, bchSign: spec.bchSign, newRoot: wit.newRoot};
    assert.equal(actionHashOfMulti6(sc).toString(), fx.inputs[1].toString(), 'actionHash mismatch (proof vs spec)');
    const carr = carrierOfMulti6(sc);
    const stateCommit = Buffer.concat([le32(BigInt(fx.inputs[0])), wit.ns.nullSetRootBefore]);
    assert.equal(stateCommit.toString('hex'), state.pool.commitmentHex, 'the state commitment mismatch — the op was proven against a different state');
    const newCommit = Buffer.concat([le32(wit.newRoot), wit.ns.finalNullRoot]);

    const w = prove(fx);
    const pushes = txPushes(w, blob);
    const programUnl = unlockingsFor(pushes, RD).map((u) => U(u));
    const walkW = [
        U([...pushData(wit.ns.midRoot), ...pushData(Buffer.concat(wit.ns.sibsA)), ...pushData(Uint8Array.from(walkA))]),
        U([...pushData(Buffer.concat(wit.ns.sibsB)), ...pushData(Uint8Array.from(walkB))]),
    ];
    const fIn = BigInt(state.outpoints.float.sats);
    const fOut = fIn + spec.bch - 2n * spec.bch * spec.bchSign;
    if (fOut < 600n) throw new Error(`the float would go to ${fOut} sats (dust) — top up first`);

    const cat = U(Buffer.from(CATEGORY, 'hex'));
    const sources = [
        {lockingBytecode: lock, valueSatoshis: BigInt(state.outpoints.dust[0].sats)},
        {lockingBytecode: lock, valueSatoshis: BigInt(state.outpoints.dust[1].sats)},
        {lockingBytecode: lock, valueSatoshis: BigInt(state.outpoints.dust[2].sats)},
        {lockingBytecode: lock, valueSatoshis: BigInt(state.outpoints.state.sats), token: {category: cat, amount: 0n, nft: {capability: 'mutable', commitment: U(Buffer.from(state.pool.commitmentHex, 'hex'))}}},
        {lockingBytecode: WALK_LOCKS[0], valueSatoshis: BigInt(state.outpoints.walks[0].sats)},
        {lockingBytecode: WALK_LOCKS[1], valueSatoshis: BigInt(state.outpoints.walks[1].sats)},
        {lockingBytecode: U(H.locking), valueSatoshis: fIn},
    ];
    const inputs = [...programUnl, ...walkW, U(H.unlocking)];
    const outputs = [
        {lockingBytecode: U(carrierOutputMulti6(carr)), valueSatoshis: 0n},
        {lockingBytecode: lock, valueSatoshis: 1000n, token: {category: cat, amount: 0n, nft: {capability: 'mutable', commitment: U(newCommit)}}},
        {lockingBytecode: lock, valueSatoshis: 1000n}, {lockingBytecode: lock, valueSatoshis: 1000n}, {lockingBytecode: lock, valueSatoshis: 1000n},
        {lockingBytecode: WALK_LOCKS[0], valueSatoshis: 1000n},
        {lockingBytecode: WALK_LOCKS[1], valueSatoshis: 1000n},
        {lockingBytecode: U(H.locking), valueSatoshis: fOut},
    ];

    if (CLASS === 'deposit') {
        const S = userUtxo.sats;
        /* F1 (the Nito review 2026-12-12, confirmed on chain): the DE spends the tokH input
           whose own dust already funds tokH' — subtracting TOKH_DUST from the USER leg
           double-funds it and the extra 1,000 became miner fee (the live DE burned 61,000
           against the model's 60,000). The SPAWN keeps the subtraction: there the user leg
           genuinely funds the newborn tokH'. */
        const tokHDustFromUser = spec.depositExisting ? 0n : TOKH_DUST;
        const change = S - tokHDustFromUser - spec.bch - fee;
        if (change < 0n) throw new Error(`the user UTXO (${S} sats) cannot cover the tokH dust + bch + fee (${tokHDustFromUser} + ${spec.bch} + ${fee})`);
        const depCatBytes = U(Buffer.from(spec.catKey, 'hex'));
        if (spec.depositExisting) {
            /* the DE pins tokH@7 / user@8 (the acceptance suite's gate 6 rejects the reverse) */
            const hold = state.holdings[spec.catKey];
            if (BigInt(hold.sats) !== TOKH_DUST) throw new Error(`the DE routes the tokH input's own ${TOKH_DUST}-sat dust to tokH' — the holdings UTXO holds ${hold.sats} sats; refuse rather than mis-route`);
            sources.push({lockingBytecode: U(H.locking), valueSatoshis: BigInt(hold.sats), token: {category: depCatBytes, amount: BigInt(hold.ftAmount)}});
            inputs.push(U(H.unlocking));
            sources.push({lockingBytecode: U(userUtxo.locking), valueSatoshis: S, token: {category: depCatBytes, amount: spec.pv}});
            inputs.push(new Uint8Array(0));
            outputs.push({lockingBytecode: U(H.locking), valueSatoshis: TOKH_DUST, token: {category: depCatBytes, amount: BigInt(hold.ftAmount) + spec.pv}});
        } else {
            sources.push({lockingBytecode: U(userUtxo.locking), valueSatoshis: S, token: {category: depCatBytes, amount: spec.pv}});
            inputs.push(new Uint8Array(0));   /* the signed user input, in@7 */
            outputs.push({lockingBytecode: U(H.locking), valueSatoshis: TOKH_DUST, token: {category: depCatBytes, amount: spec.pv}});
        }
        if (change >= 1000n) outputs.push({lockingBytecode: U(userUtxo.locking), valueSatoshis: change});
        else if (change > 0n) throw new Error(`the sats change ${change} is sub-dust — fund the user UTXO to exactly ${TOKH_DUST + spec.bch + fee} sats`);
    } else if (CLASS === 'unshield') {
        const key = spec.payoutCat.toString(16).padStart(64, '0');
        const hold = state.holdings[key];
        const holdCatBytes = U(Buffer.from(key, 'hex'));
        sources.push({lockingBytecode: U(H.locking), valueSatoshis: BigInt(hold.sats), token: {category: holdCatBytes, amount: BigInt(hold.ftAmount)}});
        inputs.push(U(H.unlocking));
        outputs.push({lockingBytecode: U(H.locking), valueSatoshis: TOKH_DUST, token: {category: holdCatBytes, amount: BigInt(hold.ftAmount) - spec.pv}});
        outputs.push({lockingBytecode: U(cashAddressToLockingBytecode(spec.payoutAddress).bytecode), valueSatoshis: PAYOUT_DUST, token: {category: holdCatBytes, amount: spec.pv}});
    } else if (CLASS === 'topup') {
        const S = userUtxo.sats;
        const change = S - spec.bch - fee;
        if (change < 0n) throw new Error(`the user UTXO (${S}) cannot cover the topup ${spec.bch} + fee ${fee}`);
        sources.push({lockingBytecode: U(userUtxo.locking), valueSatoshis: S});
        inputs.push(new Uint8Array(0));   /* the signed user input, in@7 */
        if (change >= 1000n) outputs.push({lockingBytecode: U(userUtxo.locking), valueSatoshis: change});
        else if (change > 0n) throw new Error(`the sats change ${change} is sub-dust — fund the UTXO to exactly ${spec.bch + fee}`);
    }

    const ctx = {sourceOutputs: sources.map(wrapO),
        transaction: {version: 2, locktime: 0, inputs: inputs.map((u, n) => ({outpointIndex: n, outpointTransactionHash: new Uint8Array(32), sequenceNumber: 0, unlockingBytecode: U(u)})), outputs: outputs.map(wrapO)}};
    /* the F1 guard, made structural: the model fee MUST equal the tx-level sats burn on
       EVERY class — the live DE's 1,000-sat tokH-dust double-fund slipped through exactly
       this gap (burn 61,000 vs the model fee 60,000; the Nito review caught it on chain). */
    const burn = sources.reduce((a, s) => a + s.valueSatoshis, 0n) - outputs.reduce((a, o) => a + o.valueSatoshis, 0n);
    return {ctx, newCommit, fOut, burn};
}

/* ── the two-pass fee flow ────────────────────────────────────────────── */
/* FEE_PAD: the unsigned estimate carries an EMPTY placeholder for the signed user
   input — the real unlocking adds exactly sig(64+1) + push(1) + pubkey(33) + push(1)
   = 100 B, so a fee converged to the bare estimate sits UNDER the 1 sat/B relay floor
   and the broadcast dies 'min relay fee not met (code 66)' (measured live on the first
   DS deposit attempt: fee 55,517 vs the 55,617-B signed tx). The transfer/unshield
   classes carry NO signed input — their estimate is the true size (pad 0). */
const FEE_PAD = (CLASS === 'deposit' || CLASS === 'topup') ? 100n : 0n;
const FEE_EST = 60000n;
const userSats = userUtxo ? userUtxo.sats : 0n;
let fee = FEE_EST, wit = null, fx = null, built = null;
for (let pass = 1; pass <= 4; pass++) {
    wit = buildWitness(fee, userSats);
    if (!fx || CLASS !== 'deposit') {   /* the deposit's proof is fee-independent (bch fixed) */
        const pr = fullprove(wit.input);
        fx = fromSnarkjs({inputs: pr.publicSignals, proof: pr.proof});
        if (BigInt(pr.publicSignals[0]).toString() !== state.pool.root) throw new Error('proof n0 != the state root');
    }
    built = buildTx(wit, fx, fee);
    const size = BigInt(encodeTransactionBCH(built.ctx.transaction).length);
    console.log(`pass ${pass}: size ${size}B · fee covers ${fee} ≥ size+pad ${size + FEE_PAD} · bch ${spec.bch}`);
    /* CONVERGENCE = COVERAGE, not equality: the carve classes (transfer/unshield) RE-PROVE per
       fee change and the fresh proof's minimal pushes jitter the size by ±~700 B — a size===fee
       target oscillates forever (measured live: 55,217 → 55,889 → 55,457, pass-3 throw). The
       proof-independent classes (deposit/topup) have stable sizes and converge exactly. */
    if (size + FEE_PAD <= fee) break;
    fee = size + FEE_PAD;
    if (pass === 4) throw new Error('the fee did not converge in 4 passes');
}
const ctx = built.ctx;
assert.equal(built.burn, fee, `the tx-level burn ${built.burn} != the model fee ${fee} — the F1 class (the Nito review 2026-12-12)`);

/* ── the real outpoints + signing + the VM eval ────────────────────────── */
const outpoint = (o) => ({outpointTransactionHash: U(hexToBin(o.txid)), outpointIndex: o.vout, sequenceNumber: 0});
const txInputs = [
    outpoint(state.outpoints.dust[0]), outpoint(state.outpoints.dust[1]), outpoint(state.outpoints.dust[2]),
    outpoint(state.outpoints.state), outpoint(state.outpoints.walks[0]), outpoint(state.outpoints.walks[1]), outpoint(state.outpoints.float),
];
if (CLASS === 'deposit') {   /* THE WIRING MUST MIRROR THE BUILT ENVELOPE: DE pins tokH@7 / user@8 (the
    acceptance gate rejects the reverse). The first live DE broadcast wired them swapped — the
    local VM passed (it never sees outpoints) and the node rejected at the H-covenant's
    OP_EQUALVERIFY (code 16): the self-consistent-state trap, the recorded landmine class. */
    if (spec.depositExisting) { txInputs.push(outpoint(state.holdings[spec.catKey])); txInputs.push(outpoint(userUtxo)); }
    else txInputs.push(outpoint(userUtxo));
}
if (CLASS === 'unshield') { txInputs.push(outpoint(state.holdings[spec.payoutCat.toString(16).padStart(64, '0')])); }
if (CLASS === 'topup') txInputs.push(outpoint(userUtxo));
assert.equal(txInputs.length, ctx.transaction.inputs.length, 'input count mismatch');
const tx = {...ctx.transaction, inputs: ctx.transaction.inputs.map((i, n) => ({...i, ...txInputs[n]}))};
const ctxReal = {sourceOutputs: ctx.sourceOutputs, transaction: tx};

for (let n = 7; n < tx.inputs.length; n++) {
    if (ctx.transaction.inputs[n].unlockingBytecode.length === 0) {
        await signInput(tx, ctxReal.sourceOutputs, n, U(ctxReal.sourceOutputs[n].lockingBytecode));
    }
}

for (const mode of ['consensus', 'standard']) {
    const rs = evalTx(ctxReal, mode);
    for (const r of rs) if (!r.ok) throw new Error(`${mode} input eval FAILED: op ${r.op} of budget ${r.budget}`);
    const v = verifyTx(ctxReal, mode);
    if (v !== true) throw new Error(mode + ' verifyTx: ' + String(v));
    console.log(`${mode}: all ${rs.length} inputs ok · verifyTx VALID`);
}
const txHex = binToHex(encodeTransactionBCH(tx));
const txSizeFinal = txHex.length / 2;
assert.ok(BigInt(txSizeFinal) <= fee + 400n, `the fee ${fee} < the final signed size ${txSizeFinal} — the signature changed the size beyond the estimate buffer`);
const txid = txidOf(tx);
console.log(`\n${CLASS} action: ${txid} · ${txSizeFinal}B · fee ${fee} sats (${(Number(fee) / txSizeFinal).toFixed(3)} sat/B) · ${tx.inputs.length} in / ${tx.outputs.length} out`);
console.log(`  state: root ${state.pool.root.slice(0, 14)}… → ${wit.newRoot.toString().slice(0, 14)}… · float ${state.outpoints.float.sats} → ${built.fOut} sats · leaves ${leafCount} → ${leafCount + 3}`);

if (NO_BROADCAST) { console.log('\n--no-broadcast — the state is NOT advanced.'); process.exit(0); }

console.log('broadcasting…');
console.log('RESULT: ' + await rpc('blockchain.transaction.broadcast', [txHex]));
console.log('polling for confirmation (up to ~30 min)…');
let confirmed = null;
for (let t = 0; t < 90 && !confirmed; t++) {
    await new Promise((r) => setTimeout(r, 20000));
    try { confirmed = await rpc('blockchain.transaction.get_merkle', [txid]); } catch { /* not yet */ }
}
if (!confirmed) throw new Error('NOT CONFIRMED after 90 polls — check the explorer; the state was NOT advanced');
console.log('CONFIRMED (merkle ' + (Array.isArray(confirmed) ? confirmed.length + ' branch hashes' : 'ok') + ')');

/* ── the state advance ────────────────────────────────────────────────── */
const newState = JSON.parse(JSON.stringify(state));
newState.outpoints = {
    state: {txid, vout: 1, sats: 1000},
    dust: [2, 3, 4].map((v) => ({txid, vout: v, sats: 1000})),
    walks: [5, 6].map((v) => ({txid, vout: v, sats: 1000})),
    float: {txid, vout: 7, sats: Number(built.fOut)},
};
newState.pool.leafCount = leafCount + 3;
newState.pool.leaves = [...state.pool.leaves, ...wit.outCm.map(String)];
for (const n of spec.inNotes) if (!n.phantom) { newState.pool.notes.find((x) => x.leaf === n.leaf).spent = true; }
spec.outNotes.forEach((n, j) => {
    newState.pool.notes.push({leaf: leafCount + j, cm: wit.outCm[j].toString(), value: String(n.value), catHi: String(limbs(n.cat)[0]), catLo: String(limbs(n.cat)[1]), ownerPub: String(n.ownerPub), rho: String(n.rho), r: String(n.r), nk: String(n.nk), spent: false});
});
newState.nullSet = [...state.nullSet, le32b(wit.nf0v).toString('hex'), le32b(wit.nf1v).toString('hex')];
newState.pool.root = wit.newRoot.toString();
newState.pool.rootLEHex = le32(wit.newRoot).toString('hex');
newState.pool.commitmentHex = built.newCommit.toString('hex');
if (CLASS === 'deposit') {
    if (spec.depositExisting) newState.holdings[spec.catKey] = {txid, vout: 8, ftAmount: String(BigInt(state.holdings[spec.catKey].ftAmount) + spec.pv), sats: Number(TOKH_DUST)};
    else newState.holdings[spec.catKey] = {txid, vout: 8, ftAmount: String(spec.pv), sats: Number(TOKH_DUST)};
}
if (CLASS === 'unshield') {
    const key = spec.payoutCat.toString(16).padStart(64, '0');
    const rem = BigInt(state.holdings[key].ftAmount) - spec.pv;
    if (rem > 0n) newState.holdings[key] = {txid, vout: 8, ftAmount: String(rem), sats: Number(TOKH_DUST)};
    else delete newState.holdings[key];
}
newState.lastAction = {class: CLASS, txid, fee: fee.toString(), size: txSizeFinal, bch: spec.bch.toString(), at: new Date().toISOString()};
writeFileSync(STATE, JSON.stringify(newState, null, 2) + '\n');
console.log('the state advanced: ' + STATE);
process.exit(0);
