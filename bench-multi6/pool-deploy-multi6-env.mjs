// pool-deploy-multi6-env.mjs — DEPLOY the ENVELOPE-REVISION MULTI-ASSET pool (design v2:
// the float-scriptSig carrier — MULTI6-ENVELOPE-CARRIER-DESIGN.md §3) on chipnet or mainnet.
// The port of pool-deploy-multi6.mjs (which stays the deployed-generation oracle): the
// SAME three-tx shape; the ONLY deltas are the env H-locking (the 6-B self-selector
// prefix) + the envelope-revised hooked program (the M-env block) + the env state file.
//
// The multi6 deployment shape (MULTI6-COVENANT-PORT-DESIGN.md §7): NO guard, NO vending,
// NO tagbatch, NO refill — the pool is born in THREE txs:
//   1. anchor   — a 0-value OP_RETURN tx; its txid = THE POOL CATEGORY (the state NFT's
//                category; the multi6 pool carries NO FT supply of its own);
//   2. mint     — the category genesis: ONE minting NFT (no FT) to the funding wallet;
//   3. deploy   — spends the minting NFT + the wallet's sats and creates THE ENTIRE initial
//                UTXO set: the mutable state NFT (commitment = LE32(zh_bls[20]) ‖ the
//                SHA256 SMT empty root) at the program locking, the three program-dust
//                UTXOs, the walkA/walkB dust (P2SH32-wrapped), and the H-locked BCH float
//                (the pool's BCH backing — sized for the rehearsal fee carves). The
//                minting capability DIES in the minting→mutable conversion: the category
//                can never mint again (no blanks is consensus-structural, not a covenant).
// No token holdings exist at genesis — every category spawns on its first deposit.
//
// Usage (VPS, from the bench dir):
//   BLS_VK_FIXTURES=/root/bls-test/build_multi/our-multi6.fixtures.json node pool-deploy-multi6-env.mjs --dry
//   BLS_VK_FIXTURES=… node pool-deploy-multi6-env.mjs --network chipnet --float 300000
// Writes bls-pool-multi6-env-state.json + pool-build-multi6-env-<category>.json
// (the client generator's input — apps/web/scripts/gen-multi6-env-program.mjs).
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import tls from 'node:tls';
import {
    binToHex, cashAddressToLockingBytecode, decodeTransaction, encodeDataPush,
    encodeTransactionBCH, generateSigningSerializationBCH, hash256, hexToBin,
    instantiateSecp256k1, instantiateSha256, SigningSerializationTypeBCH,
} from '@bitauth/libauth';

const LAYOUT = JSON.parse(readFileSync(new URL('./layout.json', import.meta.url), 'utf8'));
process.env.NATIVE_PLACE = JSON.stringify({...LAYOUT.place, blob: [1, 2, 3], blobLens: [4229, 2200]});
const { buildAll, setCovenant } = await import('./script.mjs');
const { covenantParamsMulti6 } = await import('./pool-hook-multi6.mjs');
const { covenantHookMulti6Env } = await import('./pool-hook-multi6-env.mjs');
const { buildWalkScriptsMulti6 } = await import('./walk-scripts-multi6.mjs');
const { hLockPinsEnv, envPayload, envPinsFor, dummyPackets } = await import('./envelope-multi6.mjs');
const { p2sh32 } = await import('./vm.mjs');
const { poseidonBls, zeroLadder } = await import('../../../../sweep-ws/poseidon-bls12381.mjs');

const DRY = process.argv.includes('--dry');
const argOf = (n, d) => { const i = process.argv.indexOf(n); return i >= 0 ? process.argv[i + 1] : d; };
const NETWORK = argOf('--network', 'chipnet');
if (NETWORK !== 'mainnet' && NETWORK !== 'chipnet') throw new Error('--network must be mainnet|chipnet');
const ELECTRUM_HOST = argOf('--electrum', NETWORK === 'mainnet' ? 'bch.soul-dev.com' : 'chipnet.bch.ninja');
const PREFIX = NETWORK === 'mainnet' ? 'bitcoincash:' : 'bchtest:';
const SECRETS = argOf('--secrets', '/root/bls-test/bls-wallet.json');
const STATE_OUT = argOf('--state-out', '/root/bls-test/bls-pool-multi6-env-state.json');
const RECORD_OUT = argOf('--record-out', '');   /* the client generator's build record */
const FLOAT = BigInt(argOf('--float', '300000'));
const STATE_SATS = 1000n, DUST = 1000n;

/* ---- electrum ---- */
const rpc = (method, params) => new Promise((res, rej) => {
    const sock = tls.connect(50002, ELECTRUM_HOST, { timeout: 15000 });
    let buf = '';
    sock.on('secureConnect', () => sock.write(JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) + '\n'));
    sock.on('data', (d) => { buf += d.toString(); const line = buf.split('\n')[0];
        if (line) { try { const o = JSON.parse(line); if (o.error) rej(new Error(JSON.stringify(o.error))); else res(o.result); sock.destroy(); } catch { /* more */ } } });
    sock.on('error', rej);
    sock.on('timeout', () => { sock.destroy(); rej(new Error('electrum timeout: ' + method)); });
});

/* ---- wallet + signing ---- */
const secrets = JSON.parse(readFileSync(SECRETS, 'utf8'));
const privateKey = hexToBin(String(secrets.privateKeyHex).replace(/^0x/, ''));
const address = secrets.addresses?.[NETWORK] ?? secrets.address;
if (!address.startsWith(PREFIX)) throw new Error(`expected a ${NETWORK} address, got ` + address);
const sha256a = await instantiateSha256();
const secp = await instantiateSecp256k1();
const publicKey = secrets.publicKeyHex ? hexToBin(secrets.publicKeyHex) : secp.derivePublicKeyCompressed(privateKey);
if (typeof publicKey === 'string') throw new Error('pubkey derivation failed: ' + publicKey);
const fundLocking = cashAddressToLockingBytecode(address).bytecode;
const txidOf = (transaction) => binToHex(new Uint8Array(hash256(encodeTransactionBCH(transaction), sha256a)).reverse());
const signInputs = async (transaction, sourceOutputs) => {
    for (let i = 0; i < transaction.inputs.length; i += 1) {
        const serialization = generateSigningSerializationBCH(
            { inputIndex: i, sourceOutputs, transaction },
            { coveredBytecode: fundLocking, signingSerializationType: Uint8Array.of(SigningSerializationTypeBCH.allOutputs) },
            sha256a,
        );
        const digest = hash256(serialization, sha256a);
        const signature = secp.signMessageHashSchnorr(privateKey, digest);
        if (typeof signature === 'string') throw new Error('Schnorr signing failed: ' + signature);
        const sigWithType = Uint8Array.from([...signature, SigningSerializationTypeBCH.allOutputs]);
        transaction.inputs[i].unlockingBytecode = Uint8Array.from([...encodeDataPush(sigWithType), ...encodeDataPush(publicKey)]);
    }
};
const P2PKH_SIGNED = 100;
const probeFee = (transaction) => BigInt(encodeTransactionBCH({ ...transaction, inputs: transaction.inputs.map((i) => ({ ...i, unlockingBytecode: new Uint8Array(P2PKH_SIGNED) })) }).length) * 2n;

/* ---- the genesis commitment: LE32(zh_bls[20]) ‖ the SHA256 SMT empty root ---- */
const zeros = zeroLadder(20);
const ZH20_PINNED = 4114431861717178184197895769374077586304410975344107986503971619477680900247n;
if (zeros[20] !== ZH20_PINNED) throw new Error(`BLS zero-ladder mismatch at zh[20]: ${zeros[20]} != ${ZH20_PINNED}`);
const be32 = (v) => { const b = Buffer.alloc(32); let x = BigInt(v); for (let i = 31; i >= 0 && x > 0n; i--) { b[i] = Number(x & 0xffn); x >>= 8n; } return b; };
const ZH20 = zeros[20];
const LE32_ZH20 = Buffer.from(be32(ZH20)).reverse();
const NULL_D = 254;
const szh = [Buffer.alloc(32)]; for (let i = 1; i <= NULL_D; i++) szh.push(createHash('sha256').update(Buffer.concat([szh[i - 1], szh[i - 1]])).digest());
const EMPTY_NULL_ROOT = szh[NULL_D];
const GENESIS_COMMITMENT = Buffer.concat([LE32_ZH20, EMPTY_NULL_ROOT]);

/* ---- funding ---- */
const utxos = await rpc('blockchain.address.listunspent', [address, 'include_tokens']);
const plain = utxos.filter((u) => !u.token_data).sort((a, b) => b.value - a.value);
const picked = [];
let sum = 0n;
for (const u of plain) { if (sum >= FLOAT + 20_000n || picked.length >= 20) break; picked.push(u); sum += BigInt(u.value); }
if (sum < FLOAT + 10_000n) throw new Error(`funding wallet has only ${sum} plain sats in ${picked.length} UTXOs — need >= float(${FLOAT}) + 10k for the deploy + the first ops`);
console.log(`funding: ${picked.length} plain UTXOs, ${sum} sats (wallet ${address})`);

/* ---- tx 1: the CATEGORY ANCHOR ---- */
const anchor = {
    version: 2,
    inputs: picked.map((u) => ({ outpointTransactionHash: hexToBin(u.tx_hash), outpointIndex: u.tx_pos, sequenceNumber: 0xffffffff, unlockingBytecode: new Uint8Array(0) })),
    outputs: [
        { lockingBytecode: fundLocking, valueSatoshis: 0n },
        { lockingBytecode: fundLocking, valueSatoshis: 1000n },
    ],
    locktime: 0,
};
anchor.outputs[0].valueSatoshis = sum - 1000n - probeFee(anchor);
await signInputs(anchor, picked.map((u) => ({ lockingBytecode: fundLocking, valueSatoshis: BigInt(u.value) })));
const anchorHex = binToHex(encodeTransactionBCH(anchor));
const anchorTxid = txidOf(anchor);
const CATEGORY = anchorTxid;
const CAT_BYTES = hexToBin(CATEGORY);
console.log('anchor tx:  ' + anchorTxid + '  → THE POOL CATEGORY (state NFT only — no FT supply)');

/* ---- rebuild the HOOKED MULTI6 program with the REAL category ---- */
const CATEGORY_ONCHAIN = binToHex(hexToBin(CATEGORY).slice().reverse());
const { walkA, walkB } = buildWalkScriptsMulti6(CATEGORY_ONCHAIN);
const WALK_LOCKS = [p2sh32(Uint8Array.from(walkA)), p2sh32(Uint8Array.from(walkB))];
const [walkAHash, walkBHash] = WALK_LOCKS.map((l) => createHash('sha256').update(Buffer.from(l)).digest());
const H = hLockPinsEnv(p2sh32, CATEGORY_ONCHAIN);
const envPins = envPinsFor(envPayload(dummyPackets(0xB0)), H);
process.env.POOL_NULLDATA_HASHES = JSON.stringify([walkAHash.toString('hex'), walkBHash.toString('hex')]);
process.env.POOL_TXIN_RANGE = JSON.stringify([7, 10]);
setCovenant(covenantHookMulti6Env(covenantParamsMulti6({ categoryOnChain: CATEGORY_ONCHAIN }), { walkAHash, walkBHash, hLockHash: H.lockingHash, ...envPins }));
const prog = buildAll();
const programLocking = p2sh32(prog.R);
const programLockingHex = binToHex(programLocking);
console.log('multi6 program: ' + prog.blob.length + 'B sha256 ' + createHash('sha256').update(prog.blob).digest('hex').slice(0, 16) + '… · R ' + prog.R.length + 'B');
console.log('  walks: walkA ' + walkA.length + 'B / walkB ' + walkB.length + 'B · P2SH32 lockings ' + binToHex(WALK_LOCKS[0]).slice(0, 16) + '… / ' + binToHex(WALK_LOCKS[1]).slice(0, 16) + '…');
console.log('  H-lock: ' + binToHex(H.locking) + ' (sha256 ' + H.lockingHash.slice(0, 16) + '…)');
console.log('program locking: ' + programLockingHex);

/* ---- tx 2: the MINT — the minting NFT ONLY (the multi6 pool carries no FT supply) ---- */
const mint = {
    version: 2,
    inputs: [{ outpointTransactionHash: hexToBin(anchorTxid), outpointIndex: 0, sequenceNumber: 0xffffffff, unlockingBytecode: new Uint8Array(0) }],
    outputs: [
        { lockingBytecode: fundLocking, valueSatoshis: 1000n, token: { category: CAT_BYTES, amount: 0n, nft: { capability: 'minting', commitment: new Uint8Array(0) } } },
    ],
    locktime: 0,
};
mint.outputs.push({ lockingBytecode: fundLocking, valueSatoshis: BigInt(anchor.outputs[0].valueSatoshis) - 1000n - probeFee(mint) });
await signInputs(mint, [{ lockingBytecode: fundLocking, valueSatoshis: BigInt(anchor.outputs[0].valueSatoshis) }]);
const mintHex = binToHex(encodeTransactionBCH(mint));
const mintTxid = txidOf(mint);
console.log('mint tx:    ' + mintTxid + ' (the minting NFT — no FT)');

/* ---- tx 3: the DEPLOY — the full initial UTXO set, born in ONE tx ---- */
const deploy = {
    version: 2,
    inputs: [
        { outpointTransactionHash: hexToBin(mintTxid), outpointIndex: 0, sequenceNumber: 0xffffffff, unlockingBytecode: new Uint8Array(0) },   /* the minting NFT */
        { outpointTransactionHash: hexToBin(mintTxid), outpointIndex: 1, sequenceNumber: 0xffffffff, unlockingBytecode: new Uint8Array(0) },   /* the mint's sats change — funds the float */
    ],
    outputs: [
        /* 0: the state NFT — the minting capability DIES here (minting → mutable) */
        { lockingBytecode: programLocking, valueSatoshis: STATE_SATS, token: { category: CAT_BYTES, amount: 0n, nft: { capability: 'mutable', commitment: new Uint8Array(GENESIS_COMMITMENT) } } },
        /* 1-3: the program dust */
        { lockingBytecode: programLocking, valueSatoshis: DUST },
        { lockingBytecode: programLocking, valueSatoshis: DUST },
        { lockingBytecode: programLocking, valueSatoshis: DUST },
        /* 4/5: the walk dust (P2SH32-wrapped walk scripts) */
        { lockingBytecode: Uint8Array.from(WALK_LOCKS[0]), valueSatoshis: DUST },
        { lockingBytecode: Uint8Array.from(WALK_LOCKS[1]), valueSatoshis: DUST },
        /* 6: the H-locked BCH float (the pool's BCH backing) */
        { lockingBytecode: Uint8Array.from(H.locking), valueSatoshis: FLOAT },
    ],
    locktime: 0,
};
const deployFixed = STATE_SATS + 3n * DUST + 2n * DUST + FLOAT;
const mintChange = BigInt(mint.outputs[1].valueSatoshis);
deploy.outputs.push({ lockingBytecode: fundLocking, valueSatoshis: mintChange - deployFixed - probeFee(deploy) });
const deploySources = [
    { lockingBytecode: fundLocking, valueSatoshis: 1000n, token: { category: CAT_BYTES, amount: 0n, nft: { capability: 'minting', commitment: new Uint8Array(0) } } },
    { lockingBytecode: fundLocking, valueSatoshis: mintChange },
];
await signInputs(deploy, deploySources);
const deployHex = binToHex(encodeTransactionBCH(deploy));
const deployTxid = txidOf(deploy);
console.log('deploy tx:  ' + deployTxid + ' (' + deployHex.length / 2 + 'B)');
console.log('pool state: ' + deployTxid + ':0 — commitment = LE32(zh_bls[20]) ‖ EMPTY_NULL_ROOT (' + GENESIS_COMMITMENT.length + 'B)');
console.log('  the initial set: state 1000 · dust 3×1000 · walks 2×1000 · float ' + FLOAT + ' — NO holdings (every category spawns on its first deposit)');

for (const [label, hex] of [['anchor', anchorHex], ['mint', mintHex], ['deploy', deployHex]]) {
    const decoded = decodeTransaction(hexToBin(hex));
    if (typeof decoded === 'string') throw new Error(label + ' tx does not decode: ' + decoded);
}

/* ---- the state file ---- */
const state = {
    id: NETWORK + '-multi6-env-pool-bls12381',
    design: 'MULTI6-ENVELOPE-CARRIER-DESIGN.md v2 (the float-scriptSig carrier)',
    network: NETWORK,
    deployed: new Date().toISOString(),
    program: {
        codeSha256: createHash('sha256').update(prog.blob).digest('hex'),
        codeLength: prog.blob.length,
        redeemHex: binToHex(prog.R),
        locking: programLockingHex,
        vk: 'the MULTI6 BLS12-381 THREE-SLOT ceremony chain (pool-multi6_bls_final.zkey sha256 f58b336d361bcf6fcf0c015bb9b7acfbce0704ce88590aa174ea72c56b59b59e — Nito #1, Hush #2, the user personally #3 final)',
        walkAHash: walkAHash.toString('hex'),
        walkBHash: walkBHash.toString('hex'),
        walkALockingHex: binToHex(WALK_LOCKS[0]),
        walkBLockingHex: binToHex(WALK_LOCKS[1]),
        hLockingHex: binToHex(H.locking),
        hLockingHash: H.lockingHash.toString('hex'),
    },
    category: CATEGORY,
    anchorTxid, mintTxid, deployTxid,
    outpoints: {
        state: { txid: deployTxid, vout: 0, sats: Number(STATE_SATS) },
        dust: [1, 2, 3].map((v) => ({ txid: deployTxid, vout: v, sats: Number(DUST) })),
        walks: [4, 5].map((v) => ({ txid: deployTxid, vout: v, sats: Number(DUST) })),
        float: { txid: deployTxid, vout: 6, sats: Number(FLOAT) },
    },
    pool: {
        root: ZH20.toString(),
        rootLEHex: LE32_ZH20.toString('hex'),
        commitmentHex: GENESIS_COMMITMENT.toString('hex'),
        leafCount: 0,
        leaves: [],
        notes: [],
    },
    nullSet: [],
    holdings: {},
    fundingAddress: address,
};
writeFileSync(STATE_OUT, JSON.stringify(state, null, 2) + '\n');
console.log('state:      ' + STATE_OUT);

/* ---- the client generator's build record (apps/web/scripts/gen-multi6-env-program.mjs
      consumes EXACTLY this shape: hooked/walk/hlock/envelope) ---- */
const record = {
    design: 'MULTI6-ENVELOPE-CARRIER-DESIGN.md v2 (the float-scriptSig carrier) — DEPLOYED ' + NETWORK,
    hooked: {
        program: prog.blob.length, programHex: binToHex(prog.blob),
        programSha256: createHash('sha256').update(prog.blob).digest('hex'),
        R: prog.R.length, RHex: binToHex(prog.R),
        RSha256: createHash('sha256').update(prog.R).digest('hex'),
        locking: programLocking.length, lockingHex: programLockingHex,
    },
    walk: {
        walkA: walkA.length, walkAHex: binToHex(Uint8Array.from(walkA)),
        walkB: walkB.length, walkBHex: binToHex(Uint8Array.from(walkB)),
        walkALock: WALK_LOCKS[0].length, walkALockHex: binToHex(Uint8Array.from(WALK_LOCKS[0])),
        walkBLock: WALK_LOCKS[1].length, walkBLockHex: binToHex(Uint8Array.from(WALK_LOCKS[1])),
    },
    hlock: {
        script: H.script.length, scriptHex: binToHex(Uint8Array.from(H.script)),
        locking: H.locking.length, lockingHex: binToHex(Uint8Array.from(H.locking)),
    },
    envelope: {
        payloadLen: 5 + envPins.envContentLen,   /* magic(4) ‖ ver(1) ‖ content(600) = 605; the 3-B push header rides alongside */
        floatUnlockLen: envPins.floatUnlockLen,
        headerHex: binToHex(Uint8Array.from(envPins.envHeader)),
        magicHex: binToHex(Uint8Array.from(envPins.envMagic)),
        verHex: binToHex(Uint8Array.from(envPins.envVer)),
        contentLen: envPins.envContentLen,
        hUnlockPushLen: envPins.hUnlockPush.length,
    },
    category: CATEGORY,
    anchorTxid, mintTxid, deployTxid,
};
const recordPath = RECORD_OUT || `pool-build-multi6-env-${CATEGORY.slice(0, 8)}.json`;
writeFileSync(recordPath, JSON.stringify(record, null, 2) + '\n');
console.log('build record: ' + recordPath + ' (→ apps/web/scripts/gen-multi6-env-program.mjs ' + CATEGORY.slice(0, 16) + '… ' + CATEGORY + ')');

if (DRY) {
    console.log('\nDRY — not broadcasting. HEX sizes: anchor ' + anchorHex.length / 2 + 'B, mint ' + mintHex.length / 2 + 'B, deploy ' + deployHex.length / 2 + 'B');
    process.exit(0);
}

console.log('\nbroadcasting anchor…');
console.log('ANCHOR RESULT: ' + await rpc('blockchain.transaction.broadcast', [anchorHex]));
console.log('broadcasting mint…');
console.log('MINT RESULT: ' + await rpc('blockchain.transaction.broadcast', [mintHex]));
console.log('broadcasting deploy…');
console.log('DEPLOY RESULT: ' + await rpc('blockchain.transaction.broadcast', [deployHex]));
console.log('\nDEPLOYED. Wait for the deploy confirmation, then the action matrix: pool-op-multi6.mjs --class deposit … (each action: prove → VM-eval ×N → broadcast → the state advances).');
process.exit(0);
