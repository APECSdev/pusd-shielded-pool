// pool-deploy-role2-bls.mjs — DEPLOY the BLS12-381 role-2 shielded pool on chipnet.
//
// pool-deploy-role2-v3.mjs ported to the BLS six-input shape:
//   - the program is the HOOKED BLS build (the ceremony VK via BLS_VK_FIXTURES) with the
//     POOL BLOB LAYOUT (NATIVE_PLACE: parts [4229, 2200, remainder] on inputs 1/2/3) —
//     the exact program pool-test-bls/pool-sweep-bls/pool-redteam-bls gated;
//   - the genesis state NFT commitment = LE32(zh_bls[20]) ‖ EMPTY_NULL_ROOT — the BLS
//     note tree's zero root (the pinned ladder value) ‖ the curve-independent SHA256 SMT
//     empty root (identical to the BN254 v3.1's — SHA256 is SHA256);
//   - same deployment chain as v3.1: anchor (category = its txid) → mint (minting NFT +
//     100M FT) → deploy (state NFT at the program locking, born INSIDE the minting guard,
//     FT supply to the wallet).
//
// Every pool UTXO locks to the program's own P2SH32(R); actions are the signature-free
// SIX-input spends (fuel pair, tokenless step, state NFT, walkA, walkB).
//
// Usage (VPS, from the bench dir /root/bls-test/g16cs-bench/chunked/bls12-381/bls-native-sound/):
//   BLS_VK_FIXTURES=/root/bls-test/our-bls.fixtures.json node pool-deploy-role2-bls.mjs --dry
//   BLS_VK_FIXTURES=/root/bls-test/our-bls.fixtures.json node pool-deploy-role2-bls.mjs
// Writes /root/bls-test/bls-pool-state.json.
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
const { covenantHook, covenantParams } = await import('./pool-hook-bls.mjs');
const { buildWalkScripts } = await import('./walk-scripts.mjs');
const { guardRedeem } = await import('./minting-guard.mjs');
const { p2sh32 } = await import('./vm.mjs');
const { poseidonBls, zeroLadder } = await import('../../../../sweep-ws/poseidon-bls12381.mjs');

const DRY = process.argv.includes('--dry');
const argOf = (n, d) => { const i = process.argv.indexOf(n); return i >= 0 ? process.argv[i + 1] : d; };
const NETWORK = argOf('--network', 'chipnet');
if (NETWORK !== 'mainnet' && NETWORK !== 'chipnet') throw new Error('--network must be mainnet|chipnet');
const ELECTRUM_HOST = argOf('--electrum', NETWORK === 'mainnet' ? 'bch.soul-dev.com' : 'chipnet.bch.ninja');
const PREFIX = NETWORK === 'mainnet' ? 'bitcoincash:' : 'bchtest:';
const SECRETS = argOf('--secrets', '/root/bls-test/bls-wallet.json');
const STATE_OUT = argOf('--state-out', '/root/bls-test/bls-pool-state.json');
const GUARD_K = Number(argOf('--k', '64'));
const STATE_FLOAT = 10_000n;
const SUPPLY = 100_000_000n;

/* ---- electrum (raw TLS JSON-RPC; chipnet.bch.ninja:50002 — live-verified from the VPS) ---- */
const rpc = (method, params) => new Promise((res, rej) => {
    const sock = tls.connect(50002, ELECTRUM_HOST, { timeout: 12000 });
    let buf = '';
    sock.on('secureConnect', () => sock.write(JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) + '\n'));
    sock.on('data', (d) => { buf += d.toString(); const line = buf.split('\n')[0];
        if (line) { try { const o = JSON.parse(line); if (o.error) rej(new Error(JSON.stringify(o.error))); else res(o.result); sock.destroy(); } catch { /* wait for more */ } } });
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

/* ---- the BLS genesis commitment: LE32(zh_bls[20]) ‖ the SHA256 SMT empty root ---- */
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
for (const u of plain) { if (sum >= 120_000n || picked.length >= 20) break; picked.push(u); sum += BigInt(u.value); }
if (sum < 100_000n) throw new Error(`funding wallet has only ${sum} sats in ${picked.length} plain UTXOs — need >= 100,000 for the BLS deploy + first ops (the ~54.4-KB actions need bigger fuel than the v3's)`);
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
console.log('anchor tx:  ' + anchorTxid + '  → THE NEW CATEGORY');

/* ---- rebuild the HOOKED BLS program with the REAL category ---- */
const CATEGORY_ONCHAIN = binToHex(hexToBin(CATEGORY).slice().reverse());
const { walkA, walkB, sizes } = buildWalkScripts(CATEGORY_ONCHAIN, { idx: { state: 3, walkA: 4, walkB: 5 } });
const WALK_LOCKS = [p2sh32(Uint8Array.from(walkA)), p2sh32(Uint8Array.from(walkB))];
const [walkAHash, walkBHash] = WALK_LOCKS.map((l) => createHash('sha256').update(Buffer.from(l)).digest());
process.env.POOL_NULLDATA_HASHES = JSON.stringify([walkAHash.toString('hex'), walkBHash.toString('hex')]);
setCovenant(covenantHook(covenantParams({ categoryOnChain: CATEGORY_ONCHAIN }), 3, { walkAHash, walkBHash, walkAIndex: 4, walkBIndex: 5 }));
const prog = buildAll();
const programLocking = p2sh32(prog.R);
const programLockingHex = binToHex(programLocking);
console.log('BLS program: ' + prog.blob.length + 'B sha256 ' + createHash('sha256').update(prog.blob).digest('hex').slice(0, 16) + '… · R ' + prog.R.length + 'B');
console.log('  walks:     walkA ' + sizes.walkA + 'B / walkB ' + sizes.walkB + 'B scripts · P2SH32 lockings ' + binToHex(WALK_LOCKS[0]).slice(0, 16) + '… / ' + binToHex(WALK_LOCKS[1]).slice(0, 16) + '…');
console.log('program locking: ' + programLockingHex);

/* ---- the MINTING GUARD, born with the deploy ---- */
const guardRedeemBytes = guardRedeem({ categoryDisplayHex: CATEGORY, K: GUARD_K, operatorLocking: fundLocking, operatorPubkey: publicKey });
const guardLockingBytes = p2sh32(guardRedeemBytes);
console.log('guard:      redeem ' + guardRedeemBytes.length + 'B · locking ' + binToHex(guardLockingBytes) + ' (K=' + GUARD_K + ')');

/* ---- tx 2: the MINT ---- */
const mint = {
    version: 2,
    inputs: [{ outpointTransactionHash: hexToBin(anchorTxid), outpointIndex: 0, sequenceNumber: 0xffffffff, unlockingBytecode: new Uint8Array(0) }],
    outputs: [
        { lockingBytecode: fundLocking, valueSatoshis: 1000n, token: { category: CAT_BYTES, amount: 0n, nft: { capability: 'minting', commitment: new Uint8Array(0) } } },
        { lockingBytecode: fundLocking, valueSatoshis: 1000n, token: { category: CAT_BYTES, amount: SUPPLY } },
    ],
    locktime: 0,
};
mint.outputs.push({ lockingBytecode: fundLocking, valueSatoshis: BigInt(anchor.outputs[0].valueSatoshis) - 2000n - probeFee(mint) });
await signInputs(mint, [{ lockingBytecode: fundLocking, valueSatoshis: BigInt(anchor.outputs[0].valueSatoshis) }]);
const mintHex = binToHex(encodeTransactionBCH(mint));
const mintTxid = txidOf(mint);
console.log('mint tx:    ' + mintTxid + ' (minting NFT + ' + SUPPLY + ' FT)');

/* ---- tx 3: the DEPLOY — the BLS genesis state ---- */
const deploy = {
    version: 2,
    inputs: [
        { outpointTransactionHash: hexToBin(mintTxid), outpointIndex: 0, sequenceNumber: 0xffffffff, unlockingBytecode: new Uint8Array(0) },
        { outpointTransactionHash: hexToBin(mintTxid), outpointIndex: 1, sequenceNumber: 0xffffffff, unlockingBytecode: new Uint8Array(0) },
        { outpointTransactionHash: hexToBin(mintTxid), outpointIndex: 2, sequenceNumber: 0xffffffff, unlockingBytecode: new Uint8Array(0) },
    ],
    outputs: [
        { lockingBytecode: programLocking, valueSatoshis: STATE_FLOAT, token: { category: CAT_BYTES, amount: 0n, nft: { capability: 'mutable', commitment: new Uint8Array(GENESIS_COMMITMENT) } } },
        { lockingBytecode: guardLockingBytes, valueSatoshis: 1000n, token: { category: CAT_BYTES, amount: 0n, nft: { capability: 'minting', commitment: new Uint8Array(0) } } },
        { lockingBytecode: fundLocking, valueSatoshis: 1000n, token: { category: CAT_BYTES, amount: SUPPLY } },
    ],
    locktime: 0,
};
const deployFixed = STATE_FLOAT + 1000n + 1000n;
deploy.outputs.push({ lockingBytecode: fundLocking, valueSatoshis: BigInt(mint.outputs[2].valueSatoshis) - deployFixed - probeFee(deploy) });
const deploySources = [
    { lockingBytecode: fundLocking, valueSatoshis: 1000n, token: { category: CAT_BYTES, amount: 0n, nft: { capability: 'minting', commitment: new Uint8Array(0) } } },
    { lockingBytecode: fundLocking, valueSatoshis: 1000n, token: { category: CAT_BYTES, amount: SUPPLY } },
    { lockingBytecode: fundLocking, valueSatoshis: BigInt(mint.outputs[2].valueSatoshis) },
];
await signInputs(deploy, deploySources);
const deployHex = binToHex(encodeTransactionBCH(deploy));
const deployTxid = txidOf(deploy);
console.log('deploy tx:  ' + deployTxid + ' (' + deployHex.length / 2 + 'B)');
console.log('pool state: ' + deployTxid + ':0 — commitment = LE32(zh_bls[20]) ‖ EMPTY_NULL_ROOT (' + GENESIS_COMMITMENT.length + 'B) · balance 0');

for (const [label, hex] of [['anchor', anchorHex], ['mint', mintHex], ['deploy', deployHex]]) {
    const decoded = decodeTransaction(hexToBin(hex));
    if (typeof decoded === 'string') throw new Error(label + ' tx does not decode: ' + decoded);
}

/* ---- the state file ---- */
const GUARD_STATE = { adoptTxid: deployTxid, txid: deployTxid, vout: 1, sats: 1000, locking: binToHex(guardLockingBytes), redeemLength: guardRedeemBytes.length, K: GUARD_K, bornGuarded: true, policy: 'only possible spend: recreate the minting NFT at the guard + mint K NFT-only empty-commitment blanks to the operator; burn and FT-mint are consensus-impossible (minting-guard.mjs 14/14)' };
const state = {
    id: 'chipnet-role2-pool4-bls12381',
    network: NETWORK,
    deployed: new Date().toISOString(),
    program: {
        codeSha256: createHash('sha256').update(prog.blob).digest('hex'),
        codeLength: prog.blob.length,
        redeemHex: binToHex(prog.R),
        locking: programLockingHex,
        vk: 'the BLS12-381 THREE-CONTRIBUTION ceremony chain (pool4_bls_final.zkey sha256 757882beff8eeca3299f1aabf84d3eb432e29f1266daf5d9873e170d23c919c4 — Nito, Hush, the user personally)',
        walkAHash: walkAHash.toString('hex'),
        walkBHash: walkBHash.toString('hex'),
        walkALockingHex: binToHex(WALK_LOCKS[0]),
        walkBLockingHex: binToHex(WALK_LOCKS[1]),
        walkAScriptHex: binToHex(walkA),
        walkBScriptHex: binToHex(walkB),
        walkASize: sizes.walkA,
        walkBSize: sizes.walkB,
    },
    category: CATEGORY,
    anchorTxid, mintTxid, deployTxid,
    outpoints: {
        state: { txid: deployTxid, vout: 0, sats: Number(STATE_FLOAT), ftAmount: '0', nft: 'mutable', commitment: GENESIS_COMMITMENT.toString('hex') },
        actionInputs: [],
        mintingNFT: { txid: deployTxid, vout: 1, nft: 'minting' },
        guard: GUARD_STATE,
        supply: { txid: deployTxid, vout: 2, ftAmount: SUPPLY.toString() },
    },
    pool: {
        root: ZH20.toString(),
        rootLE: LE32_ZH20.toString('hex'),
        commitmentHex: GENESIS_COMMITMENT.toString('hex'),
        balance: '0',
        leaves: [],
        notes: [],
    },
    nullSet: [],
    fundingAddress: address,
    guard: GUARD_STATE,
};
writeFileSync(STATE_OUT, JSON.stringify(state, null, 2) + '\n');
console.log('state:      ' + STATE_OUT);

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
console.log('\nDEPLOYED. Poll for confirmations; then pool-tagbatch-role2-bls.mjs (guard blanks), then per action: role2-op-witness-bls.mjs (prove) → pool-refill-role2-bls.mjs (tagged lock + step + walk-data UTXOs) → pool-op-role2-bls.mjs (build, VM-eval ×6, broadcast).');
process.exit(0);
