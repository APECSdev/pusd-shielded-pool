// pool-refill-role2-bls.mjs — the BLS LOCK tx: the next action's TAGGED fuel pair + the
// TOKENLESS STEP UTXO (the BLS's 4th program input, burn-by-omission) + the TWO walk-data
// dust UTXOs.
//
// pool-refill-role2-v3.mjs ported to the SIX-input shape. Outputs:
//   out0  fuel/deposit — program locking, mutable NFT commitment = SHA256(carrier[0..64])
//         of the proved action (hook 4c/4g); a DEPOSIT/SHIELD's FT deposit rides here;
//   out1  fuel — same tag, no FT;
//   out2  the STEP — tokenless at the program locking (the BLS program's 4th input; its
//         sats burn with the action fee — the harness shape every gate measured);
//   out3  walkA data — the walkA script P2SH32-wrapped, dust value;
//   out4  walkB data — the walkB script P2SH32-wrapped, dust value;
//   out5  BCH change (+ out6 FT change when a deposit splits the supply UTXO).
//
// FUEL SIZING (the BLS delta): the action is ~54.4 KB (the six-input shape — 4 program
// carriers + the two walks), so the fuel pair + step + walk pair must cover the fee at
// 1 sat/B plus the unshield payout while the 10k state float passes through:
//   fuel×2 + step + walk×2 − payout ≥ ~54,400.  Defaults: fuel 30,000 ×2, step 1,000,
// walk 2,000 ×2 (the walk dust above the ~1,370-sat relay threshold for a 35-B P2SH32).
//
// Flow per action: role2-op-witness-bls.mjs (prove) → THIS (lock) → pool-op-role2-bls.mjs
// (build, VM-eval ×6 inputs, broadcast — it may spend the lock's UNCONFIRMED outputs;
// first-seen wins the state double-spend, closing the theft window to ~zero).
//
// Usage (VPS, from the bench dir):
//   node pool-refill-role2-bls.mjs --op /root/bls-test/bls-op.json [--fuel-per 30000] [--no-wait]
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import tls from 'node:tls';
import {
    binToHex, cashAddressToLockingBytecode, decodeTransaction, encodeDataPush,
    encodeTransactionBCH, generateSigningSerializationBCH, hash256, hexToBin,
    instantiateSecp256k1, instantiateSha256, SigningSerializationTypeBCH,
} from '@bitauth/libauth';

const argOf = (n, d) => { const i = process.argv.indexOf(n); return i >= 0 ? process.argv[i + 1] : d; };
const NETWORK = argOf('--network', 'chipnet');
if (NETWORK !== 'mainnet' && NETWORK !== 'chipnet') throw new Error('--network must be mainnet|chipnet');
const ELECTRUM_HOST = argOf('--electrum', NETWORK === 'mainnet' ? 'bch.soul-dev.com' : 'chipnet.bch.ninja');
const PREFIX = NETWORK === 'mainnet' ? 'bitcoincash:' : 'bchtest:';
const STATE = argOf('--state', '/root/bls-test/bls-pool-state.json');
const SECRETS = argOf('--secrets', '/root/bls-test/bls-wallet.json');
const OP = argOf('--op', '/root/bls-test/bls-op.json');
const FUEL_PER = BigInt(argOf('--fuel-per', '30000'));
const STEP_SATS = BigInt(argOf('--step', '1000'));
const WALK_PER = BigInt(argOf('--walk-per', '2000'));
const NO_WAIT = process.argv.includes('--no-wait');

const rpc = (method, params) => new Promise((res, rej) => {
    const sock = tls.connect(50002, ELECTRUM_HOST, { timeout: 15000 });
    let buf = '';
    sock.on('secureConnect', () => sock.write(JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) + '\n'));
    sock.on('data', (d) => { buf += d.toString(); const line = buf.split('\n')[0];
        if (line) { try { const o = JSON.parse(line); if (o.error) rej(new Error(JSON.stringify(o.error))); else res(o.result); sock.destroy(); } catch { /* more */ } } });
    sock.on('error', rej);
    sock.on('timeout', () => { sock.destroy(); rej(new Error('electrum timeout: ' + method)); });
});

const state = JSON.parse(readFileSync(STATE, 'utf8'));
const op = JSON.parse(readFileSync(OP, 'utf8'));
const secrets = JSON.parse(readFileSync(SECRETS, 'utf8'));
const privateKey = hexToBin(String(secrets.privateKeyHex).replace(/^0x/, ''));
const address = secrets.addresses?.[NETWORK] ?? secrets.address;
if (!address.startsWith(PREFIX)) throw new Error(`expected a ${NETWORK} address, got ` + address);
const sha256a = await instantiateSha256();
const secp = await instantiateSecp256k1();
const publicKey = secrets.publicKeyHex ? hexToBin(secrets.publicKeyHex) : secp.derivePublicKeyCompressed(privateKey);
if (typeof publicKey === 'string') throw new Error('pubkey derivation failed: ' + publicKey);
const fundLocking = cashAddressToLockingBytecode(address).bytecode;
const programLocking = hexToBin(state.program.locking);
const walkALocking = hexToBin(state.program.walkALockingHex);
const walkBLocking = hexToBin(state.program.walkBLockingHex);
const txidOf = (t) => binToHex(new Uint8Array(hash256(encodeTransactionBCH(t), sha256a)).reverse());
const P2PKH_SIGNED = 100;
const probeFee = (t) => BigInt(encodeTransactionBCH({ ...t, inputs: t.inputs.map((i) => ({ ...i, unlockingBytecode: new Uint8Array(P2PKH_SIGNED) })) }).length) * 2n;

/* ---- the deposit tag: SHA256 of the carrier's first 64 bytes — the action's own nullifiers ---- */
const c = op.covenant;
const nf0b = Buffer.from(c.nf0, 'hex'), nf1b = Buffer.from(c.nf1, 'hex');
assert.equal(nf0b.length + nf1b.length, 64, 'op covenant nullifier limbs must be 32+32 bytes');
const tagBuf = createHash('sha256').update(Buffer.concat([nf0b, nf1b])).digest();
const tag = tagBuf.toString('hex');
const pv = BigInt(c.publicValueAbs), sign = BigInt(c.isUnshield);
const FT = (sign === 0n && pv > 0n) ? pv : 0n;
assert.ok(op.nullSet?.sibsA?.length === 254 && op.nullSet?.sibsB?.length === 254, 'the op file carries no nullSet walk data — re-prove with role2-op-witness-bls.mjs');
console.log(`lock for ${op.action} pv=${pv} sign=${sign} · tag ${tag.slice(0, 16)}… · fuel ${FUEL_PER}×2 + step ${STEP_SATS} + walk data ${WALK_PER}×2${FT > 0n ? ' · FT deposit ' + FT : ''}`);

/* ---- wallet UTXOs: 2 blanks + a plain BCH UTXO (+ supply FT for a deposit) ---- */
const utxos = await rpc('blockchain.address.listunspent', [address, 'include_tokens']);
const blanks = utxos.filter((u) => u.token_data?.category === state.category && u.token_data.nft?.capability === 'mutable' && !u.token_data.nft.commitment);
if (blanks.length < 2) throw new Error(`only ${blanks.length} tag blank(s) at the wallet — run pool-tagbatch-role2-bls.mjs through the guard`);
const plain = utxos.filter((u) => !u.token_data).sort((a, b) => b.value - a.value);
if (plain.length === 0) throw new Error('no plain wallet UTXO for the fuel sats');
let supply = null;
if (FT > 0n) {
    const tokenUtxos = utxos.filter((u) => u.token_data?.category === state.category && !u.token_data.nft && BigInt(u.token_data.amount) >= FT);
    if (tokenUtxos.length === 0) throw new Error('no FT UTXO at the wallet for the requested deposit');
    supply = tokenUtxos.sort((a, b) => BigInt(b.token_data.amount) - BigInt(a.token_data.amount))[0];
}

const fixed = 2n * FUEL_PER + STEP_SATS + 2n * WALK_PER + (supply && BigInt(supply.token_data.amount) - FT > 0n ? 1000n : 0n);
const inSats = BigInt(plain[0].value) + BigInt(blanks[0].value) + BigInt(blanks[1].value) + (supply ? BigInt(supply.value) : 0n);
if (inSats < fixed + 2000n + 400n) throw new Error(`wallet UTXOs too small for the BLS lock: have ${inSats}, fixed ${fixed} + fees`);

const CAT_BYTES = hexToBin(state.category);
const tx = {
    version: 2,
    locktime: 0,
    inputs: [
        { outpointTransactionHash: hexToBin(plain[0].tx_hash), outpointIndex: plain[0].tx_pos, sequenceNumber: 0xffffffff, unlockingBytecode: new Uint8Array(0) },
        { outpointTransactionHash: hexToBin(blanks[0].tx_hash), outpointIndex: blanks[0].tx_pos, sequenceNumber: 0xffffffff, unlockingBytecode: new Uint8Array(0) },
        { outpointTransactionHash: hexToBin(blanks[1].tx_hash), outpointIndex: blanks[1].tx_pos, sequenceNumber: 0xffffffff, unlockingBytecode: new Uint8Array(0) },
        ...(supply ? [{ outpointTransactionHash: hexToBin(supply.tx_hash), outpointIndex: supply.tx_pos, sequenceNumber: 0xffffffff, unlockingBytecode: new Uint8Array(0) }] : []),
    ],
    outputs: [
        { lockingBytecode: programLocking, valueSatoshis: FUEL_PER, token: { category: CAT_BYTES, amount: FT, nft: { capability: 'mutable', commitment: hexToBin(tag) } } },
        { lockingBytecode: programLocking, valueSatoshis: FUEL_PER, token: { category: CAT_BYTES, amount: 0n, nft: { capability: 'mutable', commitment: hexToBin(tag) } } },
        { lockingBytecode: programLocking, valueSatoshis: STEP_SATS },
        { lockingBytecode: new Uint8Array(walkALocking), valueSatoshis: WALK_PER },
        { lockingBytecode: new Uint8Array(walkBLocking), valueSatoshis: WALK_PER },
        { lockingBytecode: fundLocking, valueSatoshis: 0n },
    ],
};
if (supply && BigInt(supply.token_data.amount) - FT > 0n) tx.outputs.push({ lockingBytecode: fundLocking, valueSatoshis: 1000n, token: { category: CAT_BYTES, amount: BigInt(supply.token_data.amount) - FT } });
tx.outputs[5].valueSatoshis = inSats - fixed - probeFee(tx);

const sources = [
    { lockingBytecode: fundLocking, valueSatoshis: BigInt(plain[0].value) },
    ...[blanks[0], blanks[1]].map((b) => ({ lockingBytecode: fundLocking, valueSatoshis: BigInt(b.value), token: { category: CAT_BYTES, amount: 0n, nft: { capability: 'mutable', commitment: new Uint8Array(0) } } })),
    ...(supply ? [{ lockingBytecode: fundLocking, valueSatoshis: BigInt(supply.value), token: { category: CAT_BYTES, amount: BigInt(supply.token_data.amount) } }] : []),
];
for (let i = 0; i < tx.inputs.length; i += 1) {
    const serialization = generateSigningSerializationBCH(
        { inputIndex: i, sourceOutputs: sources, transaction: tx },
        { coveredBytecode: fundLocking, signingSerializationType: Uint8Array.of(SigningSerializationTypeBCH.allOutputs) },
        sha256a,
    );
    const digest = hash256(serialization, sha256a);
    const signature = secp.signMessageHashSchnorr(privateKey, digest);
    if (typeof signature === 'string') throw new Error('Schnorr signing failed: ' + signature);
    tx.inputs[i].unlockingBytecode = Uint8Array.from([...encodeDataPush(Uint8Array.from([...signature, SigningSerializationTypeBCH.allOutputs])), ...encodeDataPush(publicKey)]);
}
const hex = binToHex(encodeTransactionBCH(tx));
const decoded = decodeTransaction(hexToBin(hex));
if (typeof decoded === 'string') throw new Error('lock does not decode: ' + decoded);
const txid = txidOf(tx);
console.log(`lock tx ${txid} · ${hex.length / 2}B · 2 tagged fuel of ${FUEL_PER} + step ${STEP_SATS} + 2 walk-data of ${WALK_PER} sats${FT > 0n ? ' (out0 carries the ' + FT + ' FT deposit)' : ''}`);

console.log('broadcasting…');
console.log('RESULT: ' + await rpc('blockchain.transaction.broadcast', [hex]));
state.outpoints.actionInputs = [
    { txid, vout: 0, sats: Number(FUEL_PER), ftAmount: FT.toString(), tag },
    { txid, vout: 1, sats: Number(FUEL_PER), tag },
    { txid, vout: 2, sats: Number(STEP_SATS), step: true },
    { txid, vout: 3, sats: Number(WALK_PER), walk: 'A' },
    { txid, vout: 4, sats: Number(WALK_PER), walk: 'B' },
];
writeFileSync(STATE, JSON.stringify(state, null, 2) + '\n');
console.log('state updated: actionInputs = 2 tagged fuel + step + 2 walk-data UTXOs of ' + txid.slice(0, 16) + '…');

if (NO_WAIT) { console.log('--no-wait — broadcast the action now (pool-op-role2-bls.mjs); it may spend the lock unconfirmed (atomic lock+act).'); process.exit(0); }
let confirmed = false;
for (let i = 0; i < 60; i += 1) {
    await new Promise((r) => setTimeout(r, 30000));
    try { await rpc('blockchain.transaction.get_merkle', [txid]); confirmed = true; break; } catch { }
    process.stdout.write('.');
}
console.log('');
if (!confirmed) throw new Error('lock unconfirmed after 30 min — the fuel is tagged for THIS op; either keep waiting, re-prove with the same notes (same nullifiers, tag stays valid), or abandon the fuel');
console.log('lock confirmed.');
process.exit(0);
