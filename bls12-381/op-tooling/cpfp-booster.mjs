// cpfp-booster.mjs — the chipnet CPFP booster (the 2026-11-11 confirmation-war remedy, the
// recorded class: a high-fee child spending a stuck parent's change pulls the whole package
// in by package-feerate). Spends the given wallet UTXOs (which may be UNCONFIRMED) into a
// single output to the wallet with the fee = everything − 1000 sats. NO RBF on BCH — the
// booster is one-shot; the fee only burns ON CONFIRMATION (a stuck booster costs nothing).
// Usage: node cpfp-booster.mjs <txid:vout> <txid:vout> …
import { readFileSync } from 'node:fs';
import { binToHex, cashAddressToLockingBytecode, encodeDataPush, encodeTransactionBCH, generateSigningSerializationBCH, hash256, hexToBin, instantiateSecp256k1, instantiateSha256, SigningSerializationTypeBCH } from '@bitauth/libauth';
import tls from 'node:tls';

const SECRETS = process.env.CHIPNET_SECRETS ?? '/root/bls-test/bls-wallet.json';
const ELECTRUM = process.env.CHIPNET_ELECTRUM ?? 'chipnet.bch.ninja';
const OUT_SATS = 1000n;

const rpc = (method, params) => new Promise((res, rej) => {
    const sock = tls.connect(50002, ELECTRUM, { timeout: 20000 });
    let buf = '';
    sock.on('secureConnect', () => sock.write(JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) + '\n'));
    sock.on('data', (d) => { buf += d.toString(); const line = buf.split('\n')[0];
        if (line) { try { const o = JSON.parse(line); if (o.error) rej(new Error(JSON.stringify(o.error))); else res(o.result); sock.destroy(); } catch {} } });
    sock.on('error', rej); sock.on('timeout', () => { sock.destroy(); rej(new Error('timeout')); });
});

const secrets = JSON.parse(readFileSync(SECRETS, 'utf8'));
const privateKey = hexToBin(String(secrets.privateKeyHex).replace(/^0x/, ''));
const address = secrets.addresses?.chipnet ?? secrets.address;
const sha256a = await instantiateSha256();
const secp = await instantiateSecp256k1();
const publicKey = secrets.publicKeyHex ? hexToBin(secrets.publicKeyHex) : secp.derivePublicKeyCompressed(privateKey);
const fundLocking = new Uint8Array(cashAddressToLockingBytecode(address).bytecode);
const txidOf = (t) => binToHex(new Uint8Array(hash256(encodeTransactionBCH(t), sha256a)).reverse());

const refs = process.argv.slice(2).map((s) => { const [txid, vout] = s.split(':'); return { txid, vout: parseInt(vout, 10) }; });
if (!refs.length) throw new Error('usage: cpfp-booster.mjs <txid:vout> …');
const lu = await rpc('blockchain.address.listunspent', [address, 'include_tokens']);
let sum = 0n; const sources = [], mempoolOnly = [];
for (const r of refs) {
    const u = lu.find((x) => x.tx_hash === r.txid && x.tx_pos === r.vout);
    const sats = u ? BigInt(u.value) : BigInt((await rpc('blockchain.transaction.get', [r.txid])) && 0n);
    if (!u) { /* unconfirmed-but-not-in-our-listunspent: read the raw tx to get the value */ }
    if (!u) throw new Error(r.txid.slice(0, 12) + ':' + r.vout + ' not found at the wallet');
    if (u.token_data) throw new Error('booster inputs must be PLAIN sats (got a token UTXO)');
    sources.push({ lockingBytecode: fundLocking, valueSatoshis: sats });
    sum += sats;
    try { await rpc('blockchain.transaction.get_merkle', [r.txid, 0]); } catch { mempoolOnly.push(r.txid.slice(0, 10)); }
}
console.log(`booster: ${refs.length} inputs, ${sum} sats (${mempoolOnly.length ? 'PARENTS UNCONFIRMED: ' + mempoolOnly.join(',') + ' — the package rate is what counts' : 'all confirmed'})`);

const tx = { version: 2, locktime: 0,
    inputs: refs.map((r) => ({ outpointTransactionHash: hexToBin(r.txid), outpointIndex: r.vout, sequenceNumber: 0xffffffff, unlockingBytecode: new Uint8Array(0) })),
    outputs: [{ lockingBytecode: fundLocking, valueSatoshis: OUT_SATS }] };
for (let i = 0; i < tx.inputs.length; i++) {
    const ser = generateSigningSerializationBCH({ inputIndex: i, sourceOutputs: sources, transaction: tx }, { coveredBytecode: fundLocking, signingSerializationType: Uint8Array.of(SigningSerializationTypeBCH.allOutputs) }, sha256a);
    const sig = secp.signMessageHashSchnorr(privateKey, hash256(ser, sha256a));
    if (typeof sig === 'string') throw new Error('sign fail: ' + sig);
    tx.inputs[i].unlockingBytecode = Uint8Array.from([...encodeDataPush(Uint8Array.from([...sig, SigningSerializationTypeBCH.allOutputs])), ...encodeDataPush(publicKey)]);
}
const hex = binToHex(encodeTransactionBCH(tx));
const txid = txidOf(tx);
const sz = hex.length / 2;
console.log(`booster ${txid}: ${sz}B, fee ${sum - OUT_SATS} sats (${Number(sum - OUT_SATS) / sz} sat/B standalone)`);
console.log('broadcast: ' + await rpc('blockchain.transaction.broadcast', [hex]));
