// recover-sweep.mjs — sweep the OLD wallets' funds to the fresh BLS mainnet wallet.
// THE OPERATOR KEY IS PUBLISHED (the solo-demo transparency directive) — every sat at
// that address is publicly stealable; this is a race.
//   --from <secrets.json> --to <dest-cashaddr> [--assets]
// plain mode: sweep every TOKENLESS UTXO to one output.
// --assets: ALSO carry 2469acc5 (PUSD) to the destination; burn-by-omission every other
// token (the v4h pool-cat supply chunk + the probe-era NFT — valueless by design);
// the PUSD output rides 1,000 sats (the token dust floor).
import { readFileSync } from 'node:fs';
import tls from 'node:tls';
import {
    binToHex, cashAddressToLockingBytecode, decodeTransaction, encodeDataPush,
    encodeTransactionBCH, generateSigningSerializationBCH, hash256, hexToBin,
    instantiateSecp256k1, instantiateSha256, SigningSerializationTypeBCH,
} from '@bitauth/libauth';

const argOf = (n, d) => { const i = process.argv.indexOf(n); return i >= 0 ? process.argv[i + 1] : d; };
const FROM = argOf('--from');
const TO = argOf('--to');
const ASSETS = process.argv.includes('--assets');
const NETWORK = argOf('--network', 'mainnet');
const ELECTRUM_HOST = argOf('--electrum', 'bch.soul-dev.com');
const PUSD = '2469acc5afa4b10cb5b5c04afb89c3a3ffd61c5da9c01e26d00951cae2a02544';
if (!FROM || !TO) throw new Error('usage: recover-sweep.mjs --from <secrets.json> --to <cashaddr> [--assets]');

const rpc = (method, params) => new Promise((res, rej) => {
    const sock = tls.connect(50002, ELECTRUM_HOST, { timeout: 15000 });
    let buf = '';
    sock.on('secureConnect', () => sock.write(JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) + '\n'));
    sock.on('data', (d) => { buf += d.toString(); const line = buf.split('\n')[0];
        if (line) { try { const o = JSON.parse(line); if (o.error) rej(new Error(JSON.stringify(o.error))); else res(o.result); sock.destroy(); } catch { /* more */ } } });
    sock.on('error', rej);
    sock.on('timeout', () => { sock.destroy(); rej(new Error('timeout: ' + method)); });
});

const sha256a = await instantiateSha256();
const secp = await instantiateSecp256k1();
const secrets = JSON.parse(readFileSync(FROM, 'utf8'));
const privateKey = hexToBin(String(secrets.privateKeyHex).replace(/^0x/, ''));
const publicKey = secrets.publicKeyHex ? hexToBin(secrets.publicKeyHex) : secp.derivePublicKeyCompressed(privateKey);
if (typeof publicKey === 'string') throw new Error('pubkey derivation failed');
/* the FROM address: derive it from the key (works for wallet A whose file records the chipnet form) */
const { hash160, encodeCashAddress } = await import('@bitauth/libauth');
const h160 = await hash160(publicKey);
const encA = encodeCashAddress({ prefix: NETWORK === 'mainnet' ? 'bitcoincash' : 'bchtest', type: 'p2pkh', payload: h160 });
const address = typeof encA === 'string' ? encA : encA?.address;
const lockingOf = (a) => { const r = cashAddressToLockingBytecode(a); const bc = r?.bytecode ?? r; if (!(bc instanceof Uint8Array) || bc.length < 20) throw new Error('bad address: ' + a); return bc; };
const srcLocking = lockingOf(address);
const dstLocking = lockingOf(TO);

const utxos = await rpc('blockchain.address.listunspent', [address, 'include_tokens']);
const plain = utxos.filter((u) => !u.token_data);
const pusd = ASSETS ? utxos.filter((u) => u.token_data?.category === PUSD && !u.token_data.nft) : [];
const burn = ASSETS ? utxos.filter((u) => u.token_data && (u.token_data.category !== PUSD || u.token_data.nft)) : [];
const use = [...plain, ...pusd, ...burn];
if (use.length === 0) throw new Error('nothing to sweep at ' + address);
const inSum = use.reduce((a, u) => a + BigInt(u.value), 0n);
const pusdSum = pusd.reduce((a, u) => a + BigInt(u.token_data.amount), 0n);
console.log(`${address}: sweeping ${use.length} UTXOs (${plain.length} plain + ${pusd.length} PUSD + ${burn.length} burn) · ${inSum} sats in${pusdSum ? ' · ' + pusdSum + ' PUSD' : ''}${burn.length ? ' · burning: ' + burn.map((b) => b.token_data.category.slice(0, 8) + (b.token_data.nft ? '-NFT' : '')).join(', ') : ''}`);

const CAT = hexToBin(PUSD);
const tokenOf = (u) => {
    const t = u.token_data;
    if (!t) return undefined;
    const tok = { category: hexToBin(t.category), amount: t.amount !== undefined && t.amount !== null ? BigInt(t.amount) : 0n };
    if (t.nft) tok.nft = { capability: t.nft.capability, commitment: t.nft.commitment ? hexToBin(t.nft.commitment) : new Uint8Array(0) };
    return tok;
};

const outputs = [{ lockingBytecode: dstLocking, valueSatoshis: 0n }];
if (pusdSum > 0n) outputs.push({ lockingBytecode: dstLocking, valueSatoshis: 1000n, token: { category: CAT, amount: pusdSum } });
const tx = {
    version: 2, locktime: 0,
    inputs: use.map((u) => ({ outpointTransactionHash: hexToBin(u.tx_hash), outpointIndex: u.tx_pos, sequenceNumber: 0xffffffff, unlockingBytecode: new Uint8Array(0) })),
    outputs,
};
const estSize = (signedLen) => encodeTransactionBCH({ ...tx, inputs: tx.inputs.map((i) => ({ ...i, unlockingBytecode: new Uint8Array(signedLen) })) }).length;
const fee = BigInt(estSize(107));
outputs[0].valueSatoshis = inSum - (pusdSum > 0n ? 1000n : 0n) - fee;
if (outputs[0].valueSatoshis < 546n) throw new Error('dust output — nothing worth sweeping');
console.log(`tx: ${use.length} in / ${outputs.length} out · est ${estSize(107)}B · fee ${fee} · out0 ${outputs[0].valueSatoshis} sats${pusdSum > 0n ? ' · out1 ' + pusdSum + ' PUSD @ 1,000' : ''}`);

const sources = use.map((u) => ({ lockingBytecode: srcLocking, valueSatoshis: BigInt(u.value), token: tokenOf(u) }));
for (let i = 0; i < tx.inputs.length; i += 1) {
    const serialization = generateSigningSerializationBCH(
        { inputIndex: i, sourceOutputs: sources, transaction: tx },
        { coveredBytecode: srcLocking, signingSerializationType: Uint8Array.of(SigningSerializationTypeBCH.allOutputs) },
        sha256a,
    );
    const signature = secp.signMessageHashSchnorr(privateKey, hash256(serialization, sha256a));
    if (typeof signature === 'string') throw new Error('Schnorr failed: ' + signature);
    tx.inputs[i].unlockingBytecode = Uint8Array.from([...encodeDataPush(Uint8Array.from([...signature, SigningSerializationTypeBCH.allOutputs])), ...encodeDataPush(publicKey)]);
}
const hex = binToHex(encodeTransactionBCH(tx));
const decoded = decodeTransaction(hexToBin(hex));
if (typeof decoded === 'string') throw new Error('tx does not decode: ' + decoded);
const txid = binToHex(new Uint8Array(hash256(hexToBin(hex), sha256a)).reverse());
console.log('broadcasting…');
console.log('RESULT: ' + await rpc('blockchain.transaction.broadcast', [hex]));
console.log(`txid ${txid} · ${hex.length / 2}B — poll the confirmation next`);
