// chipnet-mint-asset.mjs — mint a FRESH chipnet FT category for the multi6 rehearsal matrix
// (the second token category — the multi-asset deposit proof). Anchor (0-value OP_RETURN,
// its txid = the category) → genesis (the minting NFT + N FT to the wallet). DEMO tokens.
// Usage: node chipnet-mint-asset.mjs --amount 10000
import { readFileSync } from 'node:fs';
import { binToHex, cashAddressToLockingBytecode, encodeDataPush, encodeTransactionBCH, generateSigningSerializationBCH, hash256, hexToBin, instantiateSecp256k1, instantiateSha256, SigningSerializationTypeBCH } from '@bitauth/libauth';
import tls from 'node:tls';

const argOf = (n, d) => { const i = process.argv.indexOf(n); return i >= 0 ? process.argv[i + 1] : d; };
const SECRETS = argOf('--secrets', '/root/bls-test/bls-wallet.json');
const ELECTRUM = argOf('--electrum', 'chipnet.bch.ninja');
const AMOUNT = BigInt(argOf('--amount', '10000'));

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
const signAll = (tx, sources) => {
    for (let i = 0; i < tx.inputs.length; i++) {
        const ser = generateSigningSerializationBCH({ inputIndex: i, sourceOutputs: sources, transaction: tx }, { coveredBytecode: fundLocking, signingSerializationType: Uint8Array.of(SigningSerializationTypeBCH.allOutputs) }, sha256a);
        const sig = secp.signMessageHashSchnorr(privateKey, hash256(ser, sha256a));
        if (typeof sig === 'string') throw new Error('sign fail: ' + sig);
        tx.inputs[i].unlockingBytecode = Uint8Array.from([...encodeDataPush(Uint8Array.from([...sig, SigningSerializationTypeBCH.allOutputs])), ...encodeDataPush(publicKey)]);
    }
};
const P2PKH_SIGNED = 100;
const probeFee = (tx) => BigInt(encodeTransactionBCH({ ...tx, inputs: tx.inputs.map((i) => ({ ...i, unlockingBytecode: new Uint8Array(P2PKH_SIGNED) })) }).length) * 2n;

const utxos = await rpc('blockchain.address.listunspent', [address, 'include_tokens']);
const plain = utxos.filter((u) => !u.token_data).sort((a, b) => b.value - a.value);
const pick = [];
let sum = 0n;
for (const u of plain) { pick.push(u); sum += BigInt(u.value); if (sum >= 50000n) break; }
if (sum < 50000n) throw new Error('no plain sats');

const anchor = { version: 2, locktime: 0,
    inputs: pick.map((u) => ({ outpointTransactionHash: hexToBin(u.tx_hash), outpointIndex: u.tx_pos, sequenceNumber: 0xffffffff, unlockingBytecode: new Uint8Array(0) })),
    outputs: [{ lockingBytecode: fundLocking, valueSatoshis: 0n }, { lockingBytecode: fundLocking, valueSatoshis: sum - probeFee({ version: 2, locktime: 0, inputs: pick.map(() => ({})), outputs: [] }) }] };
anchor.outputs[1].valueSatoshis = sum - probeFee(anchor);
signAll(anchor, pick.map((u) => ({ lockingBytecode: fundLocking, valueSatoshis: BigInt(u.value) })));
const anchorHex = binToHex(encodeTransactionBCH(anchor));
const CAT = txidOf(anchor);
const CAT_BYTES = hexToBin(CAT);
console.log('anchor: ' + CAT + ' → the NEW asset category');

const mint = { version: 2, locktime: 0,
    inputs: [{ outpointTransactionHash: hexToBin(CAT), outpointIndex: 0, sequenceNumber: 0xffffffff, unlockingBytecode: new Uint8Array(0) }],
    outputs: [
        { lockingBytecode: fundLocking, valueSatoshis: 1000n, token: { category: CAT_BYTES, amount: 0n, nft: { capability: 'minting', commitment: new Uint8Array(0) } } },
        { lockingBytecode: fundLocking, valueSatoshis: 1000n, token: { category: CAT_BYTES, amount: AMOUNT } },
    ] };
mint.outputs.push({ lockingBytecode: fundLocking, valueSatoshis: BigInt(anchor.outputs[1].valueSatoshis) - 2000n - probeFee(mint) });
signAll(mint, [{ lockingBytecode: fundLocking, valueSatoshis: BigInt(anchor.outputs[1].valueSatoshis) }]);
console.log('mint:   ' + txidOf(mint) + ' (' + AMOUNT + ' FT + the minting NFT)');
console.log('broadcast anchor: ' + await rpc('blockchain.transaction.broadcast', [anchorHex]));
console.log('broadcast mint:   ' + await rpc('blockchain.transaction.broadcast', [binToHex(encodeTransactionBCH(mint))]));
console.log('ASSET CATEGORY: ' + CAT);
console.log('FT UTXO: ' + txidOf(mint) + ':2 (' + AMOUNT + ' FT + 1000 sats — split before a deposit: the user UTXO must carry EXACTLY pv FT)');
