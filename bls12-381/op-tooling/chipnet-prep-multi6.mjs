// chipnet-prep-multi6.mjs — consolidate the operator wallet's token UTXOs into EXACT-FT
// deposit inputs for the multi6 rehearsal matrix. The deposit class requires the user UTXO
// to carry EXACTLY pv FT (the count pin leaves room for at most one change output), so the
// prep tx sweeps the 60 tiny pool-#1-category FT UTXOs into purpose-sized UTXOs:
//   out0: 5000 FT + SATS_A sats   (deposit #1 — the DS spawn)
//   out1: 3000 FT + SATS_B sats   (deposit #2 — the DE grow)
//   out2: the remaining FT + 1000 sats (the reserve)
//   out3: the plain sats change
// Signed P2PKH (the operator wallet). DEMO tokens only — chipnet test value.
//
// Usage (VPS): node chipnet-prep-multi6.mjs [--ft-a 5000] [--ft-b 3000] [--sats-a 70000] [--sats-b 65000]
import { readFileSync } from 'node:fs';
import { binToHex, cashAddressToLockingBytecode, encodeDataPush, encodeTransactionBCH, generateSigningSerializationBCH, hash256, hexToBin, instantiateSecp256k1, instantiateSha256, SigningSerializationTypeBCH } from '@bitauth/libauth';
import tls from 'node:tls';

const argOf = (n, d) => { const i = process.argv.indexOf(n); return i >= 0 ? process.argv[i + 1] : d; };
const SECRETS = argOf('--secrets', '/root/bls-test/bls-wallet.json');
const ELECTRUM = argOf('--electrum', 'chipnet.bch.ninja');
const FT_A = BigInt(argOf('--ft-a', '5000')), FT_B = BigInt(argOf('--ft-b', '3000'));
const SATS_A = BigInt(argOf('--sats-a', '70000')), SATS_B = BigInt(argOf('--sats-b', '65000'));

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

const utxos = await rpc('blockchain.address.listunspent', [address, 'include_tokens']);
const toks = utxos.filter((u) => u.token_data && !u.token_data.nft);
const plain = utxos.filter((u) => !u.token_data).sort((a, b) => b.value - a.value);
let ftTotal = 0n, tokSats = 0n;
for (const u of toks) { ftTotal += BigInt(u.token_data.amount); tokSats += BigInt(u.value); }
console.log(`token UTXOs: ${toks.length} · FT ${ftTotal} · sats ${tokSats}`);
console.log(`plain UTXOs: ${plain.length} · sats ${plain.reduce((a, u) => a + BigInt(u.value), 0n)}`);

/* the sats source: enough plain UTXOs to cover SATS_A + SATS_B + the fee + 1000 (the reserve's dust) */
const need = SATS_A + SATS_B + 1000n + 20000n;
const plainPicked = [];
let plainSum = 0n;
for (const u of plain) { plainPicked.push(u); plainSum += BigInt(u.value); if (plainSum >= need) break; }
if (plainSum < need) throw new Error(`plain sats ${plainSum} < needed ${need}`);

const all = [...toks, ...plainPicked];
const tx = {
    version: 2, locktime: 0,
    inputs: all.map((u) => ({ outpointTransactionHash: hexToBin(u.tx_hash), outpointIndex: u.tx_pos, sequenceNumber: 0xffffffff, unlockingBytecode: new Uint8Array(0) })),
    outputs: [
        { lockingBytecode: fundLocking, valueSatoshis: SATS_A, token: { category: hexToBin(toks[0].token_data.category), amount: FT_A } },
        { lockingBytecode: fundLocking, valueSatoshis: SATS_B, token: { category: hexToBin(toks[0].token_data.category), amount: FT_B } },
        { lockingBytecode: fundLocking, valueSatoshis: 1000n, token: { category: hexToBin(toks[0].token_data.category), amount: ftTotal - FT_A - FT_B } },
    ],
};
const sources = all.map((u) => ({ lockingBytecode: fundLocking, valueSatoshis: BigInt(u.value), ...(u.token_data ? { token: { category: hexToBin(u.token_data.category), amount: BigInt(u.token_data.amount) } } : {}) }));
const P2PKH_SIGNED = 100;
const probe = encodeTransactionBCH({ ...tx, inputs: tx.inputs.map((i) => ({ ...i, unlockingBytecode: new Uint8Array(P2PKH_SIGNED) })) }).length;
tx.outputs.push({ lockingBytecode: fundLocking, valueSatoshis: plainSum + tokSats - SATS_A - SATS_B - 1000n - BigInt(probe) * 2n });
for (let i = 0; i < tx.inputs.length; i++) {
    const ser = generateSigningSerializationBCH({ inputIndex: i, sourceOutputs: sources, transaction: tx }, { coveredBytecode: fundLocking, signingSerializationType: Uint8Array.of(SigningSerializationTypeBCH.allOutputs) }, sha256a);
    const sig = secp.signMessageHashSchnorr(privateKey, hash256(ser, sha256a));
    if (typeof sig === 'string') throw new Error('sign fail: ' + sig);
    tx.inputs[i].unlockingBytecode = Uint8Array.from([...encodeDataPush(Uint8Array.from([...sig, SigningSerializationTypeBCH.allOutputs])), ...encodeDataPush(publicKey)]);
}
const hex = binToHex(encodeTransactionBCH(tx));
const txid = txidOf(tx);
console.log(`prep tx: ${txid} (${hex.length / 2}B, ${tx.inputs.length} in / ${tx.outputs.length} out, fee ${BigInt(probe) * 2n})`);
console.log(`  out0 ${FT_A} FT + ${SATS_A} sats → ${txid}:0`);
console.log(`  out1 ${FT_B} FT + ${SATS_B} sats → ${txid}:1`);
console.log(`  out2 the FT reserve ${ftTotal - FT_A - FT_B} → ${txid}:2`);
console.log('broadcast: ' + await rpc('blockchain.transaction.broadcast', [hex]));
