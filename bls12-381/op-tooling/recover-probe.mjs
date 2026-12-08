// recover-probe.mjs — the OLD-funds inventory on mainnet (read-only):
// the operator wallet, wallet A's mainnet address (the campaign wallet), the v4h pool's
// H-covenant holdings, the standing lock, the vending machine stock, pool5's holdings.
import tls from 'node:tls';
import { binToHex, cashAddressToLockingBytecode, encodeCashAddress, hash160, hexToBin, instantiateSecp256k1, instantiateSha256 } from '@bitauth/libauth';

const rpc = (method, params) => new Promise((res, rej) => {
    const sock = tls.connect(50002, 'bch.soul-dev.com', { timeout: 12000 });
    let buf = '';
    sock.on('secureConnect', () => sock.write(JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) + '\n'));
    sock.on('data', (d) => { buf += d.toString(); const line = buf.split('\n')[0];
        if (line) { try { const o = JSON.parse(line); if (o.error) rej(new Error(JSON.stringify(o.error))); else res(o.result); sock.destroy(); } catch { /* more */ } } });
    sock.on('error', rej);
    sock.on('timeout', () => { sock.destroy(); rej(new Error('timeout: ' + method)); });
});

const sha256a = await instantiateSha256();
const secp = await instantiateSecp256k1();

/* wallet A's mainnet address: the SAME key the December campaign used (h160 85c3d0d3) */
const walletAPub = hexToBin('0308c581cd23505d4a33e2a12c81eda59ee095592033507dff27d29a3b8b18e05d');
const h160 = await hash160(walletAPub);
const enc = encodeCashAddress({ prefix: 'bitcoincash', type: 'p2pkh', payload: h160 });
const walletAMainnet = typeof enc === 'string' ? enc : enc?.address;
console.log('wallet A mainnet (campaign):', walletAMainnet);

const tokensOf = (u) => u.token_data ? (u.token_data.nft ? `${u.token_data.nft.commitment ? 'NFT' : 'blank'} cap=${u.token_data.nft.capability}` : `${u.token_data.amount} FT`) : 'plain';

async function probe(label, address) {
    const u = await rpc('blockchain.address.listunspent', [address, 'include_tokens']);
    const plain = u.filter((x) => !x.token_data).reduce((a, x) => a + x.value, 0);
    const ft = {};
    for (const x of u) if (x.token_data?.amount !== undefined && !x.token_data.nft) ft[x.token_data.category.slice(0, 8)] = (ft[x.token_data.category.slice(0, 8)] ?? 0) + Number(x.token_data.amount);
    console.log(`${label}: ${u.length} UTXOs · plain ${plain} sats · FT ${JSON.stringify(ft)}`);
    for (const x of u) console.log(`   ${x.tx_hash.slice(0, 14)}:${x.tx_pos}  ${x.value} sats  ${tokensOf(x)}${x.token_data ? ' cat ' + x.token_data.category.slice(0, 10) : ''}`);
    return { count: u.length, plain };
}

async function probeLocking(label, lockingHex) {
    const locking = hexToBin(lockingHex);
    const scripthash = binToHex(new Uint8Array(sha256a.hash(locking)).reverse());
    const u = await rpc('blockchain.scripthash.listunspent', [scripthash, 'include_tokens']);
    const ft = {};
    let sats = 0;
    for (const x of u) { sats += x.value; if (x.token_data?.amount !== undefined && !x.token_data.nft) ft[x.token_data.category.slice(0, 8)] = (ft[x.token_data.category.slice(0, 8)] ?? 0) + Number(x.token_data.amount); }
    console.log(`${label}: ${u.length} UTXOs · ${sats} sats · FT ${JSON.stringify(ft)}${Object.keys(ft).length ? ' (the ' + Object.keys(ft).join('/') + ' categories)' : ''}`);
    for (const x of u) console.log(`   ${x.tx_hash.slice(0, 14)}:${x.tx_pos}  ${x.value} sats  ${tokensOf(x)}${x.token_data ? ' cat ' + x.token_data.category.slice(0, 10) : ''}`);
}

const OPERATOR = 'bitcoincash:qrqj0azraqskmsyh8fkaj70p0a8lrw20fcnrhvnvh8';
await probe('OPERATOR (qrqj0azr, published key)', OPERATOR);
await probe('WALLET A MAINNET (campaign)', walletAMainnet);
/* the v4h pool's H-covenant (the holdings lock) + the machine + pool5 — lockings from the records */
console.log('--- scripthash probes (from the recorded lockings) ---');
await probeLocking('v4h MACHINE (aa2073ad…)', 'aa2073ad0a1e681fa123d80754164fd34bdcb0f6ea3c26784b36f6d8778a8b0a945087');
await probeLocking('pool5 (aa20c654…)', 'aa20c654d3e8e7ac8b4229dec4d0948aa8bafe1baad73edda3dd2aa21ab01bcd9d2587');

/* the H-covenant: the holdings locking is decoded from the recorded unshield's out2 (d8a93aa2…) */
try {
    const txHex = await rpc('blockchain.transaction.get', ['d8a93aa2b6250a8d37d3f9ea587a8ae5a1a61e4f662a4f9f56316bc1d4b8b4f6', false]);
    console.log('--- the 2026-11-27 unshield d8a93aa2 retrieved, ' + txHex.length / 2 + 'B — extracting its P2SH32 lockings ---');
    const raw = hexToBin(txHex);
    const found = new Set();
    for (let i = 0; i < raw.length - 35; i++) {
        if (raw[i] === 0xaa && raw[i + 1] === 0x20 && raw[i + 34] === 0x87) found.add(binToHex(raw.slice(i, i + 35)));
    }
    for (const l of found) await probeLocking(`H-covenant/P2SH32 ${l.slice(0, 14)}…`, l);
} catch (e) { console.log('d8a93aa2 probe failed:', String(e).slice(0, 80)); }
process.exit(0);
