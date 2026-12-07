// faucet-claim-bls.mjs — claim chipnet sats from the chipnet.bch.ninja PoW faucet.
// The API (live-probed 2026-12-07): POST /api/challenge {address, sats: STRING} →
// {id, payload, target, expectedHashes}; grind sha256(`${payload}:${nonce}`) until the
// hex digest < target; POST /api/claim {id, nonce} → the funding txid.
//   node faucet-claim-bls.mjs /root/bls-test/bls-wallet.json 200000
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';

const SECRETS = process.argv[2] ?? '/root/bls-test/bls-wallet.json';
const SATS = process.argv[3] ?? '200000';
const { address } = JSON.parse(readFileSync(SECRETS, 'utf8'));

const post = async (path, body) => {
    const r = await fetch('https://chipnet.bch.ninja' + path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
    const t = await r.text();
    try { return JSON.parse(t); } catch { throw new Error(path + ' non-JSON: ' + t.slice(0, 200)); }
};

const ch = await post('/api/challenge', { address, sats: String(SATS) });
if (ch.error) throw new Error('challenge rejected: ' + JSON.stringify(ch));
console.log(`challenge id ${ch.id} · target ${ch.target.slice(0, 16)}… · ~${ch.expectedHashes} hashes expected`);
const target = BigInt('0x' + ch.target);
const t0 = Date.now();
let nonce = 0;
for (;;) {
    const digest = BigInt('0x' + createHash('sha256').update(`${ch.payload}:${nonce}`).digest('hex'));
    if (digest <= target) break;
    nonce++;
}
console.log(`solved in ${nonce} nonces (${((Date.now() - t0) / 1000).toFixed(1)}s)`);
const claim = await post('/api/claim', { payload: ch.payload, signature: ch.signature, nonce: String(nonce) });
console.log('claim:', JSON.stringify(claim).slice(0, 400));
if (claim.error) process.exit(1);
