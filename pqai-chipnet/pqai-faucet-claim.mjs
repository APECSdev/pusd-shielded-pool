// pqai-faucet-claim.mjs — fund the PQAI chipnet ops wallet from the chipnet.bch.ninja PoW faucet.
// API (live-probed 2026-12-07, faucet-claim-bls.mjs): POST /api/challenge {address, sats: STRING} →
// {id, payload, target, expectedHashes}; grind sha256(`${payload}:${nonce}`) < target; POST /api/claim.
//   node pqai-faucet-claim.mjs <wallet.json> <sats> <count>
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';

const SECRETS = process.argv[2] ?? './pqai-ops-wallet.json';
const SATS = process.argv[3] ?? '200000';
const COUNT = +(process.argv[4] ?? 1);
const { address } = JSON.parse(readFileSync(SECRETS, 'utf8'));

const post = async (path, body) => {
  const r = await fetch('https://chipnet.bch.ninja' + path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
  const t = await r.text();
  try { return JSON.parse(t); } catch { throw new Error(path + ' non-JSON: ' + t.slice(0, 200)); }
};

for (let c = 1; c <= COUNT; c++) {
  const ch = await post('/api/challenge', { address, sats: String(SATS) });
  if (ch.error) throw new Error('challenge rejected: ' + JSON.stringify(ch));
  const target = BigInt('0x' + ch.target);
  const t0 = Date.now();
  let nonce = 0;
  for (;;) {
    const digest = BigInt('0x' + createHash('sha256').update(`${ch.payload}:${nonce}`).digest('hex'));
    if (digest <= target) break;
    nonce++;
  }
  console.log(`claim ${c}/${COUNT}: challenge ${ch.id} solved in ${nonce} nonces (${((Date.now() - t0) / 1000).toFixed(1)}s)`);
  const claim = await post('/api/claim', { payload: ch.payload, signature: ch.signature, nonce: String(nonce) });
  console.log('  claim:', JSON.stringify(claim).slice(0, 300));
  if (claim.error) { console.error('FAUCET ERROR — stopping'); process.exit(1); }
  if (c < COUNT) await new Promise((r) => setTimeout(r, 3000));
}
console.log('done');
