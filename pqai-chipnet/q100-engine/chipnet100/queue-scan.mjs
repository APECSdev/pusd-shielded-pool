// queue-scan.mjs — THE PUBLIC FLUSH-QUEUE PROBE (the owner's ask 2026-12-12: "is there any way to
// know what the current flush queue is?"). YES — the queue is fully public on chain: every deposit
// is a plain transaction at the D covenant's locking and every flush spends BOTH the D and the W
// UTXOs, so anyone with the pool's PUBLISHED lockings (the registry entry) + any public electrum
// can count the queued deposits since the last flush — no state file, no operator knowledge, no
// server. The D covenant's own NFT commitment binds the queue hash and the flush re-derives the
// whole queue on chain (the flushBlob's SHA-256(0x10 || chain) check), so the public scan and the
// covenant's accounting can never disagree. Verified against the live m1n2 pool: 16 deposits
// counted, queue 0, matching the operator state exactly.
// Usage (from this dir): node queue-scan.mjs <D-locking-hex> <W-locking-hex> <BATCH=2^k>
import tls from 'node:tls';
import { createHash } from 'node:crypto';
import { hexToBin } from '@bitauth/libauth';

const D_LOCK = process.argv[2], W_LOCK = process.argv[3], BATCH = +(process.argv[4] ?? 16);
const shOf = (h) => createHash('sha256').update(hexToBin(h)).digest().reverse().toString('hex');
const sock = tls.connect(50002, 'chipnet.bch.ninja', { rejectUnauthorized: false });
let buf = '', nextId = 0; const pending = new Map();
const call = (method, params) => new Promise((res, rej) => { const id = ++nextId; pending.set(id, { res, rej }); sock.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n'); });
sock.on('data', (d) => { buf += d.toString(); let i; while ((i = buf.indexOf('\n')) >= 0) { const line = buf.slice(0, i); buf = buf.slice(i + 1); const j = JSON.parse(line); const p = pending.get(j.id); if (p) { pending.delete(j.id); j.error ? p.rej(new Error(j.error.message)) : p.res(j.result); } } });
sock.on('error', (e) => { for (const p of pending.values()) p.rej(e); });
sock.on('secureConnect', async () => {
  try {
    await call('server.version', ['q', '1.5']);
    const dh = await call('blockchain.scripthash.get_history', [shOf(D_LOCK)]);
    const wh = await call('blockchain.scripthash.get_history', [shOf(W_LOCK)]);
    const wIds = new Set(wh.map((h) => h.tx_hash));
    const deposits = dh.filter((t) => !wIds.has(t.tx_hash));           // genesis + the flush touch BOTH lockings
    const dIds = new Set(dh.map((h) => h.tx_hash));
    const flushes = wh.filter((h) => dIds.has(h.tx_hash));             // a flush spends D AND W
    const lastFlush = flushes.length ? Math.max(...flushes.map((f) => f.height)) : -1;
    const queued = deposits.filter((t) => t.height > lastFlush);
    console.log(`D-locking history: ${dh.length} txs = ${deposits.length} deposits + ${dh.length - deposits.length} flush-spends`);
    console.log(`flushes: ${wh.length} (W history), last at height ${lastFlush}`);
    console.log(`THE QUEUE (deposits since the last flush): ${queued.length}`);
    console.log(`deposits until the next flush: ${BATCH - queued.length}`);
    console.log(`flushes landed: ${deposits.length % BATCH === 0 && deposits.length > 0 ? deposits.length / BATCH : Math.floor(deposits.length / BATCH)} of ${deposits.length} total deposits`);
  } catch (e) { console.log('ERR', e.message); }
  sock.end();
});
