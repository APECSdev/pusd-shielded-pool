// fleet-scan.mjs — THE FLEET QUEUE-VISIBILITY TABLE. The lockings are READ OFF EACH POOL'S
// GENESIS TX ON CHAIN (the authority — covenants pin their successors; derived lockings can
// differ). Public chain only: anyone with the registry lockings + any electrum reads the queue.
import tls from 'node:tls';
import { createHash } from 'node:crypto';
import { hexToBin } from '@bitauth/libauth';
const GEN = ['636538feef663a44ff84b691aeeac34bf34a4bf95e56923c9b666e09b7aa19c7',
             '892b248d802d94a6889be76dd1e3f44bde25a3af343bfc51ccb97596662dd794',
             '1971f8d612e7b33b2e74f974c2db77601406bec6486b9ff27ab6286b2a4747c2',
             'ecb1c82319e93a4753912bbe5c22ea75fd9161cccb276d86b1caa4df3561f409',
             'ac413b3782b8f6ef01a6c3f32684bafc13e98f7bb77d5a98a4d9603a36a5d681',
             '8ff689cde95f4f497068d56f9be9bad4228b9750d2536031b84d144d729a7143',
             '8ca7a6443fa1e331d4321d49fdad00571df92632c0e0aca2b6a742a1158302d0'];
const D_SATS = [10000, 50000, 100000, 500000, 1000000, 5000000, 10000000];
const BATCH = 8;
const shOf = (h) => createHash('sha256').update(hexToBin(h)).digest().reverse().toString('hex');
const sock = tls.connect(50002, 'chipnet.bch.ninja', { rejectUnauthorized: false });
let buf = '', nextId = 0; const pending = new Map();
const call = (method, params) => new Promise((res, rej) => { const id = ++nextId; pending.set(id, { res, rej }); sock.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n'); });
sock.on('data', (d) => { buf += d.toString(); let i; while ((i = buf.indexOf('\n')) >= 0) { const j = JSON.parse(buf.slice(0, i)); buf = buf.slice(i + 1); const p = pending.get(j.id); if (p) { pending.delete(j.id); j.error ? p.rej(new Error(j.error.message)) : p.res(j.result); } } });
sock.on('secureConnect', async () => {
  try {
    await call('server.version', ['q', '1.5']);
    console.log('tier | D (sats)     | queued | until flush | flushes | last flush h | D-locking (the registry value)');
    console.log('----+--------------+--------+-------------+---------+--------------+------------------------------');
    for (let i = 0; i < 7; i++) {
      const g = await call('blockchain.transaction.get', [GEN[i], true]);
      const dLock = g.vout[0].scriptPubKey.hex, wLock = g.vout[1].scriptPubKey.hex;
      const dHist = await call('blockchain.scripthash.get_history', [shOf(dLock)]);
      const wHist = await call('blockchain.scripthash.get_history', [shOf(wLock)]);
      const wIds = new Set(wHist.map((h) => h.tx_hash));
      const nDep = dHist.filter((t) => !wIds.has(t.tx_hash)).length;   // pure deposits (genesis/flushes touch BOTH)
      const dIds = new Set(dHist.map((h) => h.tx_hash));
      const both = wHist.filter((h) => dIds.has(h.tx_hash));           // genesis + the flushes
      const nFlush = both.length ? both.length - 1 : 0;
      const queued = nDep - nFlush * BATCH;
      const last = both.length ? Math.max(...both.map((f) => f.height)) : '—';
      console.log(`  ${i + 1}  | ${String(D_SATS[i]).padStart(12)} | ${String(queued).padStart(6)} | ${String(BATCH - queued).padStart(11)} | ${String(nFlush).padStart(7)} | ${String(last).padStart(12)} | ${dLock.slice(0, 20)}…`);
    }
  } catch (e) { console.error(e.message); process.exit(1); }
  sock.end();
});
