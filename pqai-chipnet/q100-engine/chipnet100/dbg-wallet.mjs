// dbg-wallet.mjs — reproduce the deposit fund walletTx arithmetic
import {readFileSync} from 'node:fs';
const S = JSON.parse(readFileSync('dry-state.json', 'utf8'));
const DRY_POOL = 10_000_000n;
const DEPOSIT_FUND = 113_500n;
const utxos = [{ txid: 'ec'.repeat(32), vout: 0, value: DRY_POOL }];
const need = 16n * DEPOSIT_FUND + 30_000n;
const pick = (us, nd) => { const out = []; let acc = 0n; for (const u of us) { if (acc >= nd) break; out.push(u); acc += u.value; } return { out, acc }; };
const { out } = pick(utxos, need);
console.log('picked:', out.length, 'UTXOs summing', out.reduce((s, u) => s + u.value, 0n).toString());
const outputs = Array.from({ length: 16 }, () => ({ valueSatoshis: DEPOSIT_FUND }));
const inSum = out.reduce((s, u) => s + u.value, 0n);
const outSum = outputs.reduce((s, o) => s + o.valueSatoshis, 0n);
console.log('inSum:', inSum.toString(), 'outSum:', outSum.toString());
let change = inSum - outSum - 1000n;
console.log('initial change:', change.toString());
