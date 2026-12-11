// dbg-r.mjs — the R (177 B) disassembly: identify the OP_EQUALVERIFY at byte 140
import {readFileSync} from 'node:fs';
import {hexToBin} from '@bitauth/libauth';

const S = JSON.parse(readFileSync('dry-state.json', 'utf8'));
const R = hexToBin(S.pool.R);
const NAMES = {0x51: 'OP_1', 0x52: 'OP_2', 0x53: 'OP_3', 0x54: 'OP_4', 0x7a: 'OP_EQUALVERIFY', 0x87: 'OP_EQUAL', 0x69: 'OP_VERIFY', 0x75: 'OP_DROP', 0x66: 'OP_RIPEMD160', 0xa9: 'OP_HASH160', 0xa8: 'OP_SHA256', 0xaa: 'OP_HASH256', 0xac: 'OP_CHECKSIG', 0x76: 'OP_DUP', 0xa7: 'OP_EQUAL?', 0x00: 'OP_0'};
let ip = 0;
const out = [];
while (ip < R.length) {
  const b = R[ip];
  if (b === 0x4c) { const n = R[ip + 1]; out.push(`${ip}: PUSHDATA1 ${n}B [${Buffer.from(R.slice(ip + 2, ip + 2 + n)).toString('hex').slice(0, 40)}]`); ip += 2 + n; continue; }
  if (b === 0x4d) { const n = R[ip + 1] | (R[ip + 2] << 8); out.push(`${ip}: PUSHDATA2 ${n}B [${Buffer.from(R.slice(ip + 3, ip + 3 + n)).toString('hex').slice(0, 40)}]`); ip += 3 + n; continue; }
  if (b >= 0x01 && b <= 0x4b) { out.push(`${ip}: PUSH ${b}B [${Buffer.from(R.slice(ip + 1, ip + 1 + b)).toString('hex')}]`); ip += 1 + b; continue; }
  out.push(`${ip}: ${NAMES[b] ?? 'OP_' + b.toString(16).padStart(2, '0')}`);
  ip++;
}
console.log(out.join('\n'));
