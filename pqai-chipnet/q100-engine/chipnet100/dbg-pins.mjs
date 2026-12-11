// dbg-pins.mjs — the three CODE-part hash pins in R vs SHA256(pg.code[i]) for the dbg's spendPair pg
import {readFileSync} from 'node:fs';
import {readVector} from '../../pq-stark-batch/onchain/layoutn.mjs';
import {vkxA} from '../r100/modela100.mjs';
import {makePlanA, programA, spendPair} from '../r100/layouta100.mjs';
import {wSpend100} from '../r100/pool100.mjs';
import {ringRoot, sha256} from '../w/smt.mjs';
import {ctxOf} from '../r/ctx.mjs';
import {WState, makePoolD} from '../d100/dpool100.mjs';
import {hexToBin, binToHex, instantiateSecp256k1, hash160} from '@bitauth/libauth';

const S = JSON.parse(readFileSync('dry-state.json', 'utf8'));
const sec = JSON.parse(readFileSync('../chipnet/pqai-ops-wallet.json', 'utf8'));
const v = readVector('./pqai100-proof-note3-root0.json');
const pis = v.public_values.flat().map(BigInt);
const vk = vkxA(v);
const THR = hexToBin(S.threadCategory).reverse();
const CAT = hexToBin(S.poolCategory).reverse();
const plan = { ...makePlanA(vk, [[2,2,2],[2,2,2],[2,2,2],[2,2,2]], { nc: 3, ctx: 'witness', w: true, pair: true }), thread: { category: THR } };
const secp = await instantiateSecp256k1();
const PUB = secp.derivePublicKeyCompressed(hexToBin(sec.privateKeyHex.replace(/^0x/, '')));
const H160 = await hash160(PUB);
const payouts = [{ lockingBytecode: Uint8Array.from([0x76, 0xa9, 0x14, ...H160, 0x88, 0xac]), valueSatoshis: 65_000n }];
const w = new WState(); w.keys = S.wState.keys.map(BigInt); w.slots = S.wState.slots.map((x) => Buffer.from(x, 'hex')); w.epoch = S.wState.epoch;
const st = { keys: w.keys, slots: w.slots, histRoot: ringRoot(w.slots), epoch: w.epoch, value: BigInt(S.wValue), outpoint: hexToBin(S.wOutpoint.txid), index: S.wOutpoint.vout };
const pool = makePoolD({ CAT, R: hexToBin(S.pool.R), nIn: 9, wIdx: 8, D: 100_000n, FEE: 10_000n });
const ws = wSpend100(pool, st, pis.slice(0, 5), pis.slice(5, 10));
const sp = spendPair(vk, plan, Buffer.from(v.proofs[0].proof_hex, 'hex'), Buffer.from(v.proofs[1].proof_hex, 'hex'), pis, [ws.out0, ...payouts], { w: ws.w, gen: { padBlobs: true, nodeCategory: THR, pool: CAT } });
console.log('spendPair internal R:', sp.pg.redeem.length, 'B sha', binToHex(sha256(sp.pg.redeem)).slice(0, 16));
console.log('driver S.pool.R    :', hexToBin(S.pool.R).length, 'B sha', binToHex(sha256(hexToBin(S.pool.R))).slice(0, 16));
console.log('same R?', binToHex(sha256(sp.pg.redeem)) === binToHex(sha256(hexToBin(S.pool.R))));
console.log('pins in the internal R:');
const R = sp.pg.redeem;
let idx = 0;
for (const pin of [binToHex(sha256(sp.pg.code[0])), binToHex(sha256(sp.pg.code[1])), binToHex(sha256(sp.pg.code[2]))]) {
  console.log(`  code[${idx}] sha ${pin.slice(0, 16)}… in-R:`, binToHex(R).includes(pin) ? 'YES' : 'NO');
  idx++;
}
console.log('pg.code lens:', sp.pg.code.map((c) => c.length).join('/'));
console.log('tx3 source lockings all == p2sh32(internal R)?', sp.txs[3].sourceOutputs.map((o) => binToHex(o.lockingBytecode)).map((l) => l === binToHex(Uint8Array.from([0xaa, 0x20, ...sha256(sp.pg.redeem), 0x87]))).join(','));
// the official-vector control: same plan, the OFFICIAL pis/proofs, the synthetic ring — does IT pass?
const v0 = readVector('../prover/vectors/Q100/m1q100-pair-0-Q128.json');
const pis0 = v0.public_values.flat().map(BigInt);
const pg0 = programA(vk, pis0, plan, { padBlobs: true, nodeCategory: THR, pool: CAT });
console.log('control: official-pis pg.code shas:', pg0.code.map((c) => binToHex(sha256(c)).slice(0, 12)).join(' '));
console.log('control: my-pis pg.code shas      :', sp.pg.code.map((c) => binToHex(sha256(c)).slice(0, 12)).join(' '));
