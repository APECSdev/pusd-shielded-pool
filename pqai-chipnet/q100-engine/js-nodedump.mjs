// per-node value dump of the modeln100 AIR eval (the JS reference)
import {readVector} from '../../pq-stark-batch/onchain/layoutn.mjs';
import {lenientParseN, transcriptN, proofConstsN, leNum, inv} from './modeln100.mjs';
import {vkxA} from './modela100.mjs';
const v = readVector(process.argv[2]);
const pis = v.public_values.flat().map(BigInt);
const P = (v.kind === 'pair') ? v.proofs[Number(process.argv[3] ?? 0)] : v;
const vec = (v.kind === 'pair') ? {...v, proof_hex: P.proof_hex, set: P.set} : v;
const vk = vkxA(vec);
const F = vk.F, I = vk.inst[0];
const pr = lenientParseN(Buffer.from(P.proof_hex, 'hex'), vk);
const t = transcriptN(vk, pr, pis, P.ds);
const c = proofConstsN(vk, pr, t);
const E8 = 24;
const valAt = (k) => Array.from({length: 3}, (_, cn) => leNum(pr.OOD.subarray(k * E8 + 8 * cn, k * E8 + 8 * cn + 8)));
const zN = F.pow(c.zeta, I.n), zh = F.sub(zN, F.one());
const D1 = F.sub(c.zeta, F.one()), D2 = F.sub(c.zeta, F.lift(inv(I.gN))), Dd = F.mul(D1, D2);
const per = I.periodic.map(({lm, coef}) => { const y = F.pow(c.zeta, 1n << BigInt(I.logN - lm)); let acc = F.zero(); for (let k = coef.length - 1; k >= 0; k--) acc = F.add(F.mul(acc, y), F.lift(coef[k])); return acc; });
const s = I.scale, val = [];
const up = (x, k) => { for (let j = 0; j < k; j++) x = F.mul(x, Dd); return x; };
I.dag.nodes.forEach((nd, k) => {
  switch (nd.op) {
    case "main": val[k] = valAt((nd.row === 0 ? I.ov.tl : I.ov.tn) + nd.col); break;
    case "periodic": val[k] = per[nd.col]; break;
    case "public": val[k] = F.lift(pis[I.pubOff + nd.col]); break;
    case "const": val[k] = F.lift(BigInt(nd.v)); break;
    case "is_first_row": val[k] = F.mul(zh, D2); break;
    case "is_last_row": val[k] = F.mul(zh, D1); break;
    case "is_transition": val[k] = F.mul(Dd, D2); break;
    case "add": val[k] = F.add(up(val[nd.a], s[k] - s[nd.a]), up(val[nd.b], s[k] - s[nd.b])); break;
    case "sub": val[k] = F.sub(up(val[nd.a], s[k] - s[nd.a]), up(val[nd.b], s[k] - s[nd.b])); break;
    case "mul": val[k] = F.mul(val[nd.a], val[nd.b]); break;
    case "neg": val[k] = F.neg(val[nd.a]); break;
  }
});
let lhs = F.zero();
for (const cn of I.dag.constraints) lhs = F.add(F.mul(lhs, t.alpha), up(val[cn.node], I.maxScale - s[cn.node]));
const recomp = (vals) => vals.reduce((a, x, k) => F.add(a, F.mul(x, F.basis(k))), F.zero());
let q = F.zero();
for (let k = 0; k < I.C; k++) { let zp = F.lift(I.zpConst[k]); for (let j = 0; j < I.C; j++) if (j !== k) zp = F.mul(zp, F.sub(F.smul(zN, I.kc[j]), F.one())); q = F.add(q, F.mul(zp, recomp([0,1,2].map((m) => valAt(I.ov.ch[k] + m))))); }
const rhs = up(F.mul(q, zh), I.maxScale);
const lane = (x) => Array.isArray(x) ? x.map(String).join(',') : String(x);
for (const [k, nd] of I.dag.nodes.entries()) console.log(`node ${k} ${nd.op} s${s[k]} ${lane(val[k])}`);
console.log('LHS', lane(lhs));
console.log('RHS', lane(rhs));
console.log('per', per.map(lane).join(' | '));
console.log('zh', lane(zh), 'dd', lane(Dd));
