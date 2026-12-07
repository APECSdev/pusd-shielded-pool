// role2-op-witness-bls.mjs — generate + prove the REAL pool-action witness for the
// BLS12-381 role-2 pool (pool4_bls12381.circom, the frozen ceremony zkey).
//
// role2-op-witness-v3.mjs ported to BLS12-381 — the deltas:
//   - the BLS Poseidon (poseidon-bls12381.mjs — the ceremony-pinned constants) instead of
//     circomlibjs; the zero ladder is the BLS tree's (zh_bls12381.json, cross-checked);
//   - NO BabyJubJub: ownerPub is a plain Fr element in this circuit (the overnight port's
//     measured fact — zero in-circuit EC ops), so out-note ownerPubs are fresh field
//     elements and the in-note records carry them verbatim;
//   - the secrets (nk, rho, r) are uniform elements of the BLS scalar field
//     r = 0x73eda753…00000001;
//   - the zkey = the THREE-CONTRIBUTION ceremony chain's pool4_bls_final.zkey
//     (sha256 757882be…, the closed ceremony) + the frozen wasm (369ae198…).
// Everything else — the deposit/transfer/unshield scenarios, the append witness, the
// R2/R3 fixes, the SHA256 nullifier SMT (D=254) walk data with 4/4 mirror checks, the
// op JSON shape — carries over VERBATIM (curve-independent).
//
// Usage (VPS, from the bench dir /root/bls-test/g16cs-bench/chunked/bls12-381/bls-native-sound/):
//   node role2-op-witness-bls.mjs --action deposit   --amount N
//   node role2-op-witness-bls.mjs --action transfer  --in 0,1
//   node role2-op-witness-bls.mjs --action unshield --amount N --in 0,1
//   add --no-prove for the witness only.
// Defaults: state /root/bls-test/bls-pool-state.json · op /root/bls-test/bls-op.json ·
// wasm build_bls/pool4_bls12381_js/pool4_bls12381.wasm · zkey pool4_bls_final.zkey.
import * as snarkjs from 'snarkjs';
import { readFileSync, writeFileSync } from 'fs';
import { createHash } from 'node:crypto';
import { poseidonBls, zeroLadder } from '../../../../sweep-ws/poseidon-bls12381.mjs';

const argOf = (n, d) => { const i = process.argv.indexOf(n); return i >= 0 ? process.argv[i + 1] : d; };
const ACTION = argOf('--action', 'transfer');
const AMOUNT = BigInt(argOf('--amount', '1000'));
const IN_IDX = ACTION === 'deposit' ? [] : (argOf('--in', '0,1')).split(',').map(Number);
const OUTS = argOf('--outs', '');
const SEED = argOf('--seed', '');
const STATE = argOf('--state', '/root/bls-test/bls-pool-state.json');
const OUT = argOf('--out', '/root/bls-test/bls-op.json');
const WASM = argOf('--wasm', '/root/bls-test/build_bls/pool4_bls12381_js/pool4_bls12381.wasm');
const ZKEY = argOf('--zkey', '/root/bls-test/pool4_bls_final.zkey');
const NO_PROVE = process.argv.includes('--no-prove');

const be32 = (bi) => { const b = Buffer.alloc(32, 0); let x = BigInt(bi); for (let i = 31; i >= 0 && x > 0n; i--) { b[i] = Number(x & 0xffn); x >>= 8n; } return b; };
const le32 = (bi) => Buffer.from(be32(bi).reverse());           // the carrier's 32-B LE VM-number form
function actionHashSHA256(nf0, nf1, cm0, cm1, cm2, pvAbs, pvSign, category, newRoot) {
    const pre = Buffer.concat([be32(nf0), be32(nf1), be32(cm0), be32(cm1), be32(cm2), be32(pvAbs), be32(pvSign), be32(category), be32(newRoot)]);
    const h = createHash('sha256').update(pre).digest(); h[0] &= 0x1f; return BigInt('0x' + h.toString('hex'));
}
function bigIntToVmNumber(value) { let v = BigInt(value); if (v === 0n) return new Uint8Array(0); const neg = v < 0n; if (neg) v = -v; const b = []; while (v > 0n) { b.push(Number(v & 0xffn)); v >>= 8n; } if (b[b.length - 1] & 0x80) b.push(neg ? 0x80 : 0); else if (neg) b[b.length - 1] |= 0x80; return Uint8Array.from(b); }

const TREE_DEPTH = 20;
const H = (...xs) => poseidonBls(xs);                            // the BLS Poseidon (BigInt in, BigInt out)
const commit = (v, o, rho, r) => H(v, o, rho, r), nullifier = (nk, rho) => H(nk, rho);
const zeros = zeroLadder(TREE_DEPTH);
/* self-check: the ladder MUST equal the frozen circuit's zh_bls12381.json values */
const ZH20_PINNED = 4114431861717178184197895769374077586304410975344107986503971619477680900247n;
if (zeros[20] !== ZH20_PINNED) throw new Error(`BLS zero-ladder mismatch at zh[20]: ${zeros[20]} != ${ZH20_PINNED}`);
function merklePath(leaves, index) { const pe = [], pb = []; let idx = index, cur = new Map(leaves.map((v, i) => [i, v]));
    for (let d = 0; d < TREE_DEPTH; d++) { const s = idx % 2 === 0 ? idx + 1 : idx - 1; pe.push(cur.get(s) ?? zeros[d]); pb.push(idx % 2);
        const nx = new Map(), ks = new Set([...cur.keys()].map((k) => k >> 1)); ks.add(idx >> 1);
        for (const k of ks) nx.set(k, H(cur.get(2 * k) ?? zeros[d], cur.get(2 * k + 1) ?? zeros[d])); cur = nx; idx >>= 1; }
    return { pathElements: pe, pathBits: pb, root: cur.get(0) ?? zeros[TREE_DEPTH] }; }

/* ── the hook-level nullifier SMT (SHA256, D=254) — JS mirror + walk data (curve-independent) ── */
const NULL_D = 254;
const sha = (b) => createHash('sha256').update(b).digest();
const szh = [Buffer.alloc(32)];
for (let i = 1; i <= NULL_D; i++) szh.push(sha(Buffer.concat([szh[i - 1], szh[i - 1]])));
const EMPTY_NULL_ROOT = szh[NULL_D];
const MARKER = Buffer.from([1, ...Array(31).fill(0)]);           // the spent leaf (32 B, NOT a 1-B OP_0)
const bitOf = (key, i) => (key[i >> 3] >> (i & 7)) & 1;
function makeSmt(keyHexes) {
    const S = keyHexes.map((h) => Buffer.from(h, 'hex'));
    const memo = new Map();
    function subtree(mk, h) {
        const id = mk.toString('hex') + '|' + h;
        if (memo.has(id)) return memo.get(id);
        let any = false;
        for (const k of S) { let agree = true; for (let b = h; b < NULL_D; b++) if (bitOf(k, b) !== bitOf(mk, b)) { agree = false; break; } if (agree) { any = true; break; } }
        let r;
        if (!any) r = szh[h];
        else if (h === 0) r = MARKER;
        else {
            const mk0 = Buffer.from(mk); mk0[(h - 1) >> 3] &= ~(1 << ((h - 1) & 7)) & 0xff;
            const mk1 = Buffer.from(mk); mk1[(h - 1) >> 3] |= 1 << ((h - 1) & 7);
            r = sha(Buffer.concat([subtree(mk0, h - 1), subtree(mk1, h - 1)]));
        }
        memo.set(id, r);
        return r;
    }
    const rootOf = () => subtree(Buffer.alloc(32), NULL_D);
    function siblingsFor(k) {
        const sib = [];
        for (let i = 0; i < NULL_D; i++) { const mk = Buffer.from(k); mk[i >> 3] ^= 1 << (i & 7); sib.push(subtree(mk, i)); }
        return sib;
    }
    function walk(leaf, key, sibs) {
        let cur = leaf;
        for (let i = 0; i < NULL_D; i++) {
            const bit = bitOf(key, i);
            const left = bit ? sibs[i] : cur;
            const right = bit ? cur : sibs[i];
            cur = sha(Buffer.concat([left, right]));
        }
        return cur;
    }
    return { rootOf, siblingsFor, walk, keys: S };
}

/* ── the deployed pool state ── */
const state = JSON.parse(readFileSync(STATE, 'utf8'));
const assetCategory = BigInt('0x' + (state.assetCategory ?? state.category));
const catHi = assetCategory >> 128n, catLo = assetCategory & ((1n << 128n) - 1n);
const oldRoot = BigInt(state.pool.root);
const leaves = state.pool.leaves.map(BigInt);
const balance = BigInt(state.pool.balance);
const spentKeys = state.nullSet ?? [];
const smt = makeSmt(spentKeys);
const nullSetRoot = smt.rootOf();

/* ── the secrets: uniform elements of the BLS scalar field (no BabyJub — ownerPub is plain Fr) ── */
const R_BLS = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001n;
const modr = (x) => ((x % R_BLS) + R_BLS) % R_BLS;
const rng = (seed) => { let c = 0; return () => BigInt('0x' + createHash('sha256').update(`${seed}:${c++}`).digest('hex')); };
const rnd = rng(`bls-op-${state.deployTxid ?? 'genesis'}-${ACTION}-${AMOUNT}${SEED ? '-' + SEED : ''}`);

let inNotes, nks, inPathEls, inPathBits, isDeposit;
if (ACTION === 'deposit') {
    /* the onboarding path: phantom in-notes (value 0, fresh secrets); the circuit
       gates membership off (isDeposit=1) and pins both values to zero. */
    isDeposit = 1n;
    inNotes = [0, 1].map(() => ({ value: 0n, ownerPub: modr(rnd()), rho: modr(rnd()), r: modr(rnd()), nk: modr(rnd()) }));
    nks = inNotes.map((n) => n.nk);
    inPathEls = [Array(TREE_DEPTH).fill(0n), Array(TREE_DEPTH).fill(0n)];   // unused, boolean-safe
    inPathBits = [Array(TREE_DEPTH).fill(0), Array(TREE_DEPTH).fill(0)];
} else {
    isDeposit = 0n;
    const inRecs = IN_IDX.map((ix) => state.pool.notes.find((n) => Number(n.index) === ix));
    if (inRecs.some((r) => !r)) throw new Error('no recorded note at tree index ' + IN_IDX.join('/') + ' — indices are TREE positions');
    if (inRecs.length !== 2) throw new Error('the circuit spends exactly 2 in-notes');
    inNotes = inRecs.map((rec) => ({ value: BigInt(rec.note.value), ownerPub: BigInt(rec.note.ownerPub), rho: BigInt(rec.note.rho), r: BigInt(rec.note.r) }));
    nks = inRecs.map((rec) => BigInt(rec.nk));
    const inCms = inNotes.map((n) => commit(n.value, n.ownerPub, n.rho, n.r));
    inCms.forEach((cm, i) => { if (cm !== leaves[IN_IDX[i]]) throw new Error(`in-note ${i} commitment mismatch vs recorded leaf`); });
    if (merklePath(leaves, IN_IDX[0]).root !== oldRoot) throw new Error('recorded leaves do not fold to the recorded pool root');
    const p0 = merklePath(leaves, IN_IDX[0]), p1 = merklePath(leaves, IN_IDX[1]);
    inPathEls = [p0.pathElements, p1.pathElements];
    inPathBits = [p0.pathBits, p1.pathBits];
}

/* action: pv/sign + out-note values under the conservation law */
let pv, sign;
if (ACTION === 'deposit' || ACTION === 'shield') { pv = AMOUNT; sign = 0n; }
else if (ACTION === 'transfer') { pv = 0n; sign = 0n; }
else if (ACTION === 'unshield') { pv = AMOUNT; sign = 1n; }
else throw new Error('unknown action ' + ACTION);
const inSum = inNotes.reduce((a, n) => a + n.value, 0n);
const outSum = inSum + (sign ? -pv : pv);
if (outSum < 0n) throw new Error(`underfunded unshield: notes hold ${inSum}, requested ${pv}`);

const out0v = outSum * 2n / 5n, out1v = outSum * 3n / 10n, out2v = outSum - out0v - out1v;
const split = OUTS ? OUTS.split(',').map((x) => BigInt(x.trim())) : [out0v, out1v, out2v];
if (split.length !== 3) throw new Error('--outs needs exactly three comma-separated values');
if (split.some((v) => v < 0n)) throw new Error('--outs values must be non-negative');
if (split.reduce((a, v) => a + v, 0n) !== outSum) throw new Error(`--outs must sum to the conservation outSum ${outSum}, got ${split.reduce((a, v) => a + v, 0n)}`);

/* fresh out-note secrets (seeded — recorded in the op JSON so follow-up ops can spend them) */
const outNotes = [0, 1, 2].map((i) => { const nk = modr(rnd()); const v = split[i];
    return { value: v, ownerPub: modr(rnd()), rho: modr(rnd()), r: modr(rnd()), nk }; });
const cm = outNotes.map((n) => commit(n.value, n.ownerPub, n.rho, n.r));
cm.forEach((c, i) => { if (leaves.includes(c)) throw new Error(`out-note ${i} commitment is already a leaf — pass --seed to derive fresh secrets`); });

/* ── the append witness (pool4_bls12381): three sequential frontier inserts ── */
const appendIndex = leaves.length;
const appendSiblings = [];
let treeLeaves = [...leaves];
for (let k = 0; k < 3; k++) {
    const slot = appendIndex + k;
    const p = merklePath(treeLeaves, slot);
    appendSiblings.push(p.pathElements);
    const curRoot = merklePath(treeLeaves, 0).root;
    if (p.root !== curRoot) throw new Error(`append ${k} old-walk does not fold to the current tree root`);
    if (k === 0 && curRoot !== oldRoot) throw new Error('append 0 fold != the stored pool root');
    for (let d = 0; d < TREE_DEPTH; d++) {
        const bit = (slot >> d) & 1;
        const isZh = p.pathElements[d] === zeros[d];
        if (bit === 0 && !isZh) throw new Error(`append ${k} level ${d}: bit=0 but sibling != zh — the slot is not the frontier`);
        if (bit === 1 && isZh) throw new Error(`append ${k} level ${d}: bit=1 but sibling == zh — the left neighbor is empty (hole)`);
    }
    treeLeaves.push(cm[k]);
}
const newLeaves = [...leaves, ...cm];
const newMerkleRoot = merklePath(newLeaves, 0).root;

/* ── the nullifiers + the R2 fix ── */
const nf0 = nullifier(nks[0], inNotes[0].rho), nf1 = nullifier(nks[1], inNotes[1].rho);
if (nf0 === nf1) throw new Error('nf0 == nf1 — the v3 circuit forbids nullifier doubling');
const kA = le32(nf0), kB = le32(nf1);
if (Buffer.compare(kA, kB) === 0) throw new Error('SMT key collision (nf0 == nf1)');

/* ── the SMT walk data for the hook's nullifier-data inputs ── */
const sibsA = smt.siblingsFor(kA);
if (Buffer.compare(smt.walk(Buffer.alloc(32), kA, sibsA), nullSetRoot) !== 0) throw new Error('SMT old-walk A does not fold to the stored nullSetRoot (key already spent?)');
const midRoot = smt.walk(MARKER, kA, sibsA);
const smtAfterA = makeSmt([...spentKeys, kA.toString('hex')]);
if (Buffer.compare(smtAfterA.rootOf(), midRoot) !== 0) throw new Error('midRoot mismatch (walk vs tree)');
const sibsB = smtAfterA.siblingsFor(kB);
if (Buffer.compare(smtAfterA.walk(Buffer.alloc(32), kB, sibsB), midRoot) !== 0) throw new Error('SMT old-walk B does not fold to midRoot (key already spent?)');
const finalNullRoot = smtAfterA.walk(MARKER, kB, sibsB);
const smtAfterB = makeSmt([...spentKeys, kA.toString('hex'), kB.toString('hex')]);
if (Buffer.compare(smtAfterB.rootOf(), finalNullRoot) !== 0) throw new Error('finalNullRoot mismatch (walk vs tree)');

/* ── the witness ── */
const actionHash = actionHashSHA256(nf0, nf1, cm[0], cm[1], cm[2], pv, sign, assetCategory, newMerkleRoot);
const input = { merkleRoot: oldRoot.toString(), actionHash: actionHash.toString(),
    nf: [nf0.toString(), nf1.toString()], cm: cm.map(String),
    publicValueAbs: pv.toString(), publicValueSign: sign.toString(), assetCategoryHi: catHi.toString(), assetCategoryLo: catLo.toString(),
    newMerkleRoot: newMerkleRoot.toString(),
    isDeposit: isDeposit.toString(), appendIndex: appendIndex.toString(),
    appendSiblings: appendSiblings.map((s) => s.map(String)),
    inValue: inNotes.map((n) => n.value.toString()), inOwnerPub: inNotes.map((n) => n.ownerPub.toString()),
    inRho: inNotes.map((n) => n.rho.toString()), inR: inNotes.map((n) => n.r.toString()), nk: nks.map(String),
    inPathElements: inPathEls.map((p) => p.map(String)), inPathBits: inPathBits.map((p) => p.map(String)),
    outValue: outNotes.map((n) => n.value.toString()), outOwnerPub: outNotes.map((n) => n.ownerPub.toString()),
    outRho: outNotes.map((n) => n.rho.toString()), outR: outNotes.map((n) => n.r.toString()) };

console.log(`${ACTION} pv=${pv} sign=${sign} isDeposit=${isDeposit} · inSum=${inSum} → out ${split[0]}+${split[1]}+${split[2]}`);
console.log(`append: index ${appendIndex} → ${appendIndex + 2} · newRoot ${newMerkleRoot.toString().slice(0, 18)}…`);
console.log(`null set: root ${nullSetRoot.toString('hex').slice(0, 16)}… → mid ${midRoot.toString('hex').slice(0, 16)}… → final ${finalNullRoot.toString('hex').slice(0, 16)}… (4/4 walks verified)`);

if (NO_PROVE) {
    const jsonStringify = (o) => JSON.stringify(o, (k, v) => (typeof v === 'bigint' ? v.toString() : v), 2);
    writeFileSync(OUT, JSON.stringify(input, null, 1));
    writeFileSync(OUT + '.full', jsonStringify({ action: ACTION, pv: pv.toString(), sign: sign.toString(), isDeposit: isDeposit.toString(), outNotes,
        newRoot: newMerkleRoot.toString(), newLeaves: newLeaves.map(String), appendIndex, inIdx: IN_IDX, balanceBefore: balance.toString(),
        nullSet: { sibsA: sibsA.map((s) => s.toString('hex')), midRoot: midRoot.toString('hex'), sibsB: sibsB.map((s) => s.toString('hex')), finalNullRoot: finalNullRoot.toString('hex'),
            keysAdded: [kA.toString('hex'), kB.toString('hex')], nullSetRootBefore: nullSetRoot.toString('hex') } }));
    console.log(`wrote witness-only ${OUT} (+ .full) — no prove`);
    process.exit(0);
}

const t0 = Date.now();
const { proof, publicSignals } = await snarkjs.groth16.fullProve(input, WASM, ZKEY);
console.log(`proved in ${((Date.now() - t0) / 1000).toFixed(1)}s · n0 ${publicSignals[0].slice(0, 18)}… · n1 ${publicSignals[1].slice(0, 18)}…`);
if (BigInt(publicSignals[0]) !== oldRoot) throw new Error('PROOF n0 != pool root');

/* covenant args (LE VM-number byte forms) that hash to the proof's own n1 */
const cov = { nf0: Buffer.from(bigIntToVmNumber(nf0)).toString('hex'), nf1: Buffer.from(bigIntToVmNumber(nf1)).toString('hex'),
    cm0: Buffer.from(bigIntToVmNumber(cm[0])).toString('hex'), cm1: Buffer.from(bigIntToVmNumber(cm[1])).toString('hex'),
    cm2: Buffer.from(bigIntToVmNumber(cm[2])).toString('hex'),
    newMerkleRoot: Buffer.from(bigIntToVmNumber(newMerkleRoot)).toString('hex'), publicValueAbs: pv.toString(), isUnshield: sign.toString() };

const op = { action: ACTION, pv: pv.toString(), sign: sign.toString(), isDeposit: isDeposit.toString(), proof, publicSignals, covenant: cov,
    outNotes: outNotes.map((n, i) => ({ value: n.value.toString(), ownerPub: n.ownerPub.toString(), rho: n.rho.toString(), r: n.r.toString(), nk: n.nk.toString(), index: leaves.length + i })),
    newRoot: newMerkleRoot.toString(), newLeaves: newLeaves.map(String), appendIndex, inIdx: IN_IDX, balanceBefore: balance.toString(),
    nullSet: { sibsA: sibsA.map((s) => s.toString('hex')), midRoot: midRoot.toString('hex'), sibsB: sibsB.map((s) => s.toString('hex')), finalNullRoot: finalNullRoot.toString('hex'),
        keysAdded: [kA.toString('hex'), kB.toString('hex')], nullSetRootBefore: nullSetRoot.toString('hex') } };
writeFileSync(OUT, JSON.stringify(op, null, 2));
console.log(`wrote ${OUT} · out notes at tree indices ${leaves.length}..${leaves.length + 2}`);
process.exit(0);
