// gen-sweep-inputs-bls12381.mjs — N seeded RANDOM transfer-class witnesses for the real-key liveness sweep.
//
// The gen-sweep-proofs pattern (the BN254 precedent): under a ceremony VK no trapdoor exists, so the
// liveness sweep mints N REAL proofs with snarkjs from seeded-random witnesses and measures the true
// distribution of n_q / op-cost / margins across the proof space. Each case is a valid transfer
// (pv = 0, inSum == outSum exactly) with randomized: the in/out value splits, ownerPub, nk0/nk1, the
// rho/r secrets, per case — the merkle/actionHash public inputs and the proof points are then fully
// random samples. The tree machinery (the depth-20 zero ladder, merklePath, the dense-append frontier
// rule, the 9-field SHA256 actionHash) is verbatim gen-our-fixtures-bls12381.mjs — BLS Poseidon
// throughout, curve-independent SHA256 for the actionHash.
//
// The honest limitation (recorded for the BN254 sweep too, REVIEW.md §6): the trapdoor-forced
// extremes (ALL15, the forced-n_q floor/ceiling statements) stay UNREACHABLE under a ceremony key —
// this sweep measures the real-proof distribution only.
//
// Output: <OUTDIR>/input-sweep-<i>.json (N files). Prove with the driver on the VPS:
//   snarkjs wtns calculate <wasm> input-sweep-<i>.json w-<i>.wtns
//   snarkjs groth16 prove pool4_bls_final.zkey w-<i>.wtns proof-<i>.json public-<i>.json
//   snarkjs groth16 verify verification_key_bls.json public-<i>.json proof-<i>.json
//
//   SWEEP_CASES=64 SWEEP_SEED=sweep-bls-v1a OUTDIR=sweep-inputs-bls12381 node gen-sweep-inputs-bls12381.mjs

import { poseidonBls } from "./poseidon-bls12381.mjs";
import { writeFileSync, mkdirSync } from "fs";
import { createHash } from "node:crypto";

const N = Number(process.env.SWEEP_CASES ?? 64);
const SEED = process.env.SWEEP_SEED ?? "sweep-bls-v1a";
const OUTDIR = process.env.OUTDIR ?? "sweep-inputs-bls12381";

const be32 = (bi) => { const b = Buffer.alloc(32, 0); let x = BigInt(bi); for (let i = 31; i >= 0 && x > 0n; i--) { b[i] = Number(x & 0xffn); x >>= 8n; } return b; };
function actionHashSHA256(nf0, nf1, cm0, cm1, cm2, pvAbs, pvSign, category, newRoot) {
    const pre = Buffer.concat([be32(nf0), be32(nf1), be32(cm0), be32(cm1), be32(cm2), be32(pvAbs), be32(pvSign), be32(category), be32(newRoot)]);
    const h = createHash("sha256").update(pre).digest(); h[0] &= 0x1f; return BigInt("0x" + h.toString("hex"));
}

const TREE_DEPTH = 20;
const H = (...xs) => poseidonBls(xs.map(BigInt));
const commit = (v, o, rho, r) => H(v, o, rho, r), nullifier = (nk, rho) => H(nk, rho);
const zeros = [0n]; for (let d = 1; d <= TREE_DEPTH; d++) zeros.push(H(zeros[d - 1], zeros[d - 1]));
function merklePath(leaves, index) {
    const pe = [], pb = []; let idx = index, cur = new Map(leaves.map((v, i) => [i, v]));
    for (let d = 0; d < TREE_DEPTH; d++) {
        const s = idx % 2 === 0 ? idx + 1 : idx - 1; pe.push(cur.get(s) ?? zeros[d]); pb.push(idx % 2);
        const nx = new Map(), ks = new Set([...cur.keys()].map(k => k >> 1)); ks.add(idx >> 1);
        for (const k of ks) { nx.set(k, H(cur.get(2 * k) ?? zeros[d], cur.get(2 * k + 1) ?? zeros[d])); } cur = nx; idx >>= 1;
    }
    return { pathElements: pe, pathBits: pb, root: cur.get(0) ?? zeros[TREE_DEPTH] };
}

const assetCategory = BigInt(process.env.POOL_CATEGORY_DISPLAY ?? '0x2469acc5afa4b10cb5b5c04afb89c3a3ffd61c5da9c01e26d00951cae2a02544'); /* env-overridable: the deployed category for the deployed-build gates (the F1 lesson) */
const catHi = assetCategory >> 128n, catLo = assetCategory & ((1n << 128n) - 1n);

// per-case tagged seeded randomness (deterministic: seed + case + tag -> sha256)
const rnd = (tag) => BigInt("0x" + createHash("sha256").update(`${SEED}:${tag}`).digest("hex"));

mkdirSync(OUTDIR, { recursive: true });
for (let i = 0; i < N; i++) {
    // random conservation-exact transfer: inSum == outSum, every note >= 1
    const T = 100n + rnd(`${i}:T`) % 1_000_000_000_000n;
    const a = 1n + rnd(`${i}:a`) % (T - 2n);
    const inV = [a, T - a];
    const o1 = 1n + rnd(`${i}:o1`) % (T - 2n);
    const rem = T - o1;
    const o2 = 1n + rnd(`${i}:o2`) % (rem - 1n);
    const outV = [o1, o2, rem - o2];
    // random secrets (plain Fr elements — Poseidon consumes them; no in-circuit bit decomposition)
    const owner = rnd(`${i}:own`) % (1n << 200n);
    const nk0 = rnd(`${i}:nk0`) % (1n << 200n), nk1 = rnd(`${i}:nk1`) % (1n << 200n);
    const in0 = { value: inV[0], ownerPub: owner, rho: rnd(`${i}:rho0`) % (1n << 200n), r: rnd(`${i}:r0`) % (1n << 200n) };
    const in1 = { value: inV[1], ownerPub: owner, rho: rnd(`${i}:rho1`) % (1n << 200n), r: rnd(`${i}:r1`) % (1n << 200n) };
    const c0 = commit(in0.value, in0.ownerPub, in0.rho, in0.r), c1 = commit(in1.value, in1.ownerPub, in1.rho, in1.r);
    const startLeaves = [c0, c1];
    const merkleRoot = merklePath(startLeaves, 0).root;
    const p0 = merklePath(startLeaves, 0), p1 = merklePath(startLeaves, 1);
    const outNotes = [0, 1, 2].map((j) => ({ value: outV[j], ownerPub: rnd(`${i}:oown${j}`) % (1n << 200n), rho: rnd(`${i}:orho${j}`) % (1n << 200n), r: rnd(`${i}:or${j}`) % (1n << 200n) }));
    const cm = outNotes.map((n) => commit(n.value, n.ownerPub, n.rho, n.r));
    const nf0 = nullifier(nk0, in0.rho), nf1 = nullifier(nk1, in1.rho);
    const appendIndex = startLeaves.length;
    const appendSiblings = [];
    let treeLeaves = [...startLeaves];
    for (let k = 0; k < 3; k++) {
        const slot = appendIndex + k;
        const p = merklePath(treeLeaves, slot);
        for (let d = 0; d < TREE_DEPTH; d++) {
            const bit = (slot >> d) & 1, isZh = p.pathElements[d] === zeros[d];
            if (bit === 0 && !isZh) throw new Error(`case ${i} append ${k} level ${d}: bit=0 but sibling!=zh`);
            if (bit === 1 && isZh) throw new Error(`case ${i} append ${k} level ${d}: bit=1 but sibling==zh`);
        }
        appendSiblings.push(p.pathElements);
        treeLeaves.push(cm[k]);
    }
    const newMerkleRoot = merklePath([...startLeaves, ...cm], 0).root;
    const actionHash = actionHashSHA256(nf0, nf1, cm[0], cm[1], cm[2], 0n, 0n, assetCategory, newMerkleRoot);
    const input = {
        merkleRoot: merkleRoot.toString(), actionHash: actionHash.toString(),
        nf: [nf0.toString(), nf1.toString()], cm: cm.map(String),
        publicValueAbs: "0", publicValueSign: "0", assetCategoryHi: catHi.toString(), assetCategoryLo: catLo.toString(),
        newMerkleRoot: newMerkleRoot.toString(),
        isDeposit: "0", appendIndex: appendIndex.toString(),
        appendSiblings: appendSiblings.map(s => s.map(String)),
        inValue: [in0.value.toString(), in1.value.toString()], inOwnerPub: [in0.ownerPub.toString(), in1.ownerPub.toString()],
        inRho: [in0.rho.toString(), in1.rho.toString()], inR: [in0.r.toString(), in1.r.toString()], nk: [nk0.toString(), nk1.toString()],
        inPathElements: [p0.pathElements.map(String), p1.pathElements.map(String)], inPathBits: [p0.pathBits.map(String), p1.pathBits.map(String)],
        outValue: outNotes.map((n) => n.value.toString()), outOwnerPub: outNotes.map((n) => n.ownerPub.toString()),
        outRho: outNotes.map((n) => n.rho.toString()), outR: outNotes.map((n) => n.r.toString())
    };
    writeFileSync(`${OUTDIR}/input-sweep-${i}.json`, JSON.stringify(input, null, 1));
    if (i % 16 === 0 || i === N - 1) console.log(`case ${i}: T=${T} in=[${inV}] out=[${outV}] n0=${merkleRoot.toString().slice(0, 12)}… n1=${actionHash.toString().slice(0, 12)}…`);
}
console.log(`wrote ${N} sweep inputs to ${OUTDIR}/ (seed ${SEED})`);
console.log("next: the VPS driver — wtns calculate + groth16 prove + groth16 verify per case, then sweep-ours-bls.mjs");
