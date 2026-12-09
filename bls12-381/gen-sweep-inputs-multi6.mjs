// gen-sweep-inputs-multi6.mjs — the RANDOM-SCENARIO sweep input generator for the multi-asset
// circuit (the transfer/fee-carve class + the multi2 + topup shapes, spread across categories,
// values, and fees). Mirrors gen-our-fixtures-multi6.mjs's witness building EXACTLY (commit6,
// nullifier, merklePath, the dense-shape append ladder, actionHashPacked, the JS-side
// conservation pre-verification) — the sweep proofs mint from these under the FINAL ceremony
// zkey (pool-multi6_bls_final.zkey), and pool-sweep-multi6.mjs spends each as a REAL
// seven-input pool action.
//
// Output: sweep-multi6/input-sweep-<i>.json (N = SWEEP_N, default 64; seed = SWEEP_SEED).
//
// Usage:
//   node gen-sweep-inputs-multi6.mjs            (from bls12-381/, node ≥18)
import { poseidonBls } from "./poseidon-bls12381.mjs";
import { writeFileSync, mkdirSync } from "fs";
import { createHash } from "node:crypto";

const OUTDIR = process.env.SWEEP_MULTI6_OUT ?? "sweep-multi6";
const N = Number(process.env.SWEEP_N ?? 64);
let SEED = BigInt(process.env.SWEEP_SEED ?? 0x6d756c746936n);   // "multi6"
const rng = () => { SEED = (SEED * 6364136223846793005n + 1442695040888963407n) & 0xffffffffffffffffn; return SEED >> 11n; };
const rand = (n) => rng() % BigInt(n);

const TREE_DEPTH = 20;
const H = (...xs) => poseidonBls(xs.map(BigInt));          // the BLS Poseidon (t = n+1)
const commit6 = (catHi, catLo, v, o, rho, r) => H(catHi, catLo, v, o, rho, r);
const nullifier = (nk, rho) => H(nk, rho);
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

// ---- categories ----
const PUSD = BigInt('0x2469acc5afa4b10cb5b5c04afb89c3a3ffd61c5da9c01e26d00951cae2a02544');
const OTHER = BigInt('0x9999999999999999999999999999999999999999999999999999999999999999');
const SENTINEL = 0n;
const limbs = (cat) => [cat >> 128n, cat & ((1n << 128n) - 1n)];
const [PUSD_HI, PUSD_LO] = limbs(PUSD);
const [OTHER_HI, OTHER_LO] = limbs(OTHER);
const CATS = { PUSD: [PUSD_HI, PUSD_LO], OTHER: [OTHER_HI, OTHER_LO], BCH: [0n, 0n] };

// ---- the packed actionHash (242 B, the frozen layout) ----
const beN = (bi, n) => { const b = Buffer.alloc(n, 0); let x = BigInt(bi); for (let i = n - 1; i >= 0 && x > 0n; i--) { b[i] = Number(x & 0xffn); x >>= 8n; } return b; };
function actionHashPacked(nf0, nf1, cm0, cm1, cm2, depCatHi, depCatLo, pvAbs, pvSign, bchAbs, bchSign, newRoot) {
    const pre = Buffer.concat([
        beN(nf0, 32), beN(nf1, 32), beN(cm0, 32), beN(cm1, 32), beN(cm2, 32),
        beN(depCatHi, 16), beN(depCatLo, 16),
        beN(pvAbs, 8), beN(pvSign, 1), beN(bchAbs, 8), beN(bchSign, 1),
        beN(newRoot, 32)
    ]);
    if (pre.length !== 242) throw new Error("preimage length " + pre.length);
    const h = createHash("sha256").update(pre).digest(); h[0] &= 0x1f;
    return BigInt("0x" + h.toString("hex"));
}

mkdirSync(OUTDIR, { recursive: true });
const ownerPub = 111n, nk0 = 222n, nk1 = 333n;

/* the scenario shapes, randomly parameterized:
   fee    — the transfer/fee carve (PUSD + BCH sentinel in-notes, pv=0, bch out)
   multi  — the two-token-category transfer (PUSD + OTHER, pv=0, bch out)
   topup  — the BCH topup (pv=0, bch in, the sentinel slot moving value)  */
const kinds = ["fee", "fee", "fee", "multi", "topup"];   // 3:1:1 spread

for (let i = 0; i < N; i++) {
    const kind = kinds[Number(rand(kinds.length))];
    const K = BigInt(i) * 1000n + 100n;
    let inCats, inV, outCats, outV, pvAbs = 0n, pvSign = 0n, bchAbs, bchSign, assign, tokenSlot = 0n, bchSlot = 1n, depCat = "PUSD";
    if (kind === "fee") {
        const tokIn = 100n + rand(900n), fee = 500n + rand(4500n), bchIn = 5000n + rand(50000n);
        const o0 = tokIn / 3n + rand(tokIn / 3n), o1 = tokIn - o0;
        inCats = ["PUSD", "BCH"]; inV = [tokIn, bchIn];
        outCats = ["PUSD", "PUSD", "BCH"]; outV = [o0, o1, bchIn - fee];
        bchAbs = fee; bchSign = 1n; assign = [0, 0, 1];
    } else if (kind === "multi") {
        /* the honest two-category shape = the multi2 fixture's: ZERO FEE. A fee (bch out)
           requires a BCH-sentinel slot to supply it; with only two in-notes a fee-carrying
           action can hold at most ONE token category (the other in-note must be the
           sentinel). The multi2+fee combination is INEXPRESSIBLE under honest conservation —
           the JS pre-check below is exactly the check that caught the first draft's shape. */
        const a = 100n + rand(900n), b = 100n + rand(900n);
        inCats = ["PUSD", "OTHER"]; inV = [a, b];
        outCats = ["PUSD", "PUSD", "OTHER"]; outV = [a / 2n, a - a / 2n, b];
        bchAbs = 0n; bchSign = 0n; assign = [0, 0, 1];
    } else {   // topup
        const top = 1000n + rand(20000n), tok = 50n + rand(500n);
        inCats = ["BCH", "PUSD"]; inV = [1000n + rand(3000n), tok];
        outCats = ["BCH", "BCH", "PUSD"]; outV = [1000n, 1000n, tok];
        bchAbs = top; bchSign = 0n; bchSlot = 0n; assign = [0, 0, 1];
    }
    /* correction for the topup slot conservation: supply(in0) = inV[0] + bchIn(slot0) — the
       sentinel in-note value 1000..4000 PLUS the top must equal o0+o1 = 2000. Reshape below. */
    if (kind === "topup") {
        const s0 = 1000n + rand(3000n), top = 1000n + rand(20000n);
        const o0 = 1000n + rand(s0 + top - 2000n), o1 = s0 + top - o0;
        inV = [s0, 50n + rand(500n)];
        outCats = ["BCH", "BCH", "PUSD"]; outV = [o0, o1, inV[1]];
        bchAbs = top; bchSign = 0n; bchSlot = 0n; assign = [0, 0, 1];
    }

    const inNotes = [0, 1].map((j) => { const [cHi, cLo] = CATS[inCats[j]]; return { cHi, cLo, value: inV[j], ownerPub, rho: 1001n + K + BigInt(j), r: 5001n + K + BigInt(j) }; });
    const outNotes = [0, 1, 2].map((j) => { const [cHi, cLo] = CATS[outCats[j]]; return { cHi, cLo, value: outV[j], ownerPub: 444n + BigInt(j), rho: 2001n + K + BigInt(j), r: 6001n + K + BigInt(j) }; });
    const [depHi, depLo] = CATS[depCat];

    const inCm = inNotes.map((n) => commit6(n.cHi, n.cLo, n.value, n.ownerPub, n.rho, n.r));
    const outCm = outNotes.map((n) => commit6(n.cHi, n.cLo, n.value, n.ownerPub, n.rho, n.r));
    const nf0v = nullifier(nk0, inNotes[0].rho), nf1v = nullifier(nk1, inNotes[1].rho);
    const startLeaves = [inCm[0], inCm[1]];
    const merkleRoot = merklePath(startLeaves, 0).root;
    const p0 = merklePath(startLeaves, 0), p1 = merklePath(startLeaves, 1);
    const appendIndex = 2n;

    const appendSiblings = [];
    let treeLeaves = [...startLeaves];
    for (let k = 0; k < 3; k++) {
        const slot = Number(appendIndex) + k;
        const p = merklePath(treeLeaves, slot);
        for (let d = 0; d < TREE_DEPTH; d++) {
            const bit = (slot >> d) & 1, isZh = p.pathElements[d] === zeros[d];
            if (bit === 0 && !isZh) throw new Error(`sweep ${i} append ${k} level ${d}: bit=0 but sibling!=zh`);
            if (bit === 1 && isZh) throw new Error(`sweep ${i} append ${k} level ${d}: bit=1 but sibling==zh`);
        }
        appendSiblings.push(p.pathElements);
        treeLeaves.push(outCm[k]);
    }
    const newMerkleRoot = merklePath([...startLeaves, ...outCm], 0).root;

    // JS-side conservation pre-verification (the circuit re-checks)
    const slotCat = (k) => k < 2 ? CATS[inCats[k]] : [depHi, depLo];
    const pvIn = pvAbs * (1n - pvSign), pvOut = pvAbs * pvSign;
    const bchIn = bchAbs * (1n - bchSign), bchOut = bchAbs * bchSign;
    for (let k = 0n; k 	< 3n; k++) {
        const ki = Number(k);
        let supply = (ki < 2 ? inV[ki] : 0n) + (tokenSlot === k ? pvIn : 0n) + (bchSlot === k ? bchIn : 0n);
        let demand = 0n;
        for (let j = 0; j < 3; j++) if (BigInt(assign[j]) === k) demand += outV[j];
        demand += (tokenSlot === k ? pvOut : 0n) + (bchSlot === k ? bchOut : 0n);
        if (supply !== demand) throw new Error(`sweep ${i} slot ${ki} conservation ${supply} != ${demand}`);
        if (pvAbs !== 0n && tokenSlot === k) { const [h, l] = slotCat(ki); if (h !== depHi || l !== depLo) throw new Error(`sweep ${i}: tokenSlot category != depCat`); }
        if (bchAbs !== 0n && bchSlot === k) { const [h, l] = slotCat(ki); if (h !== 0n || l !== 0n) throw new Error(`sweep ${i}: bchSlot category != SENTINEL`); }
        for (let j = 0; j < 3; j++) if (BigInt(assign[j]) === k) { const [jh, jl] = CATS[outCats[j]], [kh, kl] = slotCat(ki); if (jh !== kh || jl !== kl) throw new Error(`sweep ${i}: out ${j} category != slot ${ki}`); }
    }

    const actionHash = actionHashPacked(nf0v, nf1v, outCm[0], outCm[1], outCm[2], depHi, depLo, pvAbs, pvSign, bchAbs, bchSign, newMerkleRoot);
    const oneHot = (n, x) => Array.from({ length: n }, (_, k) => k === Number(x) ? "1" : "0");
    const input = {
        merkleRoot: merkleRoot.toString(), actionHash: actionHash.toString(),
        nf: [nf0v.toString(), nf1v.toString()], cm: outCm.map(String),
        publicValueAbs: pvAbs.toString(), publicValueSign: pvSign.toString(),
        depCatHi: depHi.toString(), depCatLo: depLo.toString(),
        bchAbs: bchAbs.toString(), bchSign: bchSign.toString(),
        newMerkleRoot: newMerkleRoot.toString(),
        inCatHi: inNotes.map((n) => n.cHi.toString()), inCatLo: inNotes.map((n) => n.cLo.toString()),
        inValue: inNotes.map((n) => n.value.toString()), inOwnerPub: [ownerPub.toString(), ownerPub.toString()],
        inRho: inNotes.map((n) => n.rho.toString()), inR: inNotes.map((n) => n.r.toString()),
        nk: [nk0.toString(), nk1.toString()],
        inPathElements: [p0.pathElements.map(String), p1.pathElements.map(String)],
        inPathBits: [p0.pathBits.map(String), p1.pathBits.map(String)],
        outCatHi: outNotes.map((n) => n.cHi.toString()), outCatLo: outNotes.map((n) => n.cLo.toString()),
        outValue: outNotes.map((n) => n.value.toString()), outOwnerPub: outNotes.map((n) => n.ownerPub.toString()),
        outRho: outNotes.map((n) => n.rho.toString()), outR: outNotes.map((n) => n.r.toString()),
        isDeposit: "0", appendIndex: appendIndex.toString(),
        appendSiblings: appendSiblings.map((s) => s.map(String)),
        assignOut: assign.map((x) => oneHot(3, x)),
        tokenSlot: oneHot(3, tokenSlot), bchSlot: oneHot(3, bchSlot),
    };   /* NOTE: NO extra fields — the witness calculator rejects unknown signals ("Too many
           values for input signal …"); the harness derives the kind from bchSign/bchAbs */
    writeFileSync(`${OUTDIR}/input-sweep-${i}.json`, JSON.stringify(input, null, 1));
    if (i < 3 || i === N - 1) console.log(`OK sweep-${i} (${kind}): ah=${actionHash.toString(16).slice(0, 16)}… fee/top ${bchAbs} pv ${pvAbs}`);
}
console.log(`${N} sweep inputs written to ${OUTDIR}/`);
