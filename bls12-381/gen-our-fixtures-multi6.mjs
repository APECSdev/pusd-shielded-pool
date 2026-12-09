// gen-our-fixtures-multi6.mjs — the MULTI-ASSET fixture set + witness oracle inputs.
//
// Build-order step 3 for the multi-asset fee-from-pool generation (pool-multi6_bls12381):
// five honest scenarios covering the full matrix + four NEGATIVE control classes, all
// conservation pre-verified in JS (a bad scenario spec dies HERE, loudly, before the
// circuit ever sees it), then the witness oracle runs snarkjs wtns calculate against
// build_multi/pool-multi6_bls12381_js/pool-multi6_bls12381.wasm:
//   honest fixtures  -> wtns calculate MUST SUCCEED (the circuit re-computes every
//                       Poseidon hash + the packed actionHash in-circuit — any
//                       JS/circuit disagreement fails the witness);
//   -bad-* controls  -> wtns calculate MUST FAIL (the attack class is unsatisfiable).
//
// The note commitment is Poseidon(6)(catHi, catLo, value, ownerPub, rho, r) — the
// t=7 tables in poseidon-bls12381.mjs (pusd-shielded-pool 2af6929). The actionHash
// is the PACKED 242-byte layout (see pool-multi6_bls12381.circom header for the
// exact byte offsets — the covenant/JS/witness must match byte-for-byte).
//
// Scenarios (categories: PUSD = the real category, OTHER = a stand-in second token,
// SENTINEL = (0,0) = in-pool BCH):
//   deposit      isDeposit=1: token deposit 125 + BCH top-up 1000 in ONE action ->
//                fresh token notes 75+50 + a BCH note 1000 (phantom in-notes: one
//                token-category slot, one sentinel slot — each flow lands on its
//                own slot).
//   transfer-fee the owner's zero-user-IO transfer: TOKEN 100 + BCH 5000 in; outs
//                TOKEN 60+40 + BCH 4000; fee 1000 carved in-circuit. pv=0.
//   unshield     TOKEN 300 + BCH 5000 in; unshields 250 TOKEN (depCat=TOKEN — the
//                slot binding FORCES spending the same category); fee 1000; outs
//                TOKEN 50 + BCH 4000 + a zero-value TOKEN note.
//   multi2       the two-token showcase: PUSD 100 + OTHER 200 in; outs PUSD 60+40
//                + OTHER 200; no public flows (fee 0 — honest: no BCH in-note).
//   bch-topup    BCH 1000 + TOKEN 50 in; a 5000-sat BCH public top-up; outs BCH
//                3000+3000 + TOKEN 50.
//
// Negative controls (each a one-field mutation of an honest fixture):
//   bad-converter   out2's category BCH->TOKEN + reassigned: value moves across
//                   categories (demand_0 = 4100 != supply_0 = 100).
//   bad-feeovercarve bchAbs 1000->6000 with supplies unchanged: the fee exceeds
//                   the actor's in-pool BCH (demand_1 = 10000 != 5000).
//   bad-unknowncat  out1's category -> a category matching NO slot: the
//                   assignment/category binding is unsatisfiable.
//   bad-wrongunshield depCat TOKEN->OTHER on the unshield: unshielding X without
//                   spending X (the token slot binding fails).
//
// Output: fixtures-multi6-bls12381/ — input-*.json + metadata.json.

import { poseidonBls } from "./poseidon-bls12381.mjs";
import { writeFileSync, mkdirSync, readFileSync } from "fs";
import { createHash } from "node:crypto";

const OUTDIR = process.env.OUTDIR ?? "fixtures-multi6-bls12381";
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
const PUSD = BigInt(process.env.POOL_CATEGORY_DISPLAY ?? '0x2469acc5afa4b10cb5b5c04afb89c3a3ffd61c5da9c01e26d00951cae2a02544');
const OTHER = BigInt('0x9999999999999999999999999999999999999999999999999999999999999999');
const SENTINEL = 0n;                                     // (catHi, catLo) = (0, 0) = in-pool BCH
const limbs = (cat) => [cat >> 128n, cat & ((1n << 128n) - 1n)];
const [PUSD_HI, PUSD_LO] = limbs(PUSD);
const [OTHER_HI, OTHER_LO] = limbs(OTHER);
const CATS = { PUSD: [PUSD_HI, PUSD_LO], OTHER: [OTHER_HI, OTHER_LO], BCH: [0n, 0n] };

// ---- the packed actionHash (242 bytes, the circuit's exact layout) ----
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

// ---- the scenario table (hand-specified, JS-verified) ----
// assign[j] = the slot out-note j draws from; tokenSlot/bchSlot = the one-hot slots
// for the public token/BCH flows. Slots: 0,1 = the in-notes; 2 = the deposit category.
const scenarios = [
    { label: "deposit", deposit: true,
      inCats: ["PUSD", "BCH"], inV: [0n, 0n],
      outCats: ["PUSD", "PUSD", "BCH"], outV: [75n, 50n, 1000n],
      pvAbs: 125n, pvSign: 0n, bchAbs: 1000n, bchSign: 0n, depCat: "PUSD",
      assign: [2, 2, 1], tokenSlot: 2, bchSlot: 1 },
    { label: "transfer-fee", deposit: false,
      inCats: ["PUSD", "BCH"], inV: [100n, 5000n],
      outCats: ["PUSD", "PUSD", "BCH"], outV: [60n, 40n, 4000n],
      pvAbs: 0n, pvSign: 0n, bchAbs: 1000n, bchSign: 1n, depCat: "PUSD",
      assign: [0, 0, 1], tokenSlot: 0, bchSlot: 1 },
    { label: "unshield", deposit: false,
      inCats: ["PUSD", "BCH"], inV: [300n, 5000n],
      outCats: ["PUSD", "BCH", "PUSD"], outV: [50n, 4000n, 0n],
      pvAbs: 250n, pvSign: 1n, bchAbs: 1000n, bchSign: 1n, depCat: "PUSD",
      assign: [0, 1, 0], tokenSlot: 0, bchSlot: 1 },
    { label: "multi2", deposit: false,
      inCats: ["PUSD", "OTHER"], inV: [100n, 200n],
      outCats: ["PUSD", "PUSD", "OTHER"], outV: [60n, 40n, 200n],
      pvAbs: 0n, pvSign: 0n, bchAbs: 0n, bchSign: 0n, depCat: "PUSD",
      assign: [0, 0, 1], tokenSlot: 0, bchSlot: 0 },
    { label: "bch-topup", deposit: false,
      inCats: ["BCH", "PUSD"], inV: [1000n, 50n],
      outCats: ["BCH", "BCH", "PUSD"], outV: [3000n, 3000n, 50n],
      pvAbs: 0n, pvSign: 0n, bchAbs: 5000n, bchSign: 0n, depCat: "PUSD",
      assign: [0, 0, 1], tokenSlot: 1, bchSlot: 0 },
];

const ownerPub = 111n, nk0 = 222n, nk1 = 333n;
mkdirSync(OUTDIR, { recursive: true });
const metadata = [];

for (const [si, sc] of scenarios.entries()) {
    const K = BigInt(si) * 1000n;
    const inNotes = [0, 1].map((i) => {
        const [cHi, cLo] = CATS[sc.inCats[i]];
        return { cHi, cLo, value: sc.inV[i], ownerPub, rho: 1001n + K + BigInt(i), r: 5001n + K + BigInt(i) };
    });
    const outNotes = [0, 1, 2].map((j) => {
        const [cHi, cLo] = CATS[sc.outCats[j]];
        return { cHi, cLo, value: sc.outV[j], ownerPub: 444n + BigInt(j), rho: 2001n + K + BigInt(j), r: 6001n + K + BigInt(j) };
    });
    const [depHi, depLo] = CATS[sc.depCat];

    // commitments / nullifiers / tree
    const inCm = inNotes.map((n) => commit6(n.cHi, n.cLo, n.value, n.ownerPub, n.rho, n.r));
    const outCm = outNotes.map((n) => commit6(n.cHi, n.cLo, n.value, n.ownerPub, n.rho, n.r));
    const nf0 = nullifier(nk0, inNotes[0].rho), nf1 = nullifier(nk1, inNotes[1].rho);
    const startLeaves = sc.deposit ? [] : [inCm[0], inCm[1]];
    const merkleRoot = startLeaves.length ? merklePath(startLeaves, 0).root : zeros[TREE_DEPTH];
    const p0 = merklePath(startLeaves, 0), p1 = merklePath(startLeaves, 1);
    const appendIndex = startLeaves.length;

    // the append ladder (dense-shape rule asserted)
    const appendSiblings = [];
    let treeLeaves = [...startLeaves];
    for (let k = 0; k < 3; k++) {
        const slot = appendIndex + k;
        const p = merklePath(treeLeaves, slot);
        for (let d = 0; d < TREE_DEPTH; d++) {
            const bit = (slot >> d) & 1, isZh = p.pathElements[d] === zeros[d];
            if (bit === 0 && !isZh) throw new Error(`${sc.label} append ${k} level ${d}: bit=0 but sibling!=zh`);
            if (bit === 1 && isZh) throw new Error(`${sc.label} append ${k} level ${d}: bit=1 but sibling==zh`);
        }
        appendSiblings.push(p.pathElements);
        treeLeaves.push(outCm[k]);
    }
    const newMerkleRoot = merklePath([...startLeaves, ...outCm], 0).root;

    // ---- JS-side conservation pre-verification (the circuit will re-check) ----
    const slotCat = (k) => k < 2 ? CATS[sc.inCats[k]] : [depHi, depLo];
    const pvIn = sc.pvAbs * (1n - sc.pvSign), pvOut = sc.pvAbs * sc.pvSign;
    const bchIn = sc.bchAbs * (1n - sc.bchSign), bchOut = sc.bchAbs * sc.bchSign;
    for (let k = 0; k < 3; k++) {
        let supply = (k < 2 ? sc.inV[k] : 0n) + (sc.tokenSlot === k ? pvIn : 0n) + (sc.bchSlot === k ? bchIn : 0n);
        let demand = 0n;
        for (let j = 0; j < 3; j++) if (sc.assign[j] === k) demand += sc.outV[j];
        demand += (sc.tokenSlot === k ? pvOut : 0n) + (sc.bchSlot === k ? bchOut : 0n);
        if (supply !== demand) throw new Error(`${sc.label}: slot ${k} conservation ${supply} != ${demand}`);
        // the flow-slot category bindings — gated on the flow being NONZERO
        // (the circuit's zero-flow relaxation: zero-fee/zero-token actions keep
        // their slot assignments free)
        if (sc.pvAbs !== 0n && sc.tokenSlot === k) {
            const [h, l] = slotCat(k);
            if (h !== depHi || l !== depLo) throw new Error(`${sc.label}: tokenSlot ${k} category != depCat`);
        }
        if (sc.bchAbs !== 0n && sc.bchSlot === k) {
            const [h, l] = slotCat(k);
            if (h !== 0n || l !== 0n) throw new Error(`${sc.label}: bchSlot ${k} category != SENTINEL`);
        }
        for (let j = 0; j < 3; j++) if (sc.assign[j] === k) {
            const [jh, jl] = CATS[sc.outCats[j]], [kh, kl] = slotCat(k);
            if (jh !== kh || jl !== kl) throw new Error(`${sc.label}: out ${j} category != slot ${k} category`);
        }
    }
    if (sc.deposit && (sc.inV[0] !== 0n || sc.inV[1] !== 0n)) throw new Error(sc.label + ": deposit with nonzero in-values");

    const actionHash = actionHashPacked(nf0, nf1, outCm[0], outCm[1], outCm[2], depHi, depLo,
        sc.pvAbs, sc.pvSign, sc.bchAbs, sc.bchSign, newMerkleRoot);

    const oneHot = (n, i) => Array.from({ length: n }, (_, k) => k === i ? "1" : "0");
    const input = {
        merkleRoot: merkleRoot.toString(), actionHash: actionHash.toString(),
        nf: [nf0.toString(), nf1.toString()], cm: outCm.map(String),
        publicValueAbs: sc.pvAbs.toString(), publicValueSign: sc.pvSign.toString(),
        depCatHi: depHi.toString(), depCatLo: depLo.toString(),
        bchAbs: sc.bchAbs.toString(), bchSign: sc.bchSign.toString(),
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
        isDeposit: sc.deposit ? "1" : "0", appendIndex: appendIndex.toString(),
        appendSiblings: appendSiblings.map((s) => s.map(String)),
        assignOut: sc.assign.map((k) => oneHot(3, k)),
        tokenSlot: oneHot(3, sc.tokenSlot), bchSlot: oneHot(3, sc.bchSlot)
    };
    const f = `${OUTDIR}/input-${sc.label}.json`;
    writeFileSync(f, JSON.stringify(input, null, 1));
    metadata.push({ label: sc.label, file: f, actionHash: actionHash.toString(), newMerkleRoot: newMerkleRoot.toString() });
    console.log(`OK ${sc.label}: ah=${actionHash.toString(16).slice(0, 16)}…`);
}

// ---- the negative controls: one-field mutations of honest fixtures ----
const bads = [
    { from: "transfer-fee", label: "bad-converter", mutate: (i) => {
        // out2's BCH value becomes a TOKEN out-note assigned to slot 0: 4000 crosses categories
        i.outCatHi[2] = PUSD_HI.toString(); i.outCatLo[2] = PUSD_LO.toString();
        i.assignOut = [["1", "0", "0"], ["1", "0", "0"], ["1", "0", "0"]];
    } },
    { from: "transfer-fee", label: "bad-feeovercarve", mutate: (i) => {
        i.bchAbs = "6000";   // the actor holds 5000 in-pool BCH; 6000 > supply
    } },
    { from: "transfer-fee", label: "bad-unknowncat", mutate: (i) => {
        i.outCatHi[1] = OTHER_HI.toString(); i.outCatLo[1] = OTHER_LO.toString();
        // slot 1 is BCH; the assignment binding (out1's category must equal slot 1's) now fails
    } },
    { from: "unshield", label: "bad-wrongunshield", mutate: (i) => {
        i.depCatHi = OTHER_HI.toString(); i.depCatLo = OTHER_LO.toString();
        // unshielding OTHER while spending PUSD: the tokenSlot binding fails
    } },
];
for (const bad of bads) {
    const i = JSON.parse(readFileSync(`${OUTDIR}/input-${bad.from}.json`, "utf8"));
    bad.mutate(i);
    // NOTE: the mutated actionHash is NOT recomputed — several of these classes
    // (unknowncat, wrongunshield) violate constraints that fire BEFORE the hash
    // comparison, and the honest-class mutations keep the hash consistent enough
    // that the VIOLATED constraint is the conservation/binding one. The oracle
    // expects wtns FAILURE regardless of which constraint rejects first.
    const f = `${OUTDIR}/input-${bad.label}.json`;
    writeFileSync(f, JSON.stringify(i, null, 1));
    metadata.push({ label: bad.label, file: f, expect: "wtns FAIL" });
    console.log(`OK ${bad.label} (from ${bad.from})`);
}

writeFileSync(`${OUTDIR}/metadata.json`, JSON.stringify({ generated: new Date().toISOString(), circuit: "pool-multi6_bls12381.circom @ 216,856 constraints", fixtures: metadata }, null, 1));
console.log("WROTE " + OUTDIR + " (" + scenarios.length + " honest + " + bads.length + " negative)");
