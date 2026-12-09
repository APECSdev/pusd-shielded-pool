// circuits/pool-multi6_bls12381.circom
//
// PUSD shielded pool — THE MULTI-ASSET FEE-FROM-POOL CIRCUIT (BLS12-381).
//
// The multi-asset generation (owner order 2026-12-09, the session ruling `112b4b5`):
// ONE tree, ONE ceremony, EVERY fungible CashToken forever — PUSD + any token + a BCH
// sentinel, with ALL fees carved from the actor's own IN-POOL BCH inside the proof.
//
// ============================ THE DESIGN (what changed and why) ============================
//
// NOTES (note-multi6_bls12381.circom): the note commitment gains the category as two
// 128-bit limbs INSIDE the hash:
//     C = Poseidon(6)(catHi, catLo, value, ownerPub, rho, r)        [t=7, R_P=63]
// The nullifier stays Poseidon(2)(nk, rho) — category-blind. The tree layer is
// UNCHANGED (Poseidon(2) nodes, the same depth-20 zero ladder) — multi-asset
// commitments drop into the same tree with no structural change.
//
// THE BCH SENTINEL: BCH is not a CashToken; in this pool it is the all-zero category
// (catHi = catLo = 0). A real category is a 256-bit txid and the all-zero txid is not
// a spendable category, so the sentinel never collides with a real asset. depCat = 0
// is how the covenant says "this public flow is BCH".
//
// THE FEE LEG (the liveness absolute, in-circuit): every action may move BCH publicly
// through `bchAbs`/`bchSign` — sign 0 = BCH flowing IN (a top-up deposit into the
// actor's notes), sign 1 = BCH flowing OUT (the action's fee carve, and any BCH
// payout). The fee is therefore BOUND TO THE PROOF: a fee larger than the actor's
// in-pool BCH supply violates conservation and NO PROOF EXISTS. An action whose
// actor holds no in-pool BCH cannot pay any fee at all — fees are born inside the
// pool, exactly as ordered. The covenant side carves the tx fee from the pool UTXO
// sats that back the BCH note-set and enforces pool-BCH conservation across actions.
//
// PER-CATEGORY CONSERVATION (the anti-converter): value cannot move across categories
// inside the proof. Mechanism — supply slots and assignment bits:
//   * slots k = 0,1 are the two in-notes' categories; slot 2 is the deposit category.
//   * each out-note j carries one-hot assignment bits assignOut[j][k]; a_jk = 1
//     REQUIRES the out-note's category to EQUAL slot k's category (IsEqual on both
//     limbs), and each out-note is assigned to EXACTLY ONE slot.
//   * the public token flow (pvAbs/pvSign on depCat) is assigned to one slot whose
//     category equals depCat (slot 2 always qualifies — an UNSHIELD must therefore
//     spend in-notes of the SAME category it pays out; you cannot unshield X without
//     owning X notes).
//   * the public BCH flow is assigned to one slot whose category is the sentinel.
//   * per-slot conservation:  inValue[k] + t_k*pvIn + b_k*bchIn
//                          === sum_j a_jk*outValue[j] + t_k*pvOut + b_k*bchOut
//     (slot 2 has no in-note). Summing the three equations recovers the global law;
//     each one is strictly stronger — a 1-unit cross-category move breaks the slot
//     equation of the source category. No sort is needed (the assignment bits
//     subsume Gate-4's in-circuit sort for the 2-in/3-out shape).
//
// DEPOSIT PATH (unchanged semantics, multi-asset shape): isDeposit = 1 pins both
// in-note values to zero and gates both membership proofs; the phantom in-notes'
// categories are free labels (zero value — a phantom slot can supply nothing). A
// first-time user deposits token AND BCH in one action: the token flow lands on
// slot 2 (category depCat), the BCH flow lands on a phantom sentinel slot, and the
// fresh notes draw each flow from its own slot.
//
// TRANSFER (the owner's ruling: "zero user inputs/outputs"): pvAbs = 0, bchAbs = the
// fee, bchSign = 1 — the ONLY public flow is the fee carve from the actor's own
// in-pool BCH. Nothing of the user appears in the transaction; the covenant supplies
// that tx shape (no user P2PKH input exists to find).
//
// ====================== THE ACTIONHASH (the packed 242-byte layout) ======================
//
// actionHash = SHA256 of a 242-byte preimage — every value the covenant enforces,
// packed at FIXED byte offsets (the covenant slices them natively; the JS witness
// generator and the carrier must match byte-for-byte):
//     [  0.. 32)  nf0                (32 B, BE field element)
//     [ 32.. 64)  nf1                (32 B)
//     [ 64.. 96)  cm0                (32 B)
//     [ 96..128)  cm1                (32 B)
//     [128..160)  cm2                (32 B)
//     [160..176)  depCatHi           (16 B, 128-bit limb — range-checked in-circuit)
//     [176..192)  depCatLo           (16 B, 128-bit limb)
//     [192..200)  publicValueAbs     ( 8 B, 64-bit — RangeCheck(64) in-circuit)
//     [200..201)  publicValueSign    ( 1 B, boolean)
//     [201..209)  bchAbs             ( 8 B, 64-bit — RangeCheck(64) in-circuit)
//     [209..210)  bchSign            ( 1 B, boolean)
//     [210..242)  newMerkleRoot      (32 B)
// 242 B = 1936 bits -> 4 SHA256 blocks. The single-asset layout (9 x 32-B fields =
// 2304 bits -> 5 blocks) spent a whole extra block padding 1-bit signs and 64-bit
// values to 32 bytes; the packed layout carries MORE information in FEWER blocks —
// the SHA256 saving funds the entire fee leg. The 253-bit truncation is UNCHANGED
// (top 3 BE bits of the hash cleared; 2^253 < p on BLS12-381, no reduction anywhere).
//
// The category limbs enter the preimage range-checked (Num2Bits(128) is part of the
// packing), so depCat is pinned to a real 256-bit category shape — and the covenant
// binds it to the REAL deposited/paid-out category by introspection, closing the
// substitution attack exactly as the single-asset assetCategory pin did.
//
// ============================ WHAT CARRIES OVER UNCHANGED ============================
//
//   * EXACTLY TWO PUBLIC INPUTS: pub[0] = merkleRoot, pub[1] = actionHash — the
//     on-chain 2-scalar Groth16 verifier contract carries over UNCHANGED.
//   * The append proof (R3 fix): three sequential DenseAppend dual walks chain the
//     old PUBLIC root -(cm0)-> r1 -(cm1)-> r2 -(cm2)-> newMerkleRoot, each pinned
//     to the tree's frontier — a fabricated root cannot enter the state.
//   * nf0 != nf1 (the R2 fix) and the deposit gating — byte-for-byte pool4's logic.
//   * Authorization: knowledge of (nk, rho) reproducing the packed nullifier for a
//     note in the tree. (EdDSA-over-Poseidon defense-in-depth remains a future
//     option, as in the single-asset circuit.)
//
// Rejection properties (the new-generation gate classes): cross-category conversion
// (slot equation of the source category breaks), fee over-carve (the sentinel slot
// equation breaks), fee with no in-pool BCH (no sentinel slot with supply exists),
// mint (some slot equation breaks), out-note of an unknown category (assignment
// one-hot + category binding contradict), unshield of X without spending X notes
// (the token slot has no supply), deposit-shaped unshield (isDeposit with pvSign=1
// has no supply for the outflow — unsatisfiable).

pragma circom 2.1.6;

include "./note-multi6_bls12381.circom";
include "./noteappend_bls12381.circom";
include "../node_modules/circomlib/circuits/bitify.circom";
include "../node_modules/circomlib/circuits/sha256/sha256.circom";
include "../node_modules/circomlib/circuits/comparators.circom";

// FieldToBE256: a field element (< 2^255) to 256 BIG-ENDIAN bits (byte 0 < 0x80).
// Num2Bits yields LSB-first bits, so BE position p (0 = MSB) maps to value bit
// (255 - p); the top value bit is always 0 (the BLS12-381 prime has bit length 255).
template FieldToBE256() {
    signal input in;
    signal output out[256];
    component n2b = Num2Bits(255);
    n2b.in <== in;
    for (var p = 0; p < 256; p++) {
        var valBit = 255 - p;
        if (valBit >= 255) {
            out[p] <== 0;
        } else {
            out[p] <== n2b.out[valBit];
        }
    }
}

// FieldToBE128: a 128-bit limb to 128 BIG-ENDIAN bits (two 16-B category limbs).
// The Num2Bits(128) inside is ALSO the limb's range check — the deposit category
// is thereby pinned to the exact 256-bit category shape inside the preimage.
template FieldToBE128() {
    signal input in;
    signal output out[128];
    component n2b = Num2Bits(128);
    n2b.in <== in;
    for (var p = 0; p < 128; p++) {
        out[p] <== n2b.out[127 - p];
    }
}

// FieldToBE64: a 64-bit value (RangeCheck'd by the caller) to 64 BIG-ENDIAN bits.
template FieldToBE64() {
    signal input in;
    signal output out[64];
    component n2b = Num2Bits(64);
    n2b.in <== in;
    for (var p = 0; p < 64; p++) {
        out[p] <== n2b.out[63 - p];
    }
}

// SignToBE8: a boolean to its 1-byte BIG-ENDIAN encoding (0x00 / 0x01).
template SignToBE8() {
    signal input in;      // boolean, constrained by the caller
    signal output out[8];
    for (var b = 0; b < 7; b++) {
        out[b] <== 0;
    }
    out[7] <== in;
}

template PoolMulti6(TREE_DEPTH, VALUE_BITS) {
    // ---- public inputs (EXACTLY TWO — the on-chain verifier contract) ----
    signal input merkleRoot;
    signal input actionHash;

    // ---- private witnesses: the values packed into actionHash ----
    signal input nf[2];                 // input-note nullifiers
    signal input cm[3];                 // output-note commitments (recorded on-chain)
    signal input publicValueAbs;        // |public TOKEN flow| (deposit=+, unshield=-)
    signal input publicValueSign;        // 0 => token flows IN (deposit); 1 => OUT (unshield)
    signal input depCatHi;              // the public flow's category, bits 255..128 —
    signal input depCatLo;              // the covenant binds it to the real category
    signal input bchAbs;                // |public BCH flow| (top-up=+, fee carve=-)
    signal input bchSign;               // 0 => BCH flows IN (top-up); 1 => OUT (fee)
    signal input newMerkleRoot;         // after appending cm0..2 (CONSTRAINED by the ladder)

    // ---- private witnesses: input notes ----
    signal input inCatHi[2];
    signal input inCatLo[2];
    signal input inValue[2];
    signal input inOwnerPub[2];
    signal input inRho[2];
    signal input inR[2];
    signal input nk[2];
    signal input inPathElements[2][TREE_DEPTH];
    signal input inPathBits[2][TREE_DEPTH];

    // ---- private witnesses: output notes ----
    signal input outCatHi[3];
    signal input outCatLo[3];
    signal input outValue[3];
    signal input outOwnerPub[3];
    signal input outRho[3];
    signal input outR[3];

    // ---- private witnesses: the v3 revision (deposit + append proof) ----
    signal input isDeposit;
    signal input appendIndex;
    signal input appendSiblings[3][TREE_DEPTH];

    // ---- private witnesses: the multi-asset conservation machinery ----
    signal input assignOut[3][3];        // out-note j's one-hot supply-slot assignment
    signal input tokenSlot[3];           // the public token flow's one-hot slot
    signal input bchSlot[3];             // the public BCH flow's one-hot slot

    // ---------- booleans ----------
    isDeposit * (isDeposit - 1) === 0;
    publicValueSign * (publicValueSign - 1) === 0;
    bchSign * (bchSign - 1) === 0;
    for (var k = 0; k < 3; k++) {
        tokenSlot[k] * (tokenSlot[k] - 1) === 0;
        bchSlot[k] * (bchSlot[k] - 1) === 0;
    }
    for (var j = 0; j < 3; j++) {
        for (var k = 0; k < 3; k++) {
            assignOut[j][k] * (assignOut[j][k] - 1) === 0;
        }
    }

    // ---------- the deposit flag: in-note value pin ----------
    for (var i = 0; i < 2; i++) {
        isDeposit * inValue[i] === 0;
    }

    // ---------- input notes: commitment + (gated) membership + nullifier + range ----------
    component inCommit[2];
    component inMerkle[2];
    component inNf[2];
    component inRange[2];
    for (var i = 0; i < 2; i++) {
        inRange[i] = RangeCheck(VALUE_BITS);
        inRange[i].in <== inValue[i];

        inCommit[i] = NoteCommitment6();
        inCommit[i].catHi   <== inCatHi[i];
        inCommit[i].catLo   <== inCatLo[i];
        inCommit[i].value   <== inValue[i];
        inCommit[i].ownerPub <== inOwnerPub[i];
        inCommit[i].rho     <== inRho[i];
        inCommit[i].r       <== inR[i];

        inMerkle[i] = MerkleProof(TREE_DEPTH);
        inMerkle[i].leaf <== inCommit[i].out;
        for (var d = 0; d < TREE_DEPTH; d++) {
            inMerkle[i].pathElements[d] <== inPathElements[i][d];
            inMerkle[i].pathBits[d]     <== inPathBits[i][d];
        }
        (1 - isDeposit) * (inMerkle[i].root - merkleRoot) === 0;

        inNf[i] = Nullifier();
        inNf[i].nk  <== nk[i];
        inNf[i].rho <== inRho[i];
        inNf[i].out === nf[i];
    }

    // ---------- nf0 != nf1 (the R2 fix) ----------
    component nfDiffIsZero = IsZero();
    nfDiffIsZero.in <== nf[0] - nf[1];
    nfDiffIsZero.out === 0;

    // ---------- output notes: commitment + range ----------
    component outCommit[3];
    component outRange[3];
    for (var j = 0; j < 3; j++) {
        outRange[j] = RangeCheck(VALUE_BITS);
        outRange[j].in <== outValue[j];

        outCommit[j] = NoteCommitment6();
        outCommit[j].catHi   <== outCatHi[j];
        outCommit[j].catLo   <== outCatLo[j];
        outCommit[j].value   <== outValue[j];
        outCommit[j].ownerPub <== outOwnerPub[j];
        outCommit[j].rho     <== outRho[j];
        outCommit[j].r       <== outR[j];

        outCommit[j].out === cm[j];
    }

    // ---------- public flows: range ----------
    component pvRange = RangeCheck(VALUE_BITS);
    pvRange.in <== publicValueAbs;
    component bchRange = RangeCheck(VALUE_BITS);
    bchRange.in <== bchAbs;

    // ---------- the zero-flow relaxations ----------
    // The slot-bindings below are gated on the flow being NONZERO: a zero-fee or
    // zero-token action keeps every slot assignment free (a pure two-token
    // transfer with no BCH note stays expressible), while ANY nonzero flow must
    // still land on a slot of its true category — the fee leg keeps its teeth.
    component pvZero = IsZero();
    pvZero.in <== publicValueAbs;
    signal pvNz <== 1 - pvZero.out;
    component bchZero = IsZero();
    bchZero.in <== bchAbs;
    signal bchNz <== 1 - bchZero.out;

    // ---------- the supply slots and their categories ----------
    // slot 0/1 = the in-notes' categories; slot 2 = the deposit category.
    signal slotHi[3];
    signal slotLo[3];
    slotHi[0] <== inCatHi[0]; slotLo[0] <== inCatLo[0];
    slotHi[1] <== inCatHi[1]; slotLo[1] <== inCatLo[1];
    slotHi[2] <== depCatHi;   slotLo[2] <== depCatLo;

    // out-note j matches slot k  <=>  both limbs equal
    component eqHi[9];
    component eqLo[9];
    signal matchJS[3][3];
    for (var j = 0; j < 3; j++) {
        for (var k = 0; k < 3; k++) {
            eqHi[j * 3 + k] = IsEqual();
            eqHi[j * 3 + k].in[0] <== outCatHi[j];
            eqHi[j * 3 + k].in[1] <== slotHi[k];
            eqLo[j * 3 + k] = IsEqual();
            eqLo[j * 3 + k].in[0] <== outCatLo[j];
            eqLo[j * 3 + k].in[1] <== slotLo[k];
            matchJS[j][k] <== eqHi[j * 3 + k].out * eqLo[j * 3 + k].out;
        }
    }

    // ---------- the assignment system (per-category conservation) ----------
    // each out-note: exactly one slot, and only a slot of its OWN category
    for (var j = 0; j < 3; j++) {
        assignOut[j][0] + assignOut[j][1] + assignOut[j][2] === 1;
        for (var k = 0; k < 3; k++) {
            assignOut[j][k] * (1 - matchJS[j][k]) === 0;
        }
    }

    // the public token flow: exactly one slot, whose category equals depCat
    // (slot 2 always qualifies — it IS the deposit category)
    tokenSlot[0] + tokenSlot[1] + tokenSlot[2] === 1;
    component depEqHi[2];
    component depEqLo[2];
    signal depMatch[3];
    depMatch[2] <== 1;
    for (var k = 0; k < 2; k++) {
        depEqHi[k] = IsEqual();
        depEqHi[k].in[0] <== slotHi[k];
        depEqHi[k].in[1] <== depCatHi;
        depEqLo[k] = IsEqual();
        depEqLo[k].in[0] <== slotLo[k];
        depEqLo[k].in[1] <== depCatLo;
        depMatch[k] <== depEqHi[k].out * depEqLo[k].out;
    }
    signal tBind[3];
    for (var k = 0; k < 3; k++) {
        tBind[k] <== tokenSlot[k] * pvNz;
        tBind[k] * (1 - depMatch[k]) === 0;
    }

    // the public BCH flow: exactly one slot, whose category is the SENTINEL (0,0)
    bchSlot[0] + bchSlot[1] + bchSlot[2] === 1;
    component zeroHi[3];
    component zeroLo[3];
    signal zeroMatch[3];
    signal bBind[3];
    for (var k = 0; k < 3; k++) {
        zeroHi[k] = IsZero();
        zeroHi[k].in <== slotHi[k];
        zeroLo[k] = IsZero();
        zeroLo[k].in <== slotLo[k];
        zeroMatch[k] <== zeroHi[k].out * zeroLo[k].out;
        bBind[k] <== bchSlot[k] * bchNz;
        bBind[k] * (1 - zeroMatch[k]) === 0;
    }

    // ---------- per-slot conservation ----------
    // inflows
    signal pvIn  <== publicValueAbs * (1 - publicValueSign);
    signal pvOut <== publicValueAbs * publicValueSign;
    signal bchIn  <== bchAbs * (1 - bchSign);
    signal bchOut <== bchAbs * bchSign;
    // per slot k: inValue[k] (k<2) + token inflow + bch inflow
    //            === assigned out-values + token outflow + bch outflow
    signal supplyK[3];
    signal demandK[3];
    // R1CS is quadratic: each product gets its own intermediate signal
    signal tInK[3]; signal bInK[3]; signal tOutK[3]; signal bOutK[3];
    signal aK[3][3];
    for (var k = 0; k < 3; k++) {
        tInK[k]  <== tokenSlot[k] * pvIn;
        bInK[k]  <== bchSlot[k] * bchIn;
        tOutK[k] <== tokenSlot[k] * pvOut;
        bOutK[k] <== bchSlot[k] * bchOut;
        for (var j = 0; j < 3; j++) {
            aK[j][k] <== assignOut[j][k] * outValue[j];
        }
        if (k < 2) {
            supplyK[k] <== inValue[k] + tInK[k] + bInK[k];
        } else {
            supplyK[k] <== tInK[k] + bInK[k];
        }
        demandK[k] <== aK[0][k] + aK[1][k] + aK[2][k] + tOutK[k] + bOutK[k];
        supplyK[k] === demandK[k];
    }

    // ---------- the append proof (R3 fix — unchanged from pool4) ----------
    component ladder = ZeroLadder20();
    signal idx0 <== appendIndex;
    signal idx1 <== appendIndex + 1;
    signal idx2 <== appendIndex + 2;
    component idxBits0 = Num2Bits(TREE_DEPTH);
    component idxBits1 = Num2Bits(TREE_DEPTH);
    component idxBits2 = Num2Bits(TREE_DEPTH);
    idxBits0.in <== idx0;
    idxBits1.in <== idx1;
    idxBits2.in <== idx2;

    component app[3];
    app[0] = DenseAppend(TREE_DEPTH);
    app[0].oldRoot <== merkleRoot;
    app[0].leaf <== cm[0];
    for (var d = 0; d < TREE_DEPTH; d++) {
        app[0].keyBits[d] <== idxBits0.out[d];
        app[0].siblings[d] <== appendSiblings[0][d];
    }
    for (var d = 0; d < TREE_DEPTH + 1; d++) app[0].zh[d] <== ladder.zh[d];

    app[1] = DenseAppend(TREE_DEPTH);
    app[1].oldRoot <== app[0].newRoot;
    app[1].leaf <== cm[1];
    for (var d = 0; d < TREE_DEPTH; d++) {
        app[1].keyBits[d] <== idxBits1.out[d];
        app[1].siblings[d] <== appendSiblings[1][d];
    }
    for (var d = 0; d < TREE_DEPTH + 1; d++) app[1].zh[d] <== ladder.zh[d];

    app[2] = DenseAppend(TREE_DEPTH);
    app[2].oldRoot <== app[1].newRoot;
    app[2].leaf <== cm[2];
    for (var d = 0; d < TREE_DEPTH; d++) {
        app[2].keyBits[d] <== idxBits2.out[d];
        app[2].siblings[d] <== appendSiblings[2][d];
    }
    for (var d = 0; d < TREE_DEPTH + 1; d++) app[2].zh[d] <== ladder.zh[d];
    app[2].newRoot === newMerkleRoot;

    // ---------- action-hash binding: the PACKED 242-byte preimage ----------
    component ahF[6];
    ahF[0] = FieldToBE256(); ahF[0].in <== nf[0];          // [0..32)
    ahF[1] = FieldToBE256(); ahF[1].in <== nf[1];          // [32..64)
    ahF[2] = FieldToBE256(); ahF[2].in <== cm[0];          // [64..96)
    ahF[3] = FieldToBE256(); ahF[3].in <== cm[1];          // [96..128)
    ahF[4] = FieldToBE256(); ahF[4].in <== cm[2];          // [128..160)
    ahF[5] = FieldToBE256(); ahF[5].in <== newMerkleRoot;  // [210..242)

    component ahCatHi = FieldToBE128(); ahCatHi.in <== depCatHi;   // [160..176)
    component ahCatLo = FieldToBE128(); ahCatLo.in <== depCatLo;   // [176..192)
    component ahPv    = FieldToBE64();  ahPv.in    <== publicValueAbs;   // [192..200)
    component ahPvS   = SignToBE8();    ahPvS.in   <== publicValueSign;  // [200..201)
    component ahBch   = FieldToBE64();  ahBch.in   <== bchAbs;     // [201..209)
    component ahBchS  = SignToBE8();    ahBchS.in  <== bchSign;    // [209..210)

    component ah = Sha256(1936);           // 242 bytes = 1936-bit preimage = 4 blocks
    for (var b = 0; b < 256; b++) {
        ah.in[0 * 256 + b]   <== ahF[0].out[b];
        ah.in[1 * 256 + b]   <== ahF[1].out[b];
        ah.in[2 * 256 + b]   <== ahF[2].out[b];
        ah.in[3 * 256 + b]   <== ahF[3].out[b];
        ah.in[4 * 256 + b]   <== ahF[4].out[b];
        ah.in[1680 + b]      <== ahF[5].out[b];
    }
    for (var b = 0; b < 128; b++) {
        ah.in[1280 + b] <== ahCatHi.out[b];
        ah.in[1408 + b] <== ahCatLo.out[b];
    }
    for (var b = 0; b < 64; b++) {
        ah.in[1536 + b] <== ahPv.out[b];
        ah.in[1608 + b] <== ahBch.out[b];
    }
    for (var b = 0; b < 8; b++) {
        ah.in[1600 + b] <== ahPvS.out[b];
        ah.in[1672 + b] <== ahBchS.out[b];
    }

    // Truncate to 253 bits (clear the top 3 BE bits) and repack — unchanged rule.
    component pack = Bits2Num(253);
    for (var i = 0; i < 253; i++) {
        pack.in[i] <== ah.out[255 - i];
    }
    pack.out === actionHash;

    // ---------- authorization ----------
    // Ownership = knowledge of (nk, rho) reproducing the packed nullifier of a note
    // in the tree. EdDSA-over-Poseidon remains a future defense-in-depth option.
}

component main {public [merkleRoot, actionHash]}
    = PoolMulti6(20, 64);
