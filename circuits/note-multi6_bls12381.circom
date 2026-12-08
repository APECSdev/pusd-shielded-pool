// circuits/note-multi6_bls12381.circom
//
// PUSD shielded pool — the MULTI-ASSET note primitives (BLS12-381 scalar field).
//
// The multi-asset generation (owner order 2026-12-09, the session ruling): ONE tree,
// the CashToken category hidden INSIDE the note commitment, so a single pool and a
// single ceremony cover PUSD + ANY fungible CashToken + a BCH sentinel forever.
//
// A multi-asset note commits to:
//     C = Poseidon(6)(catHi, catLo, value, ownerPub, rho, r)
// The category rides as two 128-bit limbs (a CashToken category is a 256-bit txid;
// two limbs bind it EXACTLY — no truncation, no collision assumption). The nullifier
// is UNCHANGED: nf = Poseidon(2)(nk, rho) — category-blind on purpose (the nullifier
// set must not leak which category a spent note carried).
//
// ARITY: circomlib's Poseidon(n) permutes a state of t = n+1 elements, so the 6-input
// note hash runs at t=7 — R_F=8, R_P=63 (the official calc_round_numbers.py rule:
// round up to the nearest multiple of t; == circomlib's own hardcoded N_ROUNDS_P[5]).
// The t=7 constants were generated, validated byte-exact against the official grain
// reference AND against circomlib's own published t=7 arrays, and oracle-proven in
// both circuits (pusd-shielded-pool 2af6929). Poseidon(6) measures 967 constraints
// (vs Poseidon(4) at 736) — the multi-asset note costs +231 constraints per hash.
//
// The BCH SENTINEL: plain Bitcoin Cash is not a CashToken — it has no category. In
// this pool BCH is represented by the all-zero category (catHi = catLo = 0). A real
// CashToken category is the SHA256-derived txid of a real genesis transaction; the
// all-zero txid is not a spendable category, so the sentinel never collides with a
// real asset. The covenant reads depCat = 0 as "this public flow is BCH".
//
// Everything else (Nullifier, MerkleProof, RangeCheck, the tree hash Poseidon(2))
// is UNCHANGED from note_bls12381.circom and is reused from it by include — the
// deployed single-asset sources stay untouched (the port discipline).

pragma circom 2.1.6;

include "./note_bls12381.circom";

// Multi-asset note commitment: Poseidon(6)(catHi, catLo, value, ownerPub, rho, r)
template NoteCommitment6() {
    signal input catHi;    // note category, bits 255..128
    signal input catLo;    // note category, bits 127..0
    signal input value;    // note value, range-checked by caller
    signal input ownerPub; // owner public key (Fr element)
    signal input rho;      // note uniqueness seed
    signal input r;        // commitment randomness
    signal output out;

    component h = Poseidon(6);
    h.inputs[0] <== catHi;
    h.inputs[1] <== catLo;
    h.inputs[2] <== value;
    h.inputs[3] <== ownerPub;
    h.inputs[4] <== rho;
    h.inputs[5] <== r;
    out <== h.out;
}
