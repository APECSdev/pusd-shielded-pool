// circuits/noteappend.circom
//
// PUSD shielded pool v3 — the note-tree APPEND proof (closes R3-FREE-NEWROOT).
//
// FINDING (measured 2026-11-27, spike-nullset/probe-freeroot-drain.mjs): in every
// prior circuit generation `newMerkleRoot` was a FREE witness input — bound into the
// actionHash but never constrained to a correct tree append. Two valid Groth16 proofs
// drain a pool: action A "plants" the root of a fake tree (one that contains a
// fabricated note of value = the pool balance); action B "spends" that fabricated
// note with membership proofs against the planted root. Both verified against the
// deployed 3-out VK (evidence: /home/apecs/cov/role2-probe-freeroot-drain-3out.json).
//
// THE FIX: the circuit now VERIFIES the append. Each action must prove that
// newMerkleRoot equals the old public root (merkleRoot, anchored on-chain by hook
// check 5) with this action's three output commitments appended at the tree's
// FRONTIER — three sequential DenseAppend inserts, each a dual walk:
//
//   OLD walk (leaf = 0, the tree's zero leaf): folds the zero leaf up the supplied
//     siblings and must land exactly on oldRoot — proving the target slot is EMPTY
//     and the siblings are the slot's true off-path subtrees (non-membership).
//   NEW walk (leaf = the new commitment): recomputes the same spine with the leaf
//     set and emits the updated root.
//
// THE DENSE-SHAPE RULE (frontier pin): the zero-ladder comparison
//     IsEqual(siblings[i], zh[i]) === 1 - keyBits[i]
// forces every height-i sibling to be the EMPTY-subtree hash zh[i] exactly when
// bit i of the slot index is 0 (the slot sits in the LEFT half: everything to its
// right is empty) and a filled subtree otherwise (bit = 1: the left neighbor lies
// entirely below the fill count). Only the tree's true frontier slot satisfies
// this together with the old walk — a witness cannot plant holes (append at an
// empty slot beyond the frontier) without breaking the rule at the height where
// its left neighbor is still empty. Holes would fork every sequentially-scanning
// client (the nito.cash scan appends in action order), so the rule keeps the
// on-chain tree dense and client-reconstructible.
//
// The zh ladder is HARDCODED (20 Poseidon constants, regenerable + asserted by the
// witness tooling at runtime — role2-op-witness-v3.mjs asserts this exact ladder):
// computing it in-circuit would cost 20 extra Poseidon(2) per instance.
//
// Conventions match note.circom's MerkleProof and the witness generator:
//   keyBits LSB-first (bit i steers level i), Poseidon(left, right) node hash,
//   zero leaf = 0, zh[i+1] = Poseidon(zh[i], zh[i]).

pragma circom 2.1.6;

include "./poseidon_bls12381.circom";
include "../node_modules/circomlib/circuits/mux1.circom";
include "../node_modules/circomlib/circuits/comparators.circom";

/* The depth-20 Poseidon zero ladder (zh[0] = 0). Verified against the deployed
   genesis root convention (merkle.js zeroHashes / role2 witness zeros[]). */
template ZeroLadder20() {
    signal output zh[21];
    zh[0] <== 0;
    zh[1] <== 39704413365395714732902920194612999065094381874203236779011164022408220537174;
    zh[2] <== 21166726007557165859108861978192436261247706897160813168115151462471933547702;
    zh[3] <== 22266494533080330912844406311692361201211643331299081411114169713574553641140;
    zh[4] <== 39643505668929318800761613065632025437640457988003400911762888279761911346572;
    zh[5] <== 35973945982587488861679794074768591010923352720732766260029940454595653017162;
    zh[6] <== 3930961669521476135772664890663932851362300818744708760016053865841687904126;
    zh[7] <== 23806237722277003943096277805984313851094796100863837458295555318522337963262;
    zh[8] <== 47210809588643966700214401859473047070648379947155163299066410921060773252864;
    zh[9] <== 4591617193999824347307328297196059753362500832632613904519476381700700609525;
    zh[10] <== 5327242887549327120057346098515760806097548443635884502569965858633152875010;
    zh[11] <== 22659915930573439167234753150450124635998854879080269419973469521480996040607;
    zh[12] <== 52430028437881448958121796760152652865247155819628534270812827072261894878832;
    zh[13] <== 38810434137580499300242631167939836115349424792741486515274888042493620935665;
    zh[14] <== 43983993268371070889235860634607245828395322553265174445301627050661878225179;
    zh[15] <== 34674854239948579732650171003500118615673560224064814665996021744372267677708;
    zh[16] <== 20083028690985261695946781120919487036917497208716091392551723264234622545894;
    zh[17] <== 35030716823667097169446126819754796261579457922175883892647688351857842047033;
    zh[18] <== 15666081779322237597187101429989603118931796160467442883726411875842804872172;
    zh[19] <== 44177428391993943101835370550606990935842243689902105884303373661359816029012;
    zh[20] <== 4114431861717178184197895769374077586304410975344107986503971619477680900247;
}

/* DenseAppend(D): one dual-walk insert of `leaf` at the frontier slot addressed by
   keyBits (D bits, LSB-first, boolean-constrained by the caller), against the tree
   committed by oldRoot. Emits newRoot. The dense-shape rule pins the frontier. */
template DenseAppend(D) {
    signal input oldRoot;
    signal input leaf;
    signal input keyBits[D];
    signal input siblings[D];
    signal input zh[D + 1];
    signal output newRoot;

    signal oldCur[D + 1];
    signal newCur[D + 1];
    oldCur[0] <== 0;          // the OLD walk starts at the zero leaf (the slot's current content)
    newCur[0] <== leaf;        // the NEW walk starts at the appended commitment

    component oldMux[D];
    component newMux[D];
    component oldH[D];
    component newH[D];
    component shape[D];        // the dense-shape rule per level

    for (var i = 0; i < D; i++) {
        // old walk (same one-Mux1 sum trick as note.circom's MerkleProof)
        oldMux[i] = Mux1();
        oldMux[i].c[0] <== oldCur[i];      // bit=0 -> child is LEFT
        oldMux[i].c[1] <== siblings[i];    // bit=1 -> sibling is LEFT
        oldMux[i].s <== keyBits[i];
        oldH[i] = Poseidon(2);
        oldH[i].inputs[0] <== oldMux[i].out;
        oldH[i].inputs[1] <== oldCur[i] + siblings[i] - oldMux[i].out;
        oldCur[i + 1] <== oldH[i].out;

        // new walk (same spine, leaf set)
        newMux[i] = Mux1();
        newMux[i].c[0] <== newCur[i];
        newMux[i].c[1] <== siblings[i];
        newMux[i].s <== keyBits[i];
        newH[i] = Poseidon(2);
        newH[i].inputs[0] <== newMux[i].out;
        newH[i].inputs[1] <== newCur[i] + siblings[i] - newMux[i].out;
        newCur[i + 1] <== newH[i].out;

        // dense-shape rule: sibling == zh[i]  <=>  bit == 0
        shape[i] = IsEqual();
        shape[i].in[0] <== siblings[i];
        shape[i].in[1] <== zh[i];
        shape[i].out === 1 - keyBits[i];
    }

    oldCur[D] === oldRoot;     // non-membership: the zero leaf folds to the stored root
    newRoot <== newCur[D];
}
