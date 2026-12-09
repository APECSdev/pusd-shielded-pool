// walk-scripts-multi6.mjs — the multi-asset generation's nullifier-set WALK SCRIPTS.
//
// The port of walk-scripts.mjs to the fee-from-pool generation (MULTI6-COVENANT-PORT-DESIGN.md):
// exactly ONE delta from the deployed scripts — THE CARRIER: 201 → 242 B (the multi-asset packed
// layout; the OP_RETURN prefix grows with it). The key slices are UNCHANGED — nf0 rides [0..32)
// and nf1 [32..64) in BOTH carriers, so the SMT key extraction, the witness layouts, the sibling
// blobs and the fold are all carried over byte-identically.
//
// NO R-PIN LEG (design note): the walks do NOT pin the program R's locking — that pin is
// CIRCULAR (R's hook pins the walk lockings' hashes; a walk embedding R's locking would change
// R's bytes with every iteration — no fixed point). It is also UNNECESSARY in the new generation:
// the deployed walks already pin "input 3 carries the pool category as a mutable NFT" (the same
// pin as the hook's check 2), and in this generation the state NFT is the ONLY pool-category
// mutable NFT that can ever exist — no blanks, no fuel tags, no minting NFT ("the only mint in
// the pool's life = genesis; the category never mints again"). Any transaction that includes the
// state as a source must execute R successfully — i.e. it IS a real Groth16 action, whose hook
// pins the walk pairs (out5/out6: the same lockings, exact value pairs). A walk UTXO cannot be
// spent outside an action; the walks self-perpetuate inside every action ("nothing is consumed
// per action" — the ruling).
//
// The multi state commitment is the 64-B [noteRoot ‖ nullSetRoot] (NO balance tail — the multi
// pool's balances ride the per-category holdings UTXOs, not the state NFT) — commit96 is GONE.
// The multi pool shape's indexes are the DEFAULTS here: state@3, walkA@4, walkB@5.
//
// Witness layouts (UNCHANGED): walkA [midRoot(32) ‖ sibBlob(8,128)]; walkB [sibBlob].
import { Asm, OP, pushData } from './asm.mjs';
import { createHash } from 'node:crypto';
import { NULL_D, SIB_BLOB_LEN, EMPTY_NULL_ROOT, SPENT_MARKER, smtWalk, walkCore, walkAWitness, walkBWitness } from './walk-scripts.mjs';

/* BCH 2026 introspection opcodes not in asm.mjs's OP table (same set as pool-hook.mjs) */
const IX = {
    TXVERSION: 0xc2, INPUTINDEX: 0xc0, UTXOBYTECODE: 0xc7, UTXOTOKCAT: 0xce, UTXOTOKCOMMIT: 0xcf,
    OUTBYTECODE: 0xcd, OUTTOKCOMMIT: 0xd2, INPUTBYTECODE: 0xca,
};

export const CARRIER_LEN_MULTI6 = 210;         /* the WIRE carrier (newRoot rides the state commitment) */
const CARRIER_PREFIX = Buffer.from([0x6a, 0x4c, CARRIER_LEN_MULTI6]);
const sha = (b) => createHash('sha256').update(Buffer.from(b)).digest();

/* ─── walkA — input 4: walk nf0 from the state's nullSetRoot to midRoot ─── */
export function buildWalkAMulti6(categoryOnChainHex) {
    const catMutable = Buffer.concat([Buffer.from(categoryOnChainHex, 'hex'), Buffer.from([0x01])]);
    const a = new Asm(['midRoot', 'blob']);
    a.op(IX.TXVERSION, 0, 'tv').push(2).op(OP.NUMEQUALVERIFY, 2);
    a.op(IX.INPUTINDEX, 0, "ix").push(4).op(OP.NUMEQUALVERIFY, 2);
    /* the STATE input is the pool's state NFT (the same pin as the hook's check 2) */
    a.push(3).op(IX.UTXOTOKCAT, 1, 'icat').pushBytes(catMutable).op(OP.EQUALVERIFY, 2);
    /* the carrier: output 0 is exactly OP_RETURN <210 bytes> (the wire drops newRoot — the 223-B standard data limit is TRANSACTION-TOTAL) */
    a.push(0).op(IX.OUTBYTECODE, 1, 'ob');
    a.op(OP.SIZE, 1, 'ob', 'osz').push(CARRIER_PREFIX.length + CARRIER_LEN_MULTI6).op(OP.NUMEQUALVERIFY, 2);
    a.push(CARRIER_PREFIX.length).op(OP.SPLIT, 2, 'opre', 'pl').roll('opre');
    a.pushBytes(CARRIER_PREFIX).op(OP.EQUALVERIFY, 2);
    a.push(32).op(OP.SPLIT, 2, 'key', 'plrest').drop('plrest');
    /* the anchor: the state commitment's second half = nullSetRoot (64-B commitment) */
    a.push(3).op(IX.UTXOTOKCOMMIT, 1, 'com');
    a.push(32).op(OP.SPLIT, 2, 'noteRoot', 'anchor').drop('noteRoot');
    a.pushBytes(Buffer.alloc(32), 'curO');
    a.pushBytes(SPENT_MARKER, 'curN');
    a.push(0, 'bix');
    a.rename('midRoot', 'target');
    walkCore(a);
    return Uint8Array.from(a.code);
}

/* ─── walkB — input 5: walk nf1 from midRoot (walkA's published datum) ─── */
export function buildWalkBMulti6(categoryOnChainHex) {
    const catMutable = Buffer.concat([Buffer.from(categoryOnChainHex, 'hex'), Buffer.from([0x01])]);
    const a = new Asm(['blob']);
    a.op(IX.TXVERSION, 0, 'tv').push(2).op(OP.NUMEQUALVERIFY, 2);
    a.op(IX.INPUTINDEX, 0, "ix").push(5).op(OP.NUMEQUALVERIFY, 2);
    a.push(3).op(IX.UTXOTOKCAT, 1, 'icat').pushBytes(catMutable).op(OP.EQUALVERIFY, 2);
    a.push(0).op(IX.OUTBYTECODE, 1, 'ob');
    a.op(OP.SIZE, 1, 'ob', 'osz').push(CARRIER_PREFIX.length + CARRIER_LEN_MULTI6).op(OP.NUMEQUALVERIFY, 2);
    a.push(CARRIER_PREFIX.length).op(OP.SPLIT, 2, 'opre', 'pl').roll('opre');
    a.pushBytes(CARRIER_PREFIX).op(OP.EQUALVERIFY, 2);
    /* key = the carrier's nf1 slice: skip nf0 (32 B), take the next 32 B — same offsets as 201 */
    a.push(32).op(OP.SPLIT, 2, 'nf0skip', 'pl2').drop('nf0skip');
    a.push(32).op(OP.SPLIT, 2, 'key', 'plrest').drop('plrest');
    /* the anchor: midRoot = the first push of walkA's unlocking (INPUTBYTECODE(4)) */
    a.push(4).op(IX.INPUTBYTECODE, 1, 'in4');
    a.push(1).op(OP.SPLIT, 2, 'j0', 'r0').drop('j0');
    a.push(32).op(OP.SPLIT, 2, 'anchor', 'r1').drop('r1');
    a.pushBytes(Buffer.alloc(32), 'curO');
    a.pushBytes(SPENT_MARKER, 'curN');
    a.push(0, 'bix');
    /* the target: out1's commitment second half = finalNullRoot (64-B commitment) */
    a.push(1).op(IX.OUTTOKCOMMIT, 1, 'o1c');
    a.push(32).op(OP.SPLIT, 2, 'nr1', 'target').drop('nr1');
    walkCore(a);
    return Uint8Array.from(a.code);
}

export function buildWalkScriptsMulti6(categoryOnChainHex) {
    const walkA = buildWalkAMulti6(categoryOnChainHex);
    const walkB = buildWalkBMulti6(categoryOnChainHex);
    return {
        walkA, walkB,
        walkAHash: sha(walkA),
        walkBHash: sha(walkB),
        sizes: { walkA: walkA.length, walkB: walkB.length },
    };
}
