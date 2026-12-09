// hlock-multi6.mjs — the H-LOCKING: the state-pin covenant for the multi-asset pool's holdings.
//
// MULTI6-COVENANT-PORT-DESIGN.md §4, REVISED (the cycle break): the communal BCH float UTXO
// (input 6, always present) and every per-category token-holdings UTXO lock to ONE minimal
// covenant — "this UTXO may only be spent in a transaction whose input 3 carries the pool
// category as a mutable NFT" (the SAME shape pin the walk scripts and the hook's check 2 use).
//
// WHY THE STATE PIN AND NOT AN R-PIN: pinning R's locking here is CIRCULAR (R's hook pins the
// H-locking's hash → the H-locking embedding R's locking changes R's bytes → no fixed point).
// The state pin is EQUIVALENT in the new generation: the state NFT is the ONLY pool-category
// mutable NFT that can ever exist — no blanks, no fuel tags, no minting NFT ("the only mint in
// the pool's life = genesis; the category never mints again"), and any transaction that spends
// the state UTXO must execute the program R successfully — i.e. it IS a real Groth16 action
// under the pool VK, whose hook enforces THIS transaction's holdings rules (the exact float
// delta, the per-category holdings arithmetic, the spawn case). The holdings cannot move
// outside a real action; the program R IS the holdings covenant's enforcement engine.
//
// The script has NO witness items: the unlocking is just the redeem push (P2SH32-wrapped).
import { OP, pushData, pushNum } from './asm.mjs';
import { createHash } from 'node:crypto';

const sha = (b) => createHash('sha256').update(Buffer.from(b)).digest();

/* <3> UTXOTOKCAT <catMutable 33B> EQUALVERIFY <1> — UTXOTOKCAT = 0xce (probe-verified) */
export function buildHLock(categoryOnChainHex) {
    const catMutable = Buffer.concat([Buffer.from(categoryOnChainHex, 'hex'), Buffer.from([0x01])]);
    if (catMutable.length !== 33) throw new Error(`the pool category must be the 32-B on-chain form, got ${catMutable.length - 1}`);
    return Uint8Array.from([...pushNum(3), 0xce, ...pushData(Uint8Array.from(catMutable)), OP.EQUALVERIFY, OP.TRUE]);
}

/* the wrap + the pins the hook consumes (the P2SH32-wrapped locking's SHA256) */
export function hLockPins(p2sh32fn, categoryOnChainHex) {
    const h = buildHLock(categoryOnChainHex);
    const wrapped = p2sh32fn(h);
    return {
        script: h,
        locking: wrapped,
        lockingHash: sha(wrapped),
        unlocking: Uint8Array.from([...pushData(h)]),   /* the P2SH redeem push — no witness items */
    };
}
