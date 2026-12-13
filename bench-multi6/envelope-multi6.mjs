// envelope-multi6.mjs — the multi6 ENVELOPE artifact module (design v2: the float-scriptSig carrier).
//
// MULTI6-ENVELOPE-CARRIER-DESIGN.md §3 — the in-action note-delivery + seed-only-recovery
// envelope. The packets ride the BCH-FLOAT input 6's unlocking bytecode:
//     float unlocking = pushData(pk ‖ H-redeem)     [the P2SH32 redeem = the LAST push, unchanged]
//     pk   = pushdata2(605) : ENV_MAGIC(4) ‖ ENV_VER(1) ‖ packets(3 × 200 B)
//     packet = epk(32) ‖ ct(168)                    [the NP01 construction over the 168-B multi6
//                                                     note opening: catHi 16 ‖ catLo 16 ‖ value 8 ‖
//                                                     ownerPub 32 ‖ rho 32 ‖ r 32 ‖ nk 32 — the
//                                                     ciphertext size == the plaintext (AES-CTR;
//                                                     integrity = the trial-decrypt cm-recompute,
//                                                     carrier.js:36-41 — NO MAC on the wire)]
//
// THE H-REDEEM (the env variant): the deployed tail prefixed by a 6-B self-selector so the
// SAME redeem serves the float (input 6 — carries pk) and the token holdings (input 7 — no pk):
//     OP_INPUTINDEX <6> NUMEQUAL IF DROP ENDIF ‖ <3> UTXOTOKCAT <catMutable> EQUALVERIFY TRUE
// At input 6 the stack starts [pk] → the IF pops it before the checks → clean [TRUE].
// At input 7 the stack starts []  → the IF skips → identical to the deployed redeem.
//
// The covenant NEVER hashes the packet content: the hook pins the push header, the magic +
// version, the EXACT total unlocking size, and the redeem-tail bytes; bytes [8..608) are the
// content window — opaque (tampering within it dies at trial-decryption, client-side).
import { OP, pushData, pushNum } from './asm.mjs';
import { createHash } from 'node:crypto';

const sha = (b) => createHash('sha256').update(Buffer.from(b)).digest();

/* ── the wire constants (frozen with this design; the client packet format is versioned) ── */
export const ENV_MAGIC = Buffer.from([0x4e, 0x45, 0x30, 0x32]);   /* 'NE02' — Nito Envelope v2 */
export const ENV_VER = Buffer.from([0x01]);
export const ENV_PACKET_LEN = 200;       /* epk(32) ‖ ct(168) — ct == the 168-B note opening */
export const ENV_PACKET_COUNT = 3;       /* every action creates exactly 3 out-notes (cm0-2) */
export const ENV_CONTENT_LEN = ENV_PACKET_LEN * ENV_PACKET_COUNT;                     /* 600 */
export const ENV_PAYLOAD_LEN = ENV_MAGIC.length + ENV_VER.length + ENV_CONTENT_LEN;    /* 605 */

/* ── the payload + the push ── */
export function envPayload(packets) {
    if (!Array.isArray(packets) || packets.length !== ENV_PACKET_COUNT) throw new Error(`the envelope carries exactly ${ENV_PACKET_COUNT} packets`);
    for (const p of packets) if (p.length !== ENV_PACKET_LEN) throw new Error(`each packet is ${ENV_PACKET_LEN} B (got ${p.length})`);
    /* NOTE: Array.prototype.flat does NOT flatten TypedArrays (Array.isArray is false for
       them — measured live: flat() passed the packets through whole and the payload came out
       8 B). Spread each packet explicitly. */
    return Uint8Array.from([...ENV_MAGIC, ...ENV_VER, ...packets.flatMap((p) => [...p])]);
}

/* the full float unlocking: pushData(payload) ‖ pushData(H-redeem) — the redeem LAST (the convention) */
export const floatUnlocking = (payload, H) =>
    Uint8Array.from([...pushData(Uint8Array.from(payload)), ...H.unlocking]);

/* a deterministic dummy packet set for the bench (the content is opaque to the covenant —
   the bench pins MECHANICS; the real crypto is client-side, carrier.js) */
export function dummyPackets(tag) {
    return Array.from({ length: ENV_PACKET_COUNT }, (_, i) => {
        const p = Buffer.alloc(ENV_PACKET_LEN);
        p[0] = tag; p[1] = i;                       /* per-packet identity for the tamper gates */
        p.fill(tag, 32, 64);                        /* the "epk" window */
        for (let j = 64; j < ENV_PACKET_LEN; j++) p[j] = (tag + i + j) & 0xff;
        return Uint8Array.from(p);
    });
}

/* ── THE ENV H-REDEEM (the deployed tail + the 6-B self-selector prefix) ── */
export function buildHLockEnv(categoryOnChainHex) {
    const catMutable = Buffer.concat([Buffer.from(categoryOnChainHex, 'hex'), Buffer.from([0x01])]);
    if (catMutable.length !== 33) throw new Error(`the pool category must be the 32-B on-chain form, got ${catMutable.length - 1}`);
    /* OP_INPUTINDEX(0xc0) <6> NUMEQUAL IF DROP ENDIF — then the deployed tail verbatim */
    return Uint8Array.from([
        0xc0, ...pushNum(6), OP.NUMEQUAL, OP.IF, OP.DROP, OP.ENDIF,
        ...pushNum(3), 0xce, ...pushData(Uint8Array.from(catMutable)), OP.EQUALVERIFY, OP.TRUE,
    ]);
}

/* the wrap + the pins the env hook consumes (the P2SH32-wrapped locking's SHA256) */
export function hLockPinsEnv(p2sh32fn, categoryOnChainHex) {
    const script = buildHLockEnv(categoryOnChainHex);
    const wrapped = p2sh32fn(script);
    return {
        script,
        locking: wrapped,
        lockingHash: sha(wrapped),
        unlocking: Uint8Array.from([...pushData(script)]),   /* the P2SH redeem push — the tokH input (no pk) */
    };
}

/* ── the pins for the hook's M-env block (all computed — no hand-maintained numbers) ── */
export function envPinsFor(payload, H) {
    const pkPush = pushData(Uint8Array.from(payload));       /* 0x4d ‖ lenLE2 ‖ payload (608 B) */
    if (pkPush.length !== 3 + ENV_PAYLOAD_LEN) throw new Error(`the pk push encoding changed: ${pkPush.length}`);
    const fu = floatUnlocking(payload, H);
    return {
        envHeader: Uint8Array.from(pkPush.slice(0, 3)),      /* 0x4d ‖ u16LE(605) */
        envMagic: Uint8Array.from(ENV_MAGIC),
        envVer: Uint8Array.from(ENV_VER),
        envContentLen: ENV_CONTENT_LEN,                       /* the opaque window, bytes [8..608) */
        hUnlockPush: Uint8Array.from(H.unlocking),            /* the redeem push — byte-compared */
        floatUnlockLen: fu.length,                            /* the EXACT total (608 + the redeem push) */
    };
}
