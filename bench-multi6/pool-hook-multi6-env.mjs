// pool-hook-multi6-env.mjs — the multi6 hook + THE ENVELOPE (design v2: the float-scriptSig carrier).
//
// A COPY of pool-hook-multi6.mjs's hook with ONE addition: the Me block — THE ENVELOPE PUSH pin
// (MULTI6-ENVELOPE-CARRIER-DESIGN.md §4). The ORIGINAL hook file stays byte-pinned as the
// deployed-generation reproduction oracle; this variant is the envelope-revision program body.
//
// THE Me CHECK (after M4 — it pins input 6's UNLOCKING, as M4 pins its locking + value):
//   INPUTBYTECODE(6) — the float's unlocking — must be EXACTLY
//       pushData(ENV_MAGIC ‖ ENV_VER ‖ 3 × 200-B packets) ‖ pushData(H-redeem)
//   pinned by: the EXACT total size, the pushdata2 header, the envelope magic + version, and the
//   redeem-tail byte-compare. Bytes [8..608) — the packet CONTENT — are NEVER hashed or compared:
//   the opacity guarantee. Tampering within the window dies at trial-decryption (client-side,
//   the Zcash-style cm-recompute note detection, carrier.js:36-41).
//
// NOTHING ELSE MOVES: the class dispatch, every count pin, the M3 dust pairs, the M4 float
// carve, the DC kill, the payout/deposit bindings — all byte-stable (the v2 carrier needs NO
// shape changes; the packets ride an input the action already carries).
import assert from 'node:assert/strict';
import { OP } from './asm.mjs';
import { sha } from './protocol.mjs';
import {
    CARRIER_LEN_MULTI6, CARRIER_PREFIX_MULTI6, STATE_INDEX, PAYOUT_DUST,
    carrierOfMulti6, carrierOutputMulti6, actionHashOfMulti6, covenantParamsMulti6,
} from './pool-hook-multi6.mjs';

export { CARRIER_LEN_MULTI6, CARRIER_PREFIX_MULTI6, STATE_INDEX, PAYOUT_DUST, carrierOfMulti6, carrierOutputMulti6, actionHashOfMulti6, covenantParamsMulti6 };

/* BCH 2026 introspection opcodes not in asm.mjs's OP table — the probe-verified set */
const IX = {
    TXVERSION: 0xc2, INPUTINDEX: 0xc0, TXINPUTCOUNT: 0xc3, TXOUTPUTCOUNT: 0xc4,
    UTXOVALUE: 0xc6, UTXOBYTECODE: 0xc7, INPUTBYTECODE: 0xca, OUTBYTECODE: 0xcd,
    UTXOTOKCAT: 0xce, UTXOTOKCOMMIT: 0xcf, UTXOTOKAMT: 0xd0,
    OUTTOKCAT: 0xd1, OUTTOKCOMMIT: 0xd2, OUTTOKAMT: 0xd3, OUTPUTVALUE: 0xcc,
    REVERSEBYTES: 0xbc,
};

/* v3m = { walkAHash, walkBHash, hLockHash, payoutDust?, …envPins } — the walk/H digests plus
   the ENVELOPE pins (envelope-multi6.mjs envPinsFor): envHeader, envMagic, envVer,
   envContentLen, hUnlockPush, floatUnlockLen. */
export function covenantHookMulti6Env(P, v3m) {
    const PAYOUT = v3m.payoutDust ?? PAYOUT_DUST;
    for (const k of ['walkAHash', 'walkBHash', 'hLockHash']) assert.ok(v3m[k] && v3m[k].length === 32, `v3m.${k} must be the 32-B sha256 of the wrapped locking`);
    for (const k of ['envHeader', 'envMagic', 'envVer', 'hUnlockPush']) assert.ok(v3m[k] && v3m[k].length > 0, `v3m.${k} must be the envelope pin bytes`);
    assert.ok(Number.isInteger(v3m.envContentLen) && v3m.envContentLen > 0, 'v3m.envContentLen');
    assert.ok(Number.isInteger(v3m.floatUnlockLen) && v3m.floatUnlockLen > 0, 'v3m.floatUnlockLen');
    /* MULTI6_DEBUG_STOP=N — the bisect knob (default 0 = the full hook). Stages: 1=m1 … 4=m4,
       5=m4w, 6=m5, 7=m6, 8=mM0, 9=mM4, 83=Me (the envelope), 10=mM3, 11=mM5, 12=m9. */
    const STOP = Number(process.env.MULTI6_DEBUG_STOP ?? 0);
    return (a) => {
        const stage = (n) => { if (STOP === n) { while (a.st.length > D0) a.drop(a.st[a.st.length - 1]); return true; } return false; };
        let D0 = 0;
        a.pick('n0', 'k0');
        a.pick('n1', 'k1');
        D0 = a.st.length;

        const inByte = (i, as) => { a.push(i).op(IX.UTXOBYTECODE, 1, as); };
        const outByte = (i, as) => { a.push(i).op(IX.OUTBYTECODE, 1, as); };
        const inVal = (i, as) => { a.push(i).op(IX.UTXOVALUE, 1, as); };
        const outVal = (i, as) => { a.push(i).op(IX.OUTPUTVALUE, 1, as); };
        const inCat = (i, as) => { a.push(i).op(IX.UTXOTOKCAT, 1, as); };
        const inAmt = (i, as) => { a.push(i).op(IX.UTXOTOKAMT, 1, as); };
        const outCat = (i, as) => { a.push(i).op(IX.OUTTOKCAT, 1, as); };
        const outAmt = (i, as) => { a.push(i).op(IX.OUTTOKAMT, 1, as); };
        const pinHLock = (side, i) => {
            if (side === 'in') inByte(i, 'hb'); else outByte(i, 'hb');
            a.pick('hb').op(OP.SHA256, 1, 'hbh');
            a.pushBytes(v3m.hLockHash).op(OP.EQUALVERIFY, 2);
        };
        const pinCat = (side, i) => {
            a.pick('catR');
            if (side === 'in') inCat(i, 'hc'); else outCat(i, 'hc');
            a.op(OP.EQUALVERIFY, 2);
        };

        /* ── 1. tx.version == 2 ─────────────────────────────────────────────── */
        a.op(IX.TXVERSION, 0, 'tv').push(2).op(OP.NUMEQUALVERIFY, 2);
        a.mark('m1'); if (stage(1)) return;

        /* ── 2. the STATE input (3) carries the pool category as a MUTABLE NFT ─ */
        a.push(STATE_INDEX).op(IX.UTXOTOKCAT, 1, 'icat');
        a.pushBytes(P.catMutable).op(OP.EQUALVERIFY, 2);
        a.mark('m2'); if (stage(2)) return;

        /* ── 3. the carrier: output 0 is exactly OP_RETURN <210 bytes> ──────── */
        a.push(0).op(IX.OUTBYTECODE, 1, 'ob');
        /* OP_SIZE is NON-POPPING on the BCH-2026 VM — model pop-1/push-2 (the stock FILL form) */
        a.op(OP.SIZE, 1, 'ob', 'osz').push(CARRIER_PREFIX_MULTI6.length + CARRIER_LEN_MULTI6).op(OP.NUMEQUALVERIFY, 2);
        a.push(CARRIER_PREFIX_MULTI6.length).op(OP.SPLIT, 2, 'opre', 'pl').roll('opre');
        a.pushBytes(CARRIER_PREFIX_MULTI6).op(OP.EQUALVERIFY, 2);
        a.mark('m3'); if (stage(3)) return;

        /* ── 4. split the payload at the FROZEN offsets (newRoot is NOT on the wire) ── */
        const take = (l, name) => { a.push(l).op(OP.SPLIT, 2, name, 'pl'); };
        take(32, 'nf0'); take(32, 'nf1'); take(32, 'cm0'); take(32, 'cm1'); take(32, 'cm2');
        take(16, 'dcHi'); take(16, 'dcLo');
        take(8, 'pv8'); take(1, 'pvS1'); take(8, 'bch8'); take(1, 'bchS1');
        a.drop('pl');   /* the 0-length remainder — the 10 fields consume the wire exactly */
        a.roll('pv8').op(OP.BIN2NUM, 1, 'pv');
        a.roll('pvS1').op(OP.BIN2NUM, 1, 'pvSign');
        a.roll('bch8').op(OP.BIN2NUM, 1, 'bch');
        a.roll('bchS1').op(OP.BIN2NUM, 1, 'bchSign');
        /* the signs ∈ {0,1} */
        for (const s of ['pvSign', 'bchSign']) {
            a.pick(s).push(0).op(OP.GREATERTHANOREQUAL, 2, 'sLo').op(OP.VERIFY, 1);
            a.pick(s).push(1).op(OP.LESSTHANOREQUAL, 2, 'sHi').op(OP.VERIFY, 1);
        }
        a.mark('m4'); if (stage(4)) return;

        /* ── 4w. the walk inputs' lockings are the walk scripts ─────────────── */
        for (const [j, h] of [[4, v3m.walkAHash], [5, v3m.walkBHash]]) {
            inByte(j, 'wl');
            a.pick('wl').op(OP.SHA256, 1, 'wh');
            a.pushBytes(h).op(OP.EQUALVERIFY, 2);
        }
        a.mark('m4w'); if (stage(5)) return;

        /* ── 5. n0 == the stored merkle root (the STATE commitment's first half) ── */
        a.push(STATE_INDEX).op(IX.UTXOTOKCOMMIT, 1, 'com');
        a.pick('com').push(32).op(OP.SPLIT, 2, 'stored', 'oldNull');
        a.drop('oldNull');
        /* byte comparison, not numeric (a 32-B push decodes negative when its top byte >= 0x80) */
        a.pick('k0').push(32).op(OP.NUM2BIN, 2, 'n0le');
        a.pick('stored').pick('n0le').op(OP.EQUALVERIFY, 2);
        a.mark('m5'); if (stage(6)) return;

        /* ── 6. n1 == SHA256(242-B packed preimage, BE limbs), top 3 bits cleared ── */
        a.push(1).op(IX.OUTTOKCOMMIT, 1, 'o1c6');
        a.pick('o1c6').push(32).op(OP.SPLIT, 2, 'newRoot', 'nulTail6');
        a.drop('nulTail6');
        const rev = (name) => { a.pick(name).op(IX.REVERSEBYTES, 1, name + '_be'); };
        rev('nf0'); rev('nf1'); rev('cm0'); rev('cm1'); rev('cm2'); rev('dcHi'); rev('dcLo'); rev('newRoot');
        const be8 = (name) => { a.pick(name).push(8).op(OP.NUM2BIN, 2, name + '_le8').op(IX.REVERSEBYTES, 1, name + '_be'); };
        be8('pv'); be8('bch');
        const be1 = (name) => { a.pick(name).push(1).op(OP.NUM2BIN, 2, name + '_b1'); };
        be1('pvSign'); be1('bchSign');
        a.pick('nf0_be').pick('nf1_be').op(OP.CAT, 2, 'c1');
        a.pick('cm0_be').pick('cm1_be').op(OP.CAT, 2, 'c2a');
        a.pick('c2a').pick('cm2_be').op(OP.CAT, 2, 'c2');
        a.pick('dcHi_be').pick('dcLo_be').op(OP.CAT, 2, 'c3');
        a.pick('pv_be').pick('pvSign_b1').op(OP.CAT, 2, 'c4');
        a.pick('bch_be').pick('bchSign_b1').op(OP.CAT, 2, 'c5');
        a.pick('c1').pick('c2').op(OP.CAT, 2, 'd1');
        a.pick('d1').pick('c3').op(OP.CAT, 2, 'd2');
        a.pick('c4').pick('c5').op(OP.CAT, 2, 'd3');
        a.pick('d2').pick('d3').op(OP.CAT, 2, 'd4');
        a.pick('d4').pick('newRoot_be').op(OP.CAT, 2, 'pre');
        a.op(OP.SIZE, 1, 'pre', 'presz').push(242).op(OP.NUMEQUALVERIFY, 2);
        a.pick('pre').op(OP.SHA256, 1, 'h');
        a.pick('h').push(1).op(OP.SPLIT, 2, 'h0', 'hrest');
        a.roll('h0').pushBytes(Buffer.from([0x1f])).op(OP.AND, 2, 'hm');
        a.pick('hm').pick('hrest').op(OP.CAT, 2, 'hcat');
        a.pick('hcat').op(IX.REVERSEBYTES, 1, 'hle');
        a.pick('hle').op(OP.BIN2NUM, 1, 'dg');
        a.pick('dg').pick('k1').op(OP.NUMEQUALVERIFY, 2);
        a.mark('m6'); if (stage(7)) return;

        /* ── M0. the class scalars (every field already proof-bound by check 6) ── */
        a.pick('pv').push(0).op(OP.NUMNOTEQUAL, 2, 'pvNz');
        a.pick('bch').push(0).op(OP.NUMNOTEQUAL, 2, 'bchNz');
        a.pick('pvSign').push(1).op(OP.NUMEQUAL, 2, 'pvOut');
        a.pick('bchSign').push(1).op(OP.NUMEQUAL, 2, 'bchOut');
        a.pick('pvNz').op(OP.NOT, 1, 'pvZ');
        a.pick('bchOut').op(OP.NOT, 1, 'bchIn');
        a.pick('bchNz').op(OP.NOT, 1, 'bchZ');
        a.pick('dcLo').pick('dcHi').op(OP.CAT, 2, 'catR');
        a.mark('mM0'); if (stage(8)) return;

        /* ── M4. THE BCH FLOAT (always) — the exact-equality fee carve ──────── */
        pinHLock('in', 6); if (stage(81)) return;
        pinHLock('out', 7); if (stage(82)) return;
        inVal(6, 'fIn');
        outVal(7, 'fOut');   /* out7 = the BCH float' (the two-part map is reverted) */
        a.pick('bch').pick('bchSign').op(OP.MUL, 2, 'bxs');
        a.pick('bxs').push(2).op(OP.MUL, 2, 'bx2');
        a.pick('fIn').pick('bch').op(OP.ADD, 2, 'fSum');
        a.pick('fSum').pick('bx2').op(OP.SUB, 2, 'fExp');
        a.pick('fOut').pick('fExp').op(OP.NUMEQUALVERIFY, 2);
        a.mark('mM4'); if (stage(9)) return;

        /* ── Me. THE ENVELOPE PUSH (input 6's unlocking — THE FLOAT) ──────────── */
        /*  Presence + shape enforced on EVERY action (this check is unconditional — it runs
            before the class dispatch); the packet CONTENT (bytes [8..608)) is never hashed —
            OPAQUE by construction. The packets: the 3 encrypted out-note openings, one push,
            same-tx (atomic delivery + seed-only recovery — MULTI6-ENVELOPE-CARRIER-DESIGN.md). */
        a.push(6).op(IX.INPUTBYTECODE, 1, 'fu');
        a.op(OP.SIZE, 1, 'fu', 'fusz').pick('fusz').push(v3m.floatUnlockLen).op(OP.NUMEQUALVERIFY, 2);
        a.pick('fu').push(3).op(OP.SPLIT, 2, 'eh', 'er').pick('eh').pushBytes(v3m.envHeader).op(OP.EQUALVERIFY, 2);
        a.pick('er').push(4).op(OP.SPLIT, 2, 'em', 'er2').pick('em').pushBytes(v3m.envMagic).op(OP.EQUALVERIFY, 2);
        a.pick('er2').push(1).op(OP.SPLIT, 2, 'ev', 'er3').pick('ev').pushBytes(v3m.envVer).op(OP.EQUALVERIFY, 2);
        a.pick('er3').push(v3m.envContentLen).op(OP.SPLIT, 2, 'ec', 'erd').drop('ec');
        a.pick('erd').pushBytes(v3m.hUnlockPush).op(OP.EQUALVERIFY, 2);
        a.mark('mMe'); if (stage(83)) return;

        /* ── M3. THE DUST PAIRS (always) — the self-perpetuating UTXO set ──── */
        for (const [i, o] of [[0, 2], [1, 3], [2, 4], [4, 5], [5, 6]]) {
            inByte(i, 'ib'); outByte(o, 'obb'); a.op(OP.EQUALVERIFY, 2);
            inVal(i, 'iv'); outVal(o, 'ov'); a.op(OP.NUMEQUALVERIFY, 2);
        }
        inVal(3, 'sv'); outVal(1, 'sov'); a.op(OP.NUMEQUALVERIFY, 2);
        a.mark('mM3'); if (stage(10)) return;

        /* ── U. UNSHIELD (pvNz && pvSign=1): count 8/10, tokH in/out, payout ── */
        a.pick('pvNz').pick('pvOut').op(OP.BOOLAND, 2, 'gU').pick('gU').op(OP.IF, 1);
        const S0U = a.st.length;   /* restore the symbolic depth at body end — the false path never
           materializes these items, so without the restore the D0 drop-count overshoots and eats
           a head item (the 48-B SPLIT failure — the classic stack-shift signature) */
        a.op(IX.TXINPUTCOUNT, 0, 'cntU').push(8).op(OP.NUMEQUALVERIFY, 2);
        a.op(IX.TXOUTPUTCOUNT, 0, 'ocU').push(10).op(OP.NUMEQUALVERIFY, 2);
        pinHLock('in', 7);
        pinCat('in', 7);
        inAmt(7, 'hIn');
        pinHLock('out', 8);
        pinCat('out', 8);
        outAmt(8, 'o8a');
        a.pick('hIn').pick('pv').op(OP.SUB, 2, 'hExpU');
        a.pick('o8a').pick('hExpU').op(OP.NUMEQUALVERIFY, 2);
        inVal(7, 'h7v'); outVal(8, 'o8v'); a.op(OP.NUMEQUALVERIFY, 2);
        /* the payout: out9 = depCat, pvAbs, the pinned dust sats */
        pinCat('out', 9);
        outAmt(9, 'p9a'); a.pick('p9a').pick('pv').op(OP.NUMEQUALVERIFY, 2);
        outVal(9, 'p9v'); a.pick('p9v').push(PAYOUT).op(OP.NUMEQUALVERIFY, 2);
        while (a.st.length > S0U) a.drop(a.st[a.st.length - 1]);
        a.op(OP.ENDIF, 0);
        if (stage(101)) return;   /* fine bisect */

        /* ── DE. DEPOSIT-EXISTING (pvNz && pvSign=0 && count=9) ────────────── */
        a.pick('pvNz').pick('bchIn').op(OP.BOOLAND, 2, 'gD');   /* any deposit (pv>0, sign=0) */
        a.op(IX.TXINPUTCOUNT, 0, 'cntD').push(9).op(OP.NUMEQUAL, 2, 'c9');
        a.pick('gD').pick('c9').op(OP.BOOLAND, 2, 'gDE').pick('gDE').op(OP.IF, 1);
        const S0DE = a.st.length;   /* the false-path restore (see S0U) */
        /* the user's change may ride as ONE final output: TXOUTPUTCOUNT ∈ [9, 11) */
        a.op(IX.TXOUTPUTCOUNT, 0, 'ocD'); a.push(9); a.push(11); a.op(OP.WITHIN, 3, 'ocDw').op(OP.VERIFY, 1);
        pinHLock('in', 7);
        pinCat('in', 7);
        inAmt(7, 'hIn');
        /* in8 = the user's signed deposit: the deposit-category binding BY INTROSPECTION */
        pinCat('in', 8);
        inAmt(8, 'u8a'); a.pick('u8a').pick('pv').op(OP.NUMEQUALVERIFY, 2);
        /* out8 = the grown holdings */
        pinHLock('out', 8);
        pinCat('out', 8);
        outAmt(8, 'o8a');
        a.pick('hIn').pick('pv').op(OP.ADD, 2, 'hExpD');
        a.pick('o8a').pick('hExpD').op(OP.NUMEQUALVERIFY, 2);
        inVal(7, 'h7v'); outVal(8, 'o8v'); a.op(OP.NUMEQUALVERIFY, 2);
        while (a.st.length > S0DE) a.drop(a.st[a.st.length - 1]);
        a.op(OP.ENDIF, 0);
        if (stage(102)) return;   /* fine bisect */

        /* ── DS. DEPOSIT-SPAWN (pvNz && pvSign=0 && count=8) ────────────────── */
        a.op(IX.TXINPUTCOUNT, 0, 'cntS').push(8).op(OP.NUMEQUAL, 2, 'c8');
        a.pick('gD').pick('c8').op(OP.BOOLAND, 2, 'gDS').pick('gDS').op(OP.IF, 1);
        const S0DS = a.st.length;   /* the false-path restore (see S0U) */
        a.op(IX.TXOUTPUTCOUNT, 0, 'ocS'); a.push(9); a.push(11); a.op(OP.WITHIN, 3, 'ocSw').op(OP.VERIFY, 1);
        /* in7 = the user's signed deposit (the category's FIRST shield — no holdings exist) */
        pinCat('in', 7);
        inAmt(7, 'u7a'); a.pick('u7a').pick('pv').op(OP.NUMEQUALVERIFY, 2);
        /* out8 = the SPAWNED holdings: exactly pvAbs of depCat */
        pinHLock('out', 8);
        pinCat('out', 8);
        outAmt(8, 'o8a'); a.pick('o8a').pick('pv').op(OP.NUMEQUALVERIFY, 2);
        while (a.st.length > S0DS) a.drop(a.st[a.st.length - 1]);
        a.op(OP.ENDIF, 0);
        if (stage(103)) return;   /* fine bisect */

        /* ── T. BCH-TOPUP (pv=0 && bch>0 && bchSign=0): the user's sats in ── */
        a.pick('pvZ').pick('bchNz').op(OP.BOOLAND, 2, 't0');
        a.pick('t0').pick('bchIn').op(OP.BOOLAND, 2, 'gT').pick('gT').op(OP.IF, 1);
        const S0T = a.st.length;   /* the false-path restore (see S0U) */
        a.op(IX.TXINPUTCOUNT, 0, 'cntT').push(8).op(OP.NUMEQUALVERIFY, 2);
        a.op(IX.TXOUTPUTCOUNT, 0, 'ocT'); a.push(8); a.push(10); a.op(OP.WITHIN, 3, 'ocTw').op(OP.VERIFY, 1);
        /* in7 = the user's P2PKH sats input — pv=0 so no token pin; the float leg's +bchAbs
           forces the sats to come from this input (every other pair is pinned exact) */
        while (a.st.length > S0T) a.drop(a.st[a.st.length - 1]);
        a.op(OP.ENDIF, 0);
        if (stage(104)) return;   /* fine bisect */

        /* ── E. TRANSFER / MULTI2 / THE FEE CARVE (pv=0, no user IO): count 7/8 ── */
        a.pick('bchZ').pick('bchOut').op(OP.BOOLOR, 2, 'e0');
        a.pick('pvZ').pick('e0').op(OP.BOOLAND, 2, 'gE').pick('gE').op(OP.IF, 1);
        const S0E = a.st.length;   /* the false-path restore (see S0U) */
        a.op(IX.TXINPUTCOUNT, 0, 'cntE').push(7).op(OP.NUMEQUALVERIFY, 2);
        a.op(IX.TXOUTPUTCOUNT, 0, 'ocE').push(8).op(OP.NUMEQUALVERIFY, 2);
        while (a.st.length > S0E) a.drop(a.st[a.st.length - 1]);
        a.op(OP.ENDIF, 0);
        if (stage(105)) return;   /* fine bisect */

        /* ── DC. THE DEPOSIT-CLASS COMPLETENESS (the coverage kill) ──────────── */
        a.pick('gD').op(OP.IF, 1);
        const S0DC = a.st.length;   /* the false-path restore (see S0U) */
        a.op(IX.TXINPUTCOUNT, 0, 'cntDC'); a.push(8); a.push(10); a.op(OP.WITHIN, 3, 'cntDCw').op(OP.VERIFY, 1);
        while (a.st.length > S0DC) a.drop(a.st[a.st.length - 1]);
        a.op(OP.ENDIF, 0);
        if (stage(106)) return;   /* fine bisect */
        a.mark('mM5'); if (stage(11)) return;

        /* ── 9. out1 = the new state (R, catMutable, 64-B commitment, NFT-only) ── */
        outByte(1, 'o1b'); inByte(3, 'own'); a.op(OP.EQUALVERIFY, 2); if (stage(801)) return;
        outCat(1, 'o1c'); a.pushBytes(P.catMutable); a.op(OP.EQUALVERIFY, 2); if (stage(802)) return;
        a.push(1).op(IX.OUTTOKCOMMIT, 1, 'o1com');
        a.op(OP.SIZE, 1, 'o1com', 'csz').push(64).op(OP.NUMEQUALVERIFY, 2); if (stage(803)) return;
        a.drop('o1com');
        outAmt(1, 'o1amt'); a.pick('o1amt').push(0).op(OP.NUMEQUALVERIFY, 2);
        a.mark('m9'); if (stage(12)) return;

        /* ── 11. drop everything this hook created, restoring the head's stack ── */
        while (a.st.length > D0) a.drop(a.st[a.st.length - 1]);
    };
}
