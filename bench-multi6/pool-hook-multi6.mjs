// pool-hook-multi6.mjs — the MULTI-ASSET fee-from-pool generation's covenant hook.
//
// The port of pool-hook-bls.mjs to the multi-asset circuit (MULTI6-COVENANT-PORT-DESIGN.md §5).
// The circuit is the spec (circuits/pool-multi6_bls12381.circom, FROZEN): the hook mirrors the
// proof's public legs exactly and pins everything else by introspection. Runs in the HEAD (input
// 0's role body) right after the statement section decodes n0/n1 — same precondition as the
// deployed hook.
//
// WHAT DIES vs the deployed BLS hook (ruling 112b4b5 item 3 — removal):
//   - the FUEL PAIR and its 4c/4g tag checks (nothing is consumed per action);
//   - the balance check 8 (the balances ride the per-category holdings UTXOs, not the state NFT).
//
// THE MULTI TX SHAPES (the class dispatch runs on the carrier fields VERIFIED against the proof
// by check 6 — the class is proof-bound before any shape check consumes it; the program's graph
// pin bounds TXINPUTCOUNT to [7, 8], the hook pins the EXACT count per class):
//   inputs  0,1,2 = three tokenless program-dust UTXOs (locked to R, self-perpetuating)
//           3      = the state NFT (locked to R)
//           4,5    = walkA/walkB (the nullifier-set SMT scripts + the R-pin leg)
//           6      = the communal BCH float (H-locking, ALWAYS present)
//           7      = the token holdings of the action's public category (unshield / deposit-existing)
//                    OR the user's P2PKH deposit (deposit-spawn / bch-topup)
//           8      = the user's P2PKH deposit (deposit-existing only)
//   outputs 0 = the 242-B carrier OP_RETURN   1 = the new state (R, NFT-only)
//           2,3,4 = the fresh program dust    5,6 = walkA'/walkB'   7 = the BCH float'
//           8      = the token holdings'      9 = the unshield payout (P2PKH, depCat, pvAbs, dust)
//           +1     = the user's change (the deposit/topup classes ONLY — it can only come from the
//                    user's own input sats; every pool leg is pinned exact)
//
//   class (the VERIFIED carrier)        TXIN  TXOUT       index 7          index 8
//   transfer / multi2 / fee (pv=0)        7     8         —                —
//   unshield (pv>0, pvSign=1)             8    10        tokH             — (payout @9)
//   deposit-SPAWN (pv>0, pvSign=0)         8    9|10       user P2PKH       —
//   bch-topup (pv=0, bchSign=0)            8    8|9       user P2PKH       —
//   deposit-EXISTING (pv>0, pvSign=0)      9    9|10       tokH             user P2PKH
//   (the first six inputs are ALWAYS [prog0, prog1, prog2, state, walkA, walkB]; the float
//    rides index 6 as the 7th — the classes above add 0/1/2 more inputs beyond it)
//
// THE EXACT-EQUALITY FEE CARVE (the liveness absolute): every pool pair is pinned exact (the dust
// pairs, the state, the walks, the holdings' token legs) and the BCH float moves by EXACTLY
// bchAbs·(1−bchSign) − bchAbs·bchSign — with no public BCH output, the float's shortfall IS the
// fee: on a fee action the fee == bchAbs (transfer) or bchAbs − payoutDust (unshield) EXACTLY;
// nothing beyond the proof-declared bchAbs can vanish. On deposit/topup the fee and the user's
// change come out of the USER's own input sats (user-authorized), while the float still moves by
// exactly the declared flow.
//
// THE WALKS + THE HOLDINGS are pinned by the SHA256 of their P2SH32-wrapped lockings (the 4w
// pattern) — the walks at 4/5, the float at 6, the holdings at 7 when present. The R-pin leg
// inside those scripts makes outside-action spends impossible; the hook pins the action-side
// continuity.
import assert from 'node:assert/strict';
import { OP } from './asm.mjs';
import { sha } from './protocol.mjs';

/* BCH 2026 introspection opcodes not in asm.mjs's OP table — the probe-verified set
   (UTXOVALUE 0xc6 / OUTPUTVALUE 0xcc per the deployed vending covenant's probes) */
const IX = {
    TXVERSION: 0xc2, INPUTINDEX: 0xc0, TXINPUTCOUNT: 0xc3, TXOUTPUTCOUNT: 0xc4,
    UTXOVALUE: 0xc6, UTXOBYTECODE: 0xc7, INPUTBYTECODE: 0xca, OUTBYTECODE: 0xcd,
    UTXOTOKCAT: 0xce, UTXOTOKCOMMIT: 0xcf, UTXOTOKAMT: 0xd0,
    OUTTOKCAT: 0xd1, OUTTOKCOMMIT: 0xd2, OUTTOKAMT: 0xd3, OUTPUTVALUE: 0xcc,
    REVERSEBYTES: 0xbc,
};

/* THE WIRE CARRIER: 210 bytes — the packed layout MINUS newRoot. The 223-B standard
   data-carrier limit is TRANSACTION-TOTAL (the two-part split measured 250 B — still over),
   so newRoot leaves the wire: the new state output's commitment FIRST HALF is the newRoot,
   and the actionHash preimage binds it (the hook hashes the state-read root into the preimage
   and compares against the proof-bound n1 — the proof itself pins the state's root, a
   TIGHTER binding than the old carrier compare). The 242-B PREIMAGE (which includes newRoot)
   is FROZEN with the circuit; only the wire drops the last field.
   The 210-B wire layout (the frozen offsets, LE limbs):
     nf0(32) nf1(32) cm0(32) cm1(32) cm2(32) dcHi(16) dcLo(16) pv(8) pvSign(1) bch(8) bchSign(1) */
export const CARRIER_LEN_MULTI6 = 210;
export const CARRIER_PREFIX_MULTI6 = Buffer.from([0x6a, 0x4c, CARRIER_LEN_MULTI6]);
export const STATE_INDEX = 3;          /* the state NFT rides input 3 (role 3's own input) */
export const PAYOUT_DUST = 1000n;      /* the unshield payout's pinned sats (P2PKH+token dust floor) */

/* the frozen offsets — [start, len) per field, LE limbs (the deployed convention; the walk
   scripts' key extraction and the nullifier SMT tooling stay byte-identical) */
export const CARRIER_FIELDS_MULTI6 = [
    ['nf0', 0, 32], ['nf1', 32, 32], ['cm0', 64, 32], ['cm1', 96, 32], ['cm2', 128, 32],
    ['dcHi', 160, 16], ['dcLo', 176, 16], ['pv8', 192, 8], ['pvSign', 200, 1],
    ['bch8', 201, 8], ['bchSign', 209, 1],
];   /* the 12th field (newRoot) rides the state output's commitment first half, not the wire */

/* the JS mirrors (the build/test harnesses + the op tooling consume these) */
const le = (v, l) => { const b = Buffer.alloc(l); let x = BigInt(v); for (let i = 0; i < l; i++) { b[i] = Number(x & 0xffn); x >>= 8n; } return b; };
const be = (v, l) => Buffer.from(le(v, l)).reverse();
export function carrierOfMulti6({ nf0, nf1, cm0, cm1, cm2, depCatHi, depCatLo, pv, pvSign, bch, bchSign }) {
    const b = Buffer.concat([le(nf0, 32), le(nf1, 32), le(cm0, 32), le(cm1, 32), le(cm2, 32),
        le(depCatHi, 16), le(depCatLo, 16), le(pv, 8), le(pvSign, 1), le(bch, 8), le(bchSign, 1)]);
    assert.equal(b.length, CARRIER_LEN_MULTI6, 'the 210-B wire carrier');
    return b;
}
export const carrierOutputMulti6 = (payload) => Buffer.from([0x6a, 0x4c, payload.length, ...payload]);

/* n1 = SHA256(the SAME fields, BIG-ENDIAN) with the top 3 bits of the BE digest cleared — the
   circuit's Sha256(1936) preimage, byte-for-byte (the generator's actionHashPacked twin) */
export function actionHashOfMulti6({ nf0, nf1, cm0, cm1, cm2, depCatHi, depCatLo, pv, pvSign, bch, bchSign, newRoot }) {
    const pre = Buffer.concat([be(nf0, 32), be(nf1, 32), be(cm0, 32), be(cm1, 32), be(cm2, 32),
        be(depCatHi, 16), be(depCatLo, 16), be(pv, 8), be(pvSign, 1), be(bch, 8), be(bchSign, 1), be(newRoot, 32)]);
    assert.equal(pre.length, 242, 'the packed preimage');
    const h = Buffer.from(sha(pre)); h[0] &= 0x1f;
    return BigInt('0x' + h.toString('hex'));
}

export function covenantParamsMulti6({ categoryOnChain }) {
    const catOn = Buffer.from(categoryOnChain, 'hex');
    return {
        categoryOnChain: catOn,
        categoryDisplay: Buffer.from(catOn).reverse(),
        catMutable: Buffer.concat([catOn, Buffer.from([0x01])]),
        catBare: catOn,
    };
}

/* v3m = { walkAHash, walkBHash, hLockHash, payoutDust? } — the SHA256 digests of the
   P2SH32-WRAPPED walk scripts and the H-locking (the 4w pin pattern), all 32-B buffers. */
export function covenantHookMulti6(P, v3m) {
    const PAYOUT = v3m.payoutDust ?? PAYOUT_DUST;
    for (const k of ['walkAHash', 'walkBHash', 'hLockHash']) assert.ok(v3m[k] && v3m[k].length === 32, `v3m.${k} must be the 32-B sha256 of the wrapped locking`);
    /* MULTI6_DEBUG_STOP=N — the bisect knob (default 0 = the full hook): after stage N the hook
       drops to D0 and returns, leaving the rest of the program (the fold + the pairing) to run;
       a tx that still VALIDATES proves stages 1..N correct. Stages: 1=m1 … 4=m4, 5=m4w, 6=m5,
       7=m6, 8=mM0, 9=mM4, 10=mM3, 11=mM5, 12=m9. */
    const STOP = Number(process.env.MULTI6_DEBUG_STOP ?? 0);
    return (a) => {
        const stage = (n) => { if (STOP === n) { while (a.st.length > D0) a.drop(a.st[a.st.length - 1]); return true; } return false; };
        let D0 = 0;   /* set below — hoisted for the stage() closure */
        /* capture the two public inputs FIRST (the deployed discipline) */
        a.pick('n0', 'k0');
        a.pick('n1', 'k1');
        D0 = a.st.length;

        /* the introspection helpers (each pushes its named item) */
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
        const pinCat = (side, i) => {   /* the byte-compare against catR (the on-chain category) */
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
        /*  newRoot comes from the NEW STATE's commitment first half (out1) — the preimage binds
            it to the proof (a tighter binding than the old carrier compare: the proof itself
            pins the state's root). Read it BEFORE the reversals. */
        a.push(1).op(IX.OUTTOKCOMMIT, 1, 'o1c6');
        a.pick('o1c6').push(32).op(OP.SPLIT, 2, 'newRoot', 'nulTail6');
        a.drop('nulTail6');
        const rev = (name) => { a.pick(name).op(IX.REVERSEBYTES, 1, name + '_be'); };
        rev('nf0'); rev('nf1'); rev('cm0'); rev('cm1'); rev('cm2'); rev('dcHi'); rev('dcLo'); rev('newRoot');
        const be8 = (name) => { a.pick(name).push(8).op(OP.NUM2BIN, 2, name + '_le8').op(IX.REVERSEBYTES, 1, name + '_be'); };
        be8('pv'); be8('bch');
        const be1 = (name) => { a.pick(name).push(1).op(OP.NUM2BIN, 2, name + '_b1'); };
        be1('pvSign'); be1('bchSign');
        /* concat in the FROZEN order: nf0‖nf1‖cm0‖cm1‖cm2‖dcHi‖dcLo‖pv‖pvSign‖bch‖bchSign‖newRoot */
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
        /* catR = the deposit category in ON-CHAIN order (reverse of the display) — what the
           category introspection actually pushes (UTXOTOKCAT/OUTTOKCAT: reverse(stored), with
           the capability byte riding only for NFT-bearing outputs; bare-FT compares are 32 B).
           The trace measured this: the display-form compare rejected an honest deposit. The
           on-chain form = the two RAW LE carrier slices CONCATENATED SWAPPED (dcLo ‖ dcHi) —
           no reversal ops needed. */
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
        /*  A deposit-class carrier (pv>0, pvSign=0) REQUIRES its user input: count 8 (the spawn)
        or 9 (existing). At count 7 NEITHER the DE nor the DS block fires — without this kill the
        notes would gain value with NOTHING on chain providing it (the nothing-from-nothing theft
        class). Every other class's count is already pinned by its own block. */
        a.pick('gD').op(OP.IF, 1);
        const S0DC = a.st.length;   /* the false-path restore (see S0U) */
        a.op(IX.TXINPUTCOUNT, 0, 'cntDC'); a.push(8); a.push(10); a.op(OP.WITHIN, 3, 'cntDCw').op(OP.VERIFY, 1);
        while (a.st.length > S0DC) a.drop(a.st[a.st.length - 1]);
        a.op(OP.ENDIF, 0);
        if (stage(106)) return;   /* fine bisect */
        a.mark('mM5'); if (stage(11)) return;

        /* ── 9. out1 = the new state (R, catMutable, 64-B commitment, NFT-only) ── */
        /*  The commitment's FIRST half (the newRoot) is no longer compared here — check 6
            binds it through the actionHash preimage (a strictly tighter pin: the proof itself
            fixes the state's root). walkB pins the second half (finalNullRoot). */
        outByte(1, 'o1b'); inByte(3, 'own'); a.op(OP.EQUALVERIFY, 2); if (stage(801)) return;
        outCat(1, 'o1c'); a.pushBytes(P.catMutable); a.op(OP.EQUALVERIFY, 2); if (stage(802)) return;
        a.push(1).op(IX.OUTTOKCOMMIT, 1, 'o1com');
        a.op(OP.SIZE, 1, 'o1com', 'csz').push(64).op(OP.NUMEQUALVERIFY, 2); if (stage(803)) return;
        a.drop('o1com');
        outAmt(1, 'o1amt'); a.pick('o1amt').push(0).op(OP.NUMEQUALVERIFY, 2);
        a.mark('m9'); if (stage(12)) return;

        /* ── 11. drop everything this hook created, restoring the head's stack ── */
        /*  Drop by POSITION (pick() copies share names — the deployed discipline). */
        while (a.st.length > D0) a.drop(a.st[a.st.length - 1]);
    };
}
