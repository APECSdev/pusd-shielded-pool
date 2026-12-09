// smt-nullset.mjs — the nullifier-set SMT witness helper (the multi-asset generation).
//
// The nullifier set is the hook-level SHA256 sparse Merkle tree of depth 254 keyed by the
// carrier's 32-B LE nullifier slices (the DEPLOYED convention, carried over byte-identically —
// walk-scripts.mjs's smtBitOf/smtWalk are the script-side mirrors). This module is the JS-side
// twin of gen-our-fixtures-bls12381.mjs's makeSmt (ported 1:1), factored out so the build smoke,
// the acceptance/red-team/sweep harnesses, and the op tooling all derive IDENTICAL witnesses.
//
// nullSetFor(nf0Big, nf1Big) — the witness pair for ONE action's two nullifiers against a FRESH
// (empty) nullifier set: the smoke/fixture shape. The op tooling (a live pool whose set already
// holds prior nullifiers) extends this with the occupied-keys argument.
import { createHash } from 'node:crypto';

const sha256b = (b) => createHash('sha256').update(Buffer.from(b)).digest();
export const NULL_D = 254;
const MARKER = Buffer.from([1, ...Array(31).fill(0)]);

/* the zero-hash ladder: szh[h] = the hash of an empty subtree at depth h (leaf level = 0) */
export const SZH = (() => { const z = [Buffer.alloc(32)]; for (let h = 0; h < NULL_D; h++) z.push(sha256b(Buffer.concat([z[h], z[h]]))); return z; })();
export const EMPTY_NULL_ROOT = SZH[NULL_D];

export const bitOf = (key, i) => (key[i >> 3] >> (i & 7)) & 1;
export function smtWalkJS(leaf, key, sibs) {
    let cur = Buffer.from(leaf);
    for (let i = 0; i < NULL_D; i++) {
        const bit = bitOf(key, i);
        const left = bit ? sibs[i] : cur;
        const right = bit ? cur : sibs[i];
        cur = sha256b(Buffer.concat([left, right]));
    }
    return cur;
}

/* the sparse tree over the occupied keys (each = a SPENT marker at its leaf) */
export function makeSmt(keysHex) {
    const S = keysHex.map((h) => Buffer.from(h, 'hex'));
    const memo = new Map();
    function subtree(mk, h) {
        const id = mk.toString('hex') + '|' + h;
        if (memo.has(id)) return memo.get(id);
        let any = false;
        for (const k of S) { let ok = true; for (let b = h; b < NULL_D; b++) if (bitOf(k, b) !== bitOf(mk, b)) { ok = false; break; } if (ok) { any = true; break; } }
        let r; if (!any) r = SZH[h]; else if (h === 0) r = MARKER; else {
            const mk0 = Buffer.from(mk); mk0[(h - 1) >> 3] &= ~(1 << ((h - 1) & 7)) & 0xff;
            const mk1 = Buffer.from(mk); mk1[(h - 1) >> 3] |= 1 << ((h - 1) & 7);
            r = sha256b(Buffer.concat([subtree(mk0, h - 1), subtree(mk1, h - 1)]));
        }
        memo.set(id, r);
        return r;
    }
    return {
        root: () => subtree(Buffer.alloc(32), NULL_D),
        siblingsFor: (k) => Array.from({ length: NULL_D }, (_, i) => { const mk = Buffer.from(k); mk[i >> 3] ^= 1 << (i & 7); return subtree(mk, i); }),
    };
}

/* the 32-B LE carrier slice = the SMT key (nf as a field element → BE 32 → reversed) */
export const le32b = (bi) => { const b = Buffer.alloc(32); let x = BigInt(bi); for (let i = 31; i >= 0 && x > 0n; i--) { b[i] = Number(x & 0xffn); x >>= 8n; } return Buffer.from(b).reverse(); };

/* the full two-nullifier witness against an EMPTY set (the fixture/smoke shape):
   sibsA/midRoot walk nf0 against the empty root; sibsB/finalNullRoot walk nf1 against midRoot. */
export function nullSetFor(nf0Big, nf1Big) {
    const kA = le32b(nf0Big), kB = le32b(nf1Big);
    const smt0 = makeSmt([]);
    const nullSetRootBefore = smt0.root();
    const sibsA = smt0.siblingsFor(kA);
    if (!smtWalkJS(Buffer.alloc(32), kA, sibsA).equals(nullSetRootBefore)) throw new Error('SMT old-walk A mismatch');
    const midRoot = smtWalkJS(MARKER, kA, sibsA);
    const smt1 = makeSmt([kA.toString('hex')]);
    if (!smt1.root().equals(midRoot)) throw new Error('midRoot mismatch (walk vs tree)');
    const sibsB = smt1.siblingsFor(kB);
    if (!smtWalkJS(Buffer.alloc(32), kB, sibsB).equals(midRoot)) throw new Error('SMT old-walk B mismatch');
    const finalNullRoot = smtWalkJS(MARKER, kB, sibsB);
    const smt2 = makeSmt([kA.toString('hex'), kB.toString('hex')]);
    if (!smt2.root().equals(finalNullRoot)) throw new Error('finalNullRoot mismatch (walk vs tree)');
    return { sibsA, sibsB, midRoot, finalNullRoot, nullSetRootBefore };
}

/* the live-pool shape: prior occupied keys + this action's two — the op tooling's path */
export function nullSetWitnessFor(occupiedKeysHex, nf0Big, nf1Big) {
    const kA = le32b(nf0Big), kB = le32b(nf1Big);
    const smt0 = makeSmt(occupiedKeysHex);
    const nullSetRootBefore = smt0.root();
    const sibsA = smt0.siblingsFor(kA);
    if (!smtWalkJS(Buffer.alloc(32), kA, sibsA).equals(nullSetRootBefore)) throw new Error('SMT old-walk A mismatch (replay? the slot is spent)');
    const midRoot = smtWalkJS(MARKER, kA, sibsA);
    const smt1 = makeSmt([...occupiedKeysHex, kA.toString('hex')]);
    if (!smt1.root().equals(midRoot)) throw new Error('midRoot mismatch (walk vs tree)');
    const sibsB = smt1.siblingsFor(kB);
    if (!smtWalkJS(Buffer.alloc(32), kB, sibsB).equals(midRoot)) throw new Error('SMT old-walk B mismatch (replay? the slot is spent)');
    const finalNullRoot = smtWalkJS(MARKER, kB, sibsB);
    return { sibsA, sibsB, midRoot, finalNullRoot, nullSetRootBefore };
}
