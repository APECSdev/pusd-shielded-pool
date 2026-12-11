//! Track 8 statement AIRs (S2): M1 (one table) and M2 (T_hash + T_ctl, one global LogUp bus), written
//! from AIR-SPEC.md (bench branch wip/stark-usable-design, research/pq-stark/design-t8/AIR-SPEC.md),
//! which is normative. Constraint emission order is exactly AIR-SPEC sec. 3.4 (M1) and sec. 4.1/4.2
//! (M2): the verifier folds constraints by Horner in this order.
//!
//! - Poseidon2-Gl-8 (`perm`): the stock p3-goldilocks width-8 constants, round order of AIR-SPEC sec. 2
//!   (initial M_E, 4 full, 22 partial, 4 full; add_rc -> sbox x^7 -> matrix). Differentially tested
//!   against `p3_goldilocks::default_goldilocks_poseidon2_8()` (see `selftest`).
//! - M1 relation: NF = T(P(nk || IV_NF)), leaf = H(NF, r), node_i = H(swap_{b_i}(node_{i-1}, S_i)),
//!   ROOT = node_30. Public values ROOT[4], NF[4], CTX[4] (CTX is not constrained by the AIR; it is
//!   bound by the transcript, AIR-SPEC sec. 3.1).

use std::borrow::Cow;

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{PrimeCharacteristicRing, PrimeField64};
use p3_goldilocks::{
    GOLDILOCKS_POSEIDON2_RC_8_EXTERNAL_FINAL as RC_FINAL, GOLDILOCKS_POSEIDON2_RC_8_EXTERNAL_INITIAL as RC_INIT,
    GOLDILOCKS_POSEIDON2_RC_8_INTERNAL as RC_INT, MATRIX_DIAG_8_GOLDILOCKS as DIAG8,
    GOLDILOCKS_POSEIDON2_RC_12_EXTERNAL_FINAL as RC12_FINAL, GOLDILOCKS_POSEIDON2_RC_12_EXTERNAL_INITIAL as RC12_INIT,
    GOLDILOCKS_POSEIDON2_RC_12_INTERNAL as RC12_INT, MATRIX_DIAG_12_GOLDILOCKS as DIAG12,
};
use p3_lookup::{Count, InteractionBuilder};
use p3_matrix::dense::RowMajorMatrix;
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};

use crate::cfg::Val;

/// ASCII "vc.nfv01" (< p)
pub const TAG_NF: u64 = 0x7663_2E6E_6676_3031;
pub const DEPTH: usize = 30;
pub const SLOT: usize = 32;
pub const LOG_N_HASH: usize = 10;
pub const LOG_N_CTL: usize = 7;
/// The global LogUp bus of M2.
pub const BUS: &str = "P2";

pub fn iv_nf() -> [Val; 4] {
    [Val::ZERO, Val::ZERO, Val::ZERO, Val::from_u64(TAG_NF)]
}

const M4: [[u64; 4]; 4] = [[2, 3, 1, 1], [1, 2, 3, 1], [1, 1, 2, 3], [3, 1, 1, 2]];

/// External matrix M_E (AIR-SPEC sec. 2): ME[i][j] = M4[i mod 4][j mod 4] * (2 if same 4-block else 1).
pub fn me(i: usize, j: usize) -> u64 {
    M4[i % 4][j % 4] * if i / 4 == j / 4 { 2 } else { 1 }
}
/// Internal matrix M_I = diag(DG) + J.
pub fn mi(i: usize, j: usize) -> Val {
    (if i == j { DIAG8[i] } else { Val::ZERO }) + Val::ONE
}

fn mv_me(x: &[Val; 8]) -> [Val; 8] {
    core::array::from_fn(|i| (0..8).map(|j| Val::from_u64(me(i, j)) * x[j]).sum())
}
fn mv_mi(x: &[Val; 8]) -> [Val; 8] {
    core::array::from_fn(|i| (0..8).map(|j| mi(i, j) * x[j]).sum())
}

// ---------------------------------------------------------------------- width-12 (Q100)
// The Q100 5-element digest family: ONE width-12 Poseidon2-Goldilocks permutation per hash
// (PQAI-Q100-BUILD-SPEC.md sec. 1). Constants and MDS are the official p3-goldilocks ones
// (generate_constants.py --field goldilocks --width 12; M_E = the M4 3-block form, the exact
// generalization of the t=8 2-block matrix; M_I = diag(DIAG12) + J). Pinned against
// p3_goldilocks::default_goldilocks_poseidon2_12() by poseidon2_12_selftest.

/// External matrix M_E for width 12 (three 4-blocks): ME12[i][j] = M4[i mod 4][j mod 4] * (2 if i/4 == j/4 else 1).
pub fn me12(i: usize, j: usize) -> u64 {
    M4[i % 4][j % 4] * if i / 4 == j / 4 { 2 } else { 1 }
}
/// Internal matrix M_I = diag(DIAG12) + J (width 12).
pub fn mi12(i: usize, j: usize) -> Val {
    (if i == j { DIAG12[i] } else { Val::ZERO }) + Val::ONE
}

fn mv_me12(x: &[Val; 12]) -> [Val; 12] {
    core::array::from_fn(|i| (0..12).map(|j| Val::from_u64(me12(i, j)) * x[j]).sum())
}
fn mv_mi12(x: &[Val; 12]) -> [Val; 12] {
    core::array::from_fn(|i| (0..12).map(|j| mi12(i, j) * x[j]).sum())
}

/// Width-12 Poseidon2-Goldilocks, AIR-SPEC sec. 2 round order (initial M_E, 4 full, 22 partial, 4 full).
pub fn perm12(input: [Val; 12]) -> [Val; 12] {
    let mut x = mv_me12(&input);
    for r in 0..4 {
        x = mv_me12(&core::array::from_fn(|i| (x[i] + RC12_INIT[r][i]).exp_const_u64::<7>()));
    }
    for r in 0..22 {
        x[0] = (x[0] + RC12_INT[r]).exp_const_u64::<7>();
        x = mv_mi12(&x);
    }
    for r in 0..4 {
        x = mv_me12(&core::array::from_fn(|i| (x[i] + RC12_FINAL[r][i]).exp_const_u64::<7>()));
    }
    x
}

/// The 5-element (320-bit) digest: the first five state words.
pub fn trunc5(x: &[Val; 12]) -> [Val; 5] {
    [x[0], x[1], x[2], x[3], x[4]]
}

pub fn cat12_5_5(a: &[Val; 5], b: &[Val; 5]) -> [Val; 12] {
    let mut x = [Val::ZERO; 12];
    x[..5].copy_from_slice(a);
    x[5..10].copy_from_slice(b);
    x
}
pub fn cat12_5_4(a: &[Val; 5], b: &[Val; 4]) -> [Val; 12] {
    let mut x = [Val::ZERO; 12];
    x[..5].copy_from_slice(a);
    x[5..9].copy_from_slice(b);
    x
}
pub fn cat12_4_4(a: &[Val; 4], b: &[Val; 4]) -> [Val; 12] {
    let mut x = [Val::ZERO; 12];
    x[..4].copy_from_slice(a);
    x[4..8].copy_from_slice(b);
    x
}

/// The Q100 hash family, exact input layouts (fixed-zero padding; single-block compression):
/// NF = T5(P12(nk || IV_NF)), leaf = T5(P12(NF || r)), node = T5(P12(a || b)).
pub fn compress5(a: &[Val; 5], b: &[Val; 5]) -> [Val; 5] {
    trunc5(&perm12(cat12_5_5(a, b)))
}
pub fn nf_of(nk: &[Val; 4]) -> [Val; 5] {
    trunc5(&perm12(cat12_4_4(nk, &iv_nf())))
}
pub fn leaf_of(nf: &[Val; 5], r: &[Val; 4]) -> [Val; 5] {
    trunc5(&perm12(cat12_5_4(nf, r)))
}

/// Poseidon2-Gl-8, written out in the AIR's round order.
pub fn perm(input: [Val; 8]) -> [Val; 8] {
    let mut x = mv_me(&input);
    for r in 0..4 {
        x = mv_me(&core::array::from_fn(|i| (x[i] + RC_INIT[r][i]).exp_const_u64::<7>()));
    }
    for r in 0..22 {
        x[0] = (x[0] + RC_INT[r]).exp_const_u64::<7>();
        x = mv_mi(&x);
    }
    for r in 0..4 {
        x = mv_me(&core::array::from_fn(|i| (x[i] + RC_FINAL[r][i]).exp_const_u64::<7>()));
    }
    x
}

pub fn trunc(x: &[Val; 8]) -> [Val; 4] {
    [x[0], x[1], x[2], x[3]]
}
pub fn cat(a: &[Val; 4], b: &[Val; 4]) -> [Val; 8] {
    [a[0], a[1], a[2], a[3], b[0], b[1], b[2], b[3]]
}
/// H(a, b) = T(P(a || b))
pub fn compress(a: &[Val; 4], b: &[Val; 4]) -> [Val; 4] {
    trunc(&perm(cat(a, b)))
}

/// The 11 periodic columns of period 32 (AIR-SPEC sec. 3.3): rc0..rc7, F, Pt, C.
pub fn periodic_columns() -> Vec<Vec<Val>> {
    let mut cols = vec![vec![Val::ZERO; SLOT]; 11];
    for r in 0..SLOT {
        let (rc, f, pt, c): ([Val; 8], u64, u64, u64) = match r {
            1..=4 => (RC_INIT[r - 1], 1, 0, 0),
            5..=26 => {
                let mut rc = [Val::ZERO; 8];
                rc[0] = RC_INT[r - 5];
                (rc, 0, 1, 0)
            }
            27..=30 => (RC_FINAL[r - 27], 1, 0, 0),
            31 => ([Val::ZERO; 8], 0, 0, 1),
            _ => ([Val::ZERO; 8], 0, 0, 0),
        };
        for i in 0..8 {
            cols[i][r] = rc[i];
        }
        cols[8][r] = Val::from_u64(f);
        cols[9][r] = Val::from_u64(pt);
        cols[10][r] = Val::from_u64(c);
    }
    cols
}

/// 32 rows (s[8], u[8]) of one permutation of `inp`, M1 / T_hash layout. Unused u cells are 0; the C
/// row's u cells are left 0 (M1 fills u0..u4 afterwards). Row 31's s is P(inp).
pub fn slot_rows(inp: [Val; 8], per: &[Vec<Val>]) -> Vec<([Val; 8], [Val; 8])> {
    let mut rows = Vec::with_capacity(SLOT);
    let mut s = inp;
    for r in 0..SLOT {
        let rc: [Val; 8] = core::array::from_fn(|i| per[i][r]);
        let (f, pt, c) = (per[8][r] == Val::ONE, per[9][r] == Val::ONE, per[10][r] == Val::ONE);
        let mut u = [Val::ZERO; 8];
        let mut nxt = s;
        if f {
            u = core::array::from_fn(|i| (s[i] + rc[i]).cube());
            nxt = mv_me(&core::array::from_fn(|i| u[i] * u[i] * (s[i] + rc[i])));
        } else if pt {
            u[0] = (s[0] + rc[0]).cube();
            let mut y = s;
            y[0] = u[0] * u[0] * (s[0] + rc[0]);
            nxt = mv_mi(&y);
        } else if !c {
            nxt = mv_me(&s);
        }
        rows.push((s, u));
        s = nxt;
    }
    rows
}

/// M1 / M2 witness: nk, r, the path bits (b_1 = LSB of the leaf index) and siblings, plus CTX.
#[derive(Clone, Debug)]
pub struct Witness {
    pub leaf_index: u64,
    pub nk: [Val; 4],
    pub r: [Val; 4],
    pub bits: Vec<u64>,
    pub sibs: Vec<[Val; 4]>,
    pub ctx: [Val; 4],
}

fn rand_val(rng: &mut StdRng) -> Val {
    loop {
        let x: u64 = rng.random();
        if x < crate::wire::P {
            return Val::from_u64(x);
        }
    }
}

/// Deterministic witness for a vector: `wseed` drives nk, r, the siblings and CTX (each CTX_k < 2^56).
pub fn witness(leaf_index: u64, wseed: u64) -> Witness {
    assert!(leaf_index < 1 << DEPTH);
    let mut rng = StdRng::seed_from_u64(wseed ^ 0x7438_5732_0000_0000);
    let nk = core::array::from_fn(|_| rand_val(&mut rng));
    let r = core::array::from_fn(|_| rand_val(&mut rng));
    let bits = (0..DEPTH).map(|i| (leaf_index >> i) & 1).collect();
    let sibs = (0..DEPTH).map(|_| core::array::from_fn(|_| rand_val(&mut rng))).collect();
    let ctx = core::array::from_fn(|_| Val::from_u64(rng.random::<u64>() >> 8));
    Witness { leaf_index, nk, r, bits, sibs, ctx }
}

/// Native relation (no trace): (NF, ROOT).
pub fn native(w: &Witness) -> ([Val; 4], [Val; 4]) {
    let nf = trunc(&perm(cat(&w.nk, &iv_nf())));
    let mut node = compress(&nf, &w.r);
    for (b, s) in w.bits.iter().zip(&w.sibs) {
        node = if *b == 1 { compress(s, &node) } else { compress(&node, s) };
    }
    (nf, node)
}

/// Public values in AIR-SPEC order: ROOT[0..4], NF[0..4], CTX[0..4].
pub fn public_values(w: &Witness) -> Vec<Val> {
    let (nf, root) = native(w);
    root.iter().chain(nf.iter()).chain(w.ctx.iter()).copied().collect()
}

// ----------------------------------------------------------------- Q100 witness layer
// The 5-element-digest witness: same secret shape (nk[4], r[4], CTX[4] — their preimage
// security already exceeds the 320-bit digest), siblings and tree values at 5 lanes.
// Public values: ROOT[5] || NF[5] || CTX[4] = 14 (the DS element of the x2 repetition is
// observed by the challenger BEFORE these, never an AIR public value — the statement is
// identical for both proofs of a pair).

#[derive(Clone)]
pub struct Witness5 {
    pub leaf_index: u64,
    pub nk: [Val; 4],
    pub r: [Val; 4],
    pub bits: Vec<u64>,
    pub sibs: Vec<[Val; 5]>,
    pub ctx: [Val; 4],
}

/// Deterministic Q100 witness (same wseed discipline as `witness`).
pub fn witness5(leaf_index: u64, wseed: u64) -> Witness5 {
    assert!(leaf_index < 1 << DEPTH);
    let mut rng = StdRng::seed_from_u64(wseed ^ 0x7131_3030_0000_0000);
    let nk = core::array::from_fn(|_| rand_val(&mut rng));
    let r = core::array::from_fn(|_| rand_val(&mut rng));
    let bits = (0..DEPTH).map(|i| (leaf_index >> i) & 1).collect();
    let sibs = (0..DEPTH).map(|_| core::array::from_fn(|_| rand_val(&mut rng))).collect();
    let ctx = core::array::from_fn(|_| Val::from_u64(rng.random::<u64>() >> 8));
    Witness5 { leaf_index, nk, r, bits, sibs, ctx }
}

/// Native Q100 relation (no trace): (NF[5], ROOT[5]).
pub fn native5(w: &Witness5) -> ([Val; 5], [Val; 5]) {
    let nf = nf_of(&w.nk);
    let mut node = leaf_of(&nf, &w.r);
    for (b, s) in w.bits.iter().zip(&w.sibs) {
        node = if *b == 1 { compress5(s, &node) } else { compress5(&node, s) };
    }
    (nf, node)
}

/// Q100 public values in AIR order: ROOT[0..5], NF[0..5], CTX[0..4].
pub fn public_values5(w: &Witness5) -> Vec<Val> {
    let (nf, root) = native5(w);
    root.iter().chain(nf.iter()).chain(w.ctx.iter()).copied().collect()
}

// ------------------------------------------------------------- M1-N (multi-note, Q100)
// The N-note withdrawal statement: N notes of one tree, ONE shared ROOT. Public values
// ROOT[5] || NF_0[5] .. NF_{N-1}[5] || CTX[4] = 9 + 5N lanes. The AIR is one table of
// 2^(10+log2 N) rows = N sequential note-blocks of 1,024 rows; the nullifier-distinctness
// of the N nullifiers is a POOL-LAYER check (the W covenant compares the NF lanes pairwise
// before the SMT walks - the R2-nullifier-doubling lesson), not an AIR constraint.

/// Deterministic per-note sub-seed (documented for vector reproducibility).
pub fn witness5n_seed(wseed: u64, i: u64) -> u64 {
    wseed ^ 0x4E31_3000_0000_0000 ^ (i << 40)
}

/// Deterministic M1-N witness: N notes IN ONE TREE (the seeded vector form). The per-note
/// secrets (nk_i, r_i, ctx) come from the per-note sub-seeds; the SIBLINGS come from a
/// shared sparse tree built bottom-up from the N leaves — every sibling of a note path that
/// is not another note's node is generated randomly, and every walk therefore ends at the
/// SAME root (the AIR's I constraint binds every block's end to the one ROOT). Real
/// withdrawals pass the explicit per-note witness (the pool's own tree guarantees the
/// shared root; native5n asserts it).
pub fn witness5n(leaf_indices: &[u64], wseed: u64) -> Vec<Witness5> {
    use std::collections::BTreeMap;
    let n = leaf_indices.len();
    assert!(n == 2 || n == 4, "M1-N is built for N = 2 or 4");
    for i in 0..n {
        assert!(leaf_indices[i] < 1 << DEPTH, "leaf index out of range");
    }
    let mut ws: Vec<Witness5> = (0..n)
        .map(|i| witness5(leaf_indices[i], witness5n_seed(wseed, i as u64)))
        .collect();
    let mut rng = StdRng::seed_from_u64(wseed ^ 0x7333_3150_0000_0000);
    let rand5 = |rng: &mut StdRng| core::array::from_fn(|_| rand_val(rng));
    // the current level: node index -> value, starting at the N leaves
    let mut level: BTreeMap<u64, [Val; 5]> = BTreeMap::new();
    for w in &ws {
        let nf = nf_of(&w.nk);
        level.insert(w.leaf_index, leaf_of(&nf, &w.r));
    }
    let mut sibs: Vec<Vec<[Val; 5]>> = vec![vec![[Val::ZERO; 5]; DEPTH]; n];
    for j in 0..DEPTH {
        // complete every present node's partner (the note paths' siblings), then close the
        // level under sibling generation so every parent has both children
        let mut complete: Vec<u64> = level.keys().copied().collect();
        while let Some(idx) = complete.pop() {
            let partner = idx ^ 1;
            if !level.contains_key(&partner) {
                level.insert(partner, rand5(&mut rng));
                complete.push(partner);
            }
        }
        // record each note's sibling at this level
        for (i, w) in ws.iter().enumerate() {
            let idx = w.leaf_index >> j;
            sibs[i][j] = *level.get(&(idx ^ 1)).expect("partner completed above");
        }
        // build the next level
        let mut next: BTreeMap<u64, [Val; 5]> = BTreeMap::new();
        let mut parents: Vec<u64> = level.keys().map(|i| i >> 1).collect();
        parents.sort_unstable();
        parents.dedup();
        for p in parents {
            let c0 = *level.get(&(2 * p)).expect("child 0");
            let c1 = *level.get(&(2 * p + 1)).expect("child 1");
            next.insert(p, compress5(&c0, &c1));
        }
        level = next;
    }
    assert_eq!(level.len(), 1, "the depth-{DEPTH} tree must collapse to one root");
    for (i, w) in ws.iter_mut().enumerate() {
        w.sibs = sibs[i].clone();
    }
    ws
}

/// Native M1-N relation: (NF_i[5].., ROOT[5]) — asserts every note walks to the SAME root.
pub fn native5n(ws: &[Witness5]) -> (Vec<[Val; 5]>, [Val; 5]) {
    assert!(!ws.is_empty(), "M1-N needs at least one note");
    let mut nfs = Vec::with_capacity(ws.len());
    let mut root: Option<[Val; 5]> = None;
    for w in ws {
        let (nf, r) = native5(w);
        if let Some(prev) = root {
            assert_eq!(prev, r, "M1-N: every note must share the one tree root");
        }
        root = Some(r);
        nfs.push(nf);
    }
    (nfs, root.unwrap())
}

/// M1-N public values in AIR order: ROOT[5], NF_0[5] .. NF_{N-1}[5], CTX[4].
pub fn public_values5n(ws: &[Witness5]) -> Vec<Val> {
    assert!(!ws.is_empty(), "M1-N needs at least one note");
    let (nfs, root) = native5n(ws);
    let mut pv: Vec<Val> = root.to_vec();
    for nf in &nfs {
        pv.extend_from_slice(nf);
    }
    pv.extend_from_slice(&ws[0].ctx);
    pv
}

fn swap(b: u64, out: &[Val; 4], sib: &[Val; 4]) -> [Val; 8] {
    if b == 1 { cat(sib, out) } else { cat(out, sib) }
}

// ------------------------------------------------------------- Q100 M1 trace machinery
// The width-12 versions of the periodic table / slot rows / swap (PQAI-Q100-BUILD-SPEC.md sec. 3):
// 15 periodic columns (rc0..rc11, F, Pt, C), 12-lane states, and the 5-word swap whose b lane
// sits at u[5] — read by E/F2 only, never by D (the t-8 trick at the new width: D reads u[0..5)
// = the 5 sibling lanes exactly).

/// The 15 periodic columns of period 32 (Q100): rc0..rc11, F, Pt, C.
pub fn periodic_columns5() -> Vec<Vec<Val>> {
    let mut cols = vec![vec![Val::ZERO; SLOT]; 15];
    for r in 0..SLOT {
        let (rc, f, pt, c): ([Val; 12], u64, u64, u64) = match r {
            1..=4 => (RC12_INIT[r - 1], 1, 0, 0),
            5..=26 => {
                let mut rc = [Val::ZERO; 12];
                rc[0] = RC12_INT[r - 5];
                (rc, 0, 1, 0)
            }
            27..=30 => (RC12_FINAL[r - 27], 1, 0, 0),
            31 => ([Val::ZERO; 12], 0, 0, 1),
            _ => ([Val::ZERO; 12], 0, 0, 0),
        };
        for i in 0..12 {
            cols[i][r] = rc[i];
        }
        cols[12][r] = Val::from_u64(f);
        cols[13][r] = Val::from_u64(pt);
        cols[14][r] = Val::from_u64(c);
    }
    cols
}

/// 32 rows (s[12], u[12]) of one width-12 permutation of `inp`, the Q100 M1 layout. Row 31's s is
/// P12(inp); its u cells are left 0 (the trace builder fills u0..u5 afterwards).
pub fn slot_rows5(inp: [Val; 12], per: &[Vec<Val>]) -> Vec<([Val; 12], [Val; 12])> {
    let mut rows = Vec::with_capacity(SLOT);
    let mut s = inp;
    for r in 0..SLOT {
        let rc: [Val; 12] = core::array::from_fn(|i| per[i][r]);
        let (f, pt, c) = (per[12][r] == Val::ONE, per[13][r] == Val::ONE, per[14][r] == Val::ONE);
        let mut u = [Val::ZERO; 12];
        let mut nxt = s;
        if f {
            u = core::array::from_fn(|i| (s[i] + rc[i]).cube());
            nxt = mv_me12(&core::array::from_fn(|i| u[i] * u[i] * (s[i] + rc[i])));
        } else if pt {
            u[0] = (s[0] + rc[0]).cube();
            let mut y = s;
            y[0] = u[0] * u[0] * (s[0] + rc[0]);
            nxt = mv_mi12(&y);
        } else if !c {
            nxt = mv_me12(&s);
        }
        rows.push((s, u));
        s = nxt;
    }
    rows
}

/// The Q100 swap: next input = [digest5 | sib5 | 0, 0] (b=0) or [sib5 | digest5 | 0, 0] (b=1).
fn swap5(b: u64, out: &[Val; 5], sib: &[Val; 5]) -> [Val; 12] {
    let mut x = [Val::ZERO; 12];
    let (l, r) = if b == 1 { (sib, out) } else { (out, sib) };
    x[..5].copy_from_slice(l);
    x[5..10].copy_from_slice(r);
    x
}

// ------------------------------------------------------------------------------------------- M1

pub const M1_WIDTH: usize = 17;

#[derive(Clone)]
pub struct M1Air {
    pub periodic: Vec<Vec<Val>>,
}
impl M1Air {
    pub fn new() -> Self {
        Self { periodic: periodic_columns() }
    }
}

pub fn m1_trace(w: &Witness) -> RowMajorMatrix<Val> {
    let per = periodic_columns();
    let mut v = Vec::with_capacity(1024 * M1_WIDTH);
    let mut inp = cat(&w.nk, &iv_nf());
    for k in 0..SLOT {
        let mut sr = slot_rows(inp, &per);
        let (sib, b) = match k {
            0 => (w.r, 0),
            1..=30 => (w.sibs[k - 1], w.bits[k - 1]),
            _ => ([Val::ZERO; 4], 0),
        };
        for i in 0..4 {
            sr[31].1[i] = sib[i];
        }
        sr[31].1[4] = Val::from_u64(b);
        for (s, u) in &sr {
            v.extend_from_slice(s);
            v.extend_from_slice(u);
            v.push(if k == 0 { Val::ONE } else { Val::ZERO });
        }
        inp = swap(b, &trunc(&sr[31].0), &sib);
    }
    RowMajorMatrix::new(v, M1_WIDTH)
}

impl BaseAir<Val> for M1Air {
    fn width(&self) -> usize {
        M1_WIDTH
    }
    fn num_public_values(&self) -> usize {
        12
    }
    fn num_periodic_columns(&self) -> usize {
        11
    }
    fn periodic_columns(&self) -> Cow<'_, [Vec<Val>]> {
        Cow::Borrowed(&self.periodic)
    }
    fn main_next_row_columns(&self) -> Vec<usize> {
        (0..8).chain([16]).collect()
    }
}

/// Shared pieces of the Poseidon2 round AIR (M1 and T_hash): (A) S-box and (C) round constraints.
struct Round<E> {
    s: Vec<E>,
    u: Vec<E>,
    sn: Vec<E>,
    rc: Vec<E>,
    f: E,
    pt: E,
    c: E,
    l: E,
}

impl<E: PrimeCharacteristicRing + Clone> Round<E>
where
    E: From<Val>,
{
    /// A_i: sigma_i (u_i - (s_i + rc_i)^3), sigma_0 = F + Pt, sigma_{i>=1} = F
    fn sbox(&self, i: usize) -> E {
        let sigma = if i == 0 { self.f.clone() + self.pt.clone() } else { self.f.clone() };
        let x = self.s[i].clone() + self.rc[i].clone();
        sigma * (self.u[i].clone() - x.cube())
    }
    /// C_j: (1 - C) s'_j - [F sum_i ME_ji u_i^2 (s_i + rc_i) + Pt (MI_j0 u_0^2 (s_0 + rc_0) + sum_{i>=1} MI_ji s_i)
    ///                      + L sum_i ME_ji s_i]
    fn round(&self, j: usize) -> E {
        let full: E = (0..8)
            .map(|i| {
                E::from(Val::from_u64(me(j, i)))
                    * self.u[i].clone()
                    * self.u[i].clone()
                    * (self.s[i].clone() + self.rc[i].clone())
            })
            .sum();
        let part: E = E::from(mi(j, 0)) * self.u[0].clone() * self.u[0].clone() * (self.s[0].clone() + self.rc[0].clone())
            + (1..8).map(|i| E::from(mi(j, i)) * self.s[i].clone()).sum::<E>();
        let lin: E = (0..8).map(|i| E::from(Val::from_u64(me(j, i))) * self.s[i].clone()).sum();
        (E::ONE - self.c.clone()) * self.sn[j].clone()
            - (self.f.clone() * full + self.pt.clone() * part + self.l.clone() * lin)
    }
}

fn exprs<AB: AirBuilder, T: Into<AB::Expr> + Copy>(xs: &[T]) -> Vec<AB::Expr> {
    xs.iter().map(|&x| x.into()).collect()
}

impl<AB: AirBuilder<F = Val>> Air<AB> for M1Air {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let loc: Vec<AB::Expr> = exprs::<AB, _>(main.current_slice());
        let nxt: Vec<AB::Expr> = exprs::<AB, _>(main.next_slice());
        let per: Vec<AB::Expr> = exprs::<AB, _>(builder.periodic_values());
        let pv: Vec<AB::Expr> = exprs::<AB, _>(builder.public_values());
        let (first, last, trans) = (builder.is_first_row(), builder.is_last_row(), builder.is_transition());
        let (f, pt, c) = (per[8].clone(), per[9].clone(), per[10].clone());
        let l = AB::Expr::ONE - f.clone() - pt.clone() - c.clone();
        let rd = Round {
            s: loc[0..8].to_vec(),
            u: loc[8..16].to_vec(),
            sn: nxt[0..8].to_vec(),
            rc: per[0..8].to_vec(),
            f: f.clone(),
            pt: pt.clone(),
            c: c.clone(),
            l: l.clone(),
        };
        let (s, u, z, zn) = (&loc[0..8], &loc[8..16], loc[16].clone(), nxt[16].clone());
        let u4 = u[4].clone();
        // 1-8 A_i
        for i in 0..8 {
            builder.assert_zero(rd.sbox(i));
        }
        // 9-16 B_i: tau_0 = L, tau_1..4 = Pt + L, tau_5..7 = Pt + L + C
        for i in 0..8 {
            let tau = match i {
                0 => l.clone(),
                1..=4 => pt.clone() + l.clone(),
                _ => pt.clone() + l.clone() + c.clone(),
            };
            builder.assert_zero(tau * u[i].clone());
        }
        // 17-24 C_j
        for j in 0..8 {
            builder.assert_zero(rd.round(j));
        }
        // 25-32 D_j: is_transition C (s'_j - w_j)
        for j in 0..8 {
            let w = if j < 4 {
                s[j].clone() + u4.clone() * (u[j].clone() - s[j].clone())
            } else {
                u[j - 4].clone() + u4.clone() * (s[j - 4].clone() - u[j - 4].clone())
            };
            builder.assert_zero(trans.clone() * c.clone() * (nxt[j].clone() - w));
        }
        // 33 E
        builder.assert_zero(c.clone() * u4.clone() * (u4.clone() - AB::Expr::ONE));
        // 34-36 F0, F1, F2
        builder.assert_zero(first.clone() * (z.clone() - AB::Expr::ONE));
        builder.assert_zero(trans.clone() * (zn - (AB::Expr::ONE - c.clone()) * z.clone()));
        builder.assert_zero(c.clone() * z.clone() * u4.clone());
        // 37-40 G_k
        let iv = iv_nf();
        for k in 0..4 {
            builder.assert_zero(first.clone() * (s[4 + k].clone() - AB::Expr::from(iv[k])));
        }
        // 41-44 H_j: C z (s_j - NF_j)
        for j in 0..4 {
            builder.assert_zero(c.clone() * z.clone() * (s[j].clone() - pv[4 + j].clone()));
        }
        // 45-48 I_j: is_last_row (s_j - ROOT_j)
        for j in 0..4 {
            builder.assert_zero(last.clone() * (s[j].clone() - pv[j].clone()));
        }
        // 49-53 J_i: is_last_row u_i
        for i in 0..5 {
            builder.assert_zero(last.clone() * u[i].clone());
        }
    }
}

// ------------------------------------------------------------------------ M1 (Q100, width 25)

pub const M1Q100_WIDTH: usize = 25;

#[derive(Clone)]
pub struct M1Q100Air {
    pub periodic: Vec<Vec<Val>>,
}
impl M1Q100Air {
    pub fn new() -> Self {
        Self { periodic: periodic_columns5() }
    }
}

/// The Q100 M1 trace: 1,024 rows of s[12] u[12] z. Slot k permutes the width-12 input; the C row
/// carries sib in u[0..5] and the swap bit in u[5]; slot 0 derives NF from cat12_4_4(nk, IV_NF)
/// with the leaf preimage r as the b=0 "sib" (so the next input is [NF5 | r4 | 0,0,0] = the
/// canonical `leaf_of` layout); slot 31 pads (permutes ROOT, sib 0, b 0).
pub fn m1_trace5(w: &Witness5) -> RowMajorMatrix<Val> {
    let per = periodic_columns5();
    let mut v = Vec::with_capacity(1024 * M1Q100_WIDTH);
    let mut inp = cat12_4_4(&w.nk, &iv_nf());
    for k in 0..SLOT {
        let mut sr = slot_rows5(inp, &per);
        let (sib, b) = match k {
            0 => {
                let mut s5 = [Val::ZERO; 5];
                s5[..4].copy_from_slice(&w.r);
                (s5, 0)
            }
            1..=30 => (w.sibs[k - 1], w.bits[k - 1]),
            _ => ([Val::ZERO; 5], 0),
        };
        for i in 0..5 {
            sr[31].1[i] = sib[i];
        }
        sr[31].1[5] = Val::from_u64(b);
        for (s, u) in &sr {
            v.extend_from_slice(s);
            v.extend_from_slice(u);
            v.push(if k == 0 { Val::ONE } else { Val::ZERO });
        }
        inp = swap5(b, &trunc5(&sr[31].0), &sib);
    }
    RowMajorMatrix::new(v, M1Q100_WIDTH)
}

impl BaseAir<Val> for M1Q100Air {
    fn width(&self) -> usize {
        M1Q100_WIDTH
    }
    fn num_public_values(&self) -> usize {
        14
    }
    fn num_periodic_columns(&self) -> usize {
        15
    }
    fn periodic_columns(&self) -> Cow<'_, [Vec<Val>]> {
        Cow::Borrowed(&self.periodic)
    }
    fn main_next_row_columns(&self) -> Vec<usize> {
        (0..12).chain([24]).collect()
    }
}

/// The width-12 Poseidon2 round constraints (Q100 M1): identical structure to `Round`, 12 lanes,
/// the M4 three-block M_E and diag12+J M_I.
struct Round5<E> {
    s: Vec<E>,
    u: Vec<E>,
    sn: Vec<E>,
    rc: Vec<E>,
    f: E,
    pt: E,
    c: E,
    l: E,
}

impl<E: PrimeCharacteristicRing + Clone> Round5<E>
where
    E: From<Val>,
{
    /// A_i: sigma_i (u_i - (s_i + rc_i)^3), sigma_0 = F + Pt, sigma_{i>=1} = F
    fn sbox(&self, i: usize) -> E {
        let sigma = if i == 0 { self.f.clone() + self.pt.clone() } else { self.f.clone() };
        let x = self.s[i].clone() + self.rc[i].clone();
        sigma * (self.u[i].clone() - x.cube())
    }
    /// C_j: (1 - C) s'_j - [F sum_i ME_ji u_i^2 (s_i + rc_i) + Pt (MI_j0 u_0^2 (s_0 + rc_0) + sum_{i>=1} MI_ji s_i)
    ///                      + L sum_i ME_ji s_i]
    fn round(&self, j: usize) -> E {
        let full: E = (0..12)
            .map(|i| {
                E::from(Val::from_u64(me12(j, i)))
                    * self.u[i].clone()
                    * self.u[i].clone()
                    * (self.s[i].clone() + self.rc[i].clone())
            })
            .sum();
        let part: E = E::from(mi12(j, 0)) * self.u[0].clone() * self.u[0].clone() * (self.s[0].clone() + self.rc[0].clone())
            + (1..12).map(|i| E::from(mi12(j, i)) * self.s[i].clone()).sum::<E>();
        let lin: E = (0..12).map(|i| E::from(Val::from_u64(me12(j, i))) * self.s[i].clone()).sum();
        (E::ONE - self.c.clone()) * self.sn[j].clone()
            - (self.f.clone() * full + self.pt.clone() * part + self.l.clone() * lin)
    }
}

impl<AB: AirBuilder<F = Val>> Air<AB> for M1Q100Air {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let loc: Vec<AB::Expr> = exprs::<AB, _>(main.current_slice());
        let nxt: Vec<AB::Expr> = exprs::<AB, _>(main.next_slice());
        let per: Vec<AB::Expr> = exprs::<AB, _>(builder.periodic_values());
        let pv: Vec<AB::Expr> = exprs::<AB, _>(builder.public_values());
        let (first, last, trans) = (builder.is_first_row(), builder.is_last_row(), builder.is_transition());
        let (f, pt, c) = (per[12].clone(), per[13].clone(), per[14].clone());
        let l = AB::Expr::ONE - f.clone() - pt.clone() - c.clone();
        let rd = Round5 {
            s: loc[0..12].to_vec(),
            u: loc[12..24].to_vec(),
            sn: nxt[0..12].to_vec(),
            rc: per[0..12].to_vec(),
            f: f.clone(),
            pt: pt.clone(),
            c: c.clone(),
            l: l.clone(),
        };
        let (s, u, z, zn) = (&loc[0..12], &loc[12..24], loc[24].clone(), nxt[24].clone());
        let b = u[5].clone();
        // 1-12 A_i
        for i in 0..12 {
            builder.assert_zero(rd.sbox(i));
        }
        // 13-24 B_i: tau_0 = L, tau_1..5 = Pt + L, tau_6..11 = Pt + L + C
        for i in 0..12 {
            let tau = match i {
                0 => l.clone(),
                1..=5 => pt.clone() + l.clone(),
                _ => pt.clone() + l.clone() + c.clone(),
            };
            builder.assert_zero(tau * u[i].clone());
        }
        // 25-36 C_j
        for j in 0..12 {
            builder.assert_zero(rd.round(j));
        }
        // 37-48 D_j: is_transition C (s'_j - w_j); w = the swapped next input. The b lane u[5] is
        // read by E/F2 only — D reads u[0..5) (the 5 sibling lanes) exactly.
        for j in 0..12 {
            let w = if j < 5 {
                s[j].clone() + b.clone() * (u[j].clone() - s[j].clone())
            } else if j < 10 {
                u[j - 5].clone() + b.clone() * (s[j - 5].clone() - u[j - 5].clone())
            } else {
                AB::Expr::ZERO
            };
            builder.assert_zero(trans.clone() * c.clone() * (nxt[j].clone() - w));
        }
        // 49 E
        builder.assert_zero(c.clone() * b.clone() * (b.clone() - AB::Expr::ONE));
        // 50-52 F0, F1, F2
        builder.assert_zero(first.clone() * (z.clone() - AB::Expr::ONE));
        builder.assert_zero(trans.clone() * (zn - (AB::Expr::ONE - c.clone()) * z.clone()));
        builder.assert_zero(c.clone() * z.clone() * b.clone());
        // 53-56 G_k: first row s[4..8] = IV_NF
        let iv = iv_nf();
        for k in 0..4 {
            builder.assert_zero(first.clone() * (s[4 + k].clone() - AB::Expr::from(iv[k])));
        }
        // 57-60 G2 (NEW vs t=8): first row padding s[8..12] = 0 — the Q100 NF input is 12 words
        // and its 4-word zero padding is part of the canonical nullifier preimage.
        for j in 8..12 {
            builder.assert_zero(first.clone() * s[j].clone());
        }
        // 61-65 H_j: C z (s_j - NF_j), NF = pv[5..10]
        for j in 0..5 {
            builder.assert_zero(c.clone() * z.clone() * (s[j].clone() - pv[5 + j].clone()));
        }
        // 66-70 I_j: is_last_row (s_j - ROOT_j), ROOT = pv[0..5]
        for j in 0..5 {
            builder.assert_zero(last.clone() * (s[j].clone() - pv[j].clone()));
        }
        // 71-76 J_i: is_last_row u_i = 0 (the pad slot: sib 0, b 0)
        for i in 0..6 {
            builder.assert_zero(last.clone() * u[i].clone());
        }
    }
}

// ------------------------------------------------------------------------ M1-N (Q100, multi-note)

pub const M1N100_FLAG: usize = 24; // first flag lane (after s[12] u[12])

/// The M1N100 flag lanes, per row: p0..p4 (the 5-bit slot counter, slot index within the
/// block), q3, q4, q5 (the all-ones-prefix products; q5 = isSlot31), r2..r5 (the
/// all-zeros-prefix products; r5 = isSlot0), then log2(N) block-index bits, then (N = 4
/// only) m0..m3 (r5 * one-hot(bidx), keeping H at degree <= 4 with the 2-bit decode).
pub fn m1n100_width(n: usize) -> usize {
    M1N100_FLAG + 5 + 3 + 4 + n.ilog2() as usize + if n == 4 { 4 } else { 0 }
}

/// The flag values at global row `row` of an N-block trace (pure position functions).
pub fn m1n100_flags(row: usize, n: usize) -> Vec<Val> {
    let f = |b: bool| Val::from_u64(b as u64);
    let slot = (row >> 5) & 31; // the slot index within the block (blocks are 1,024 rows)
    let p: Vec<bool> = (0..5).map(|j| (slot >> j) & 1 == 1).collect();
    let q3 = p[0] && p[1] && p[2];
    let q4 = q3 && p[3];
    let q5 = q4 && p[4];
    let r2 = !p[0] && !p[1];
    let r3 = r2 && !p[2];
    let r4 = r3 && !p[3];
    let r5 = r4 && !p[4];
    let block = row >> 10; // the block (note) index
    let mut v = vec![f(p[0]), f(p[1]), f(p[2]), f(p[3]), f(p[4]), f(q3), f(q4), f(q5), f(r2), f(r3), f(r4), f(r5)];
    for j in 0..n.ilog2() {
        v.push(f((block >> j) & 1 == 1));
    }
    if n == 4 {
        let b0 = (block & 1) == 1;
        let b1 = (block >> 1) & 1 == 1;
        // the m lanes: m_i = r5 * one-hot_i(bidx) (the H gate for N = 4, degree 3)
        for &(x, y) in [(false, false), (true, false), (false, true), (true, true)].iter() {
            v.push(f(r5 && x == b0 && y == b1));
        }
    }
    v
}

#[derive(Clone)]
pub struct M1N100Air {
    pub n: usize,
    pub periodic: Vec<Vec<Val>>,
}
impl M1N100Air {
    pub fn new(n: usize) -> Self {
        assert!(n == 2 || n == 4, "M1-N is built for N = 2 or 4");
        Self { n, periodic: periodic_columns5() }
    }
}

/// The M1-N trace: N sequential note-blocks of 1,024 rows (slots 0..31 each), the exact
/// M1Q100 slot machinery per block (slot 0 = the NF_i derivation with r_i as the leaf
/// preimage; slots 1..30 = the path; slot 31 = the final compression, its C row = ROOT),
/// plus the position-derived flag lanes. The z column is GONE: its role (marking the
/// NF-derivation slot) is r5 (isSlot0), and the per-block identity comes from the bidx bits.
pub fn m1_trace5n(ws: &[Witness5]) -> RowMajorMatrix<Val> {
    let n = ws.len();
    assert!(n == 2 || n == 4, "M1-N is built for N = 2 or 4");
    let per = periodic_columns5();
    let w_flag = m1n100_width(n);
    let rows_total = 1024 * n;
    let mut v = Vec::with_capacity(rows_total * w_flag);
    let zero5 = [Val::ZERO; 5];
    for (bi, w) in ws.iter().enumerate() {
        let _ = bi; // the block index rides the flag lanes (position-derived)
        let mut inp = cat12_4_4(&w.nk, &iv_nf());
        for k in 0..SLOT {
            let mut sr = slot_rows5(inp, &per);
            let (sib, b) = match k {
                0 => {
                    let mut s5 = [Val::ZERO; 5];
                    s5[..4].copy_from_slice(&w.r);
                    (s5, 0)
                }
                1..=30 => (w.sibs[k - 1], w.bits[k - 1]),
                _ => (zero5, 0),
            };
            for i in 0..5 {
                sr[31].1[i] = sib[i];
            }
            sr[31].1[5] = Val::from_u64(b);
            for (ri, (s, u)) in sr.iter().enumerate() {
                v.extend_from_slice(s);
                v.extend_from_slice(u);
                v.extend_from_slice(&m1n100_flags(bi * 1024 + k * 32 + ri, n));
            }
            inp = swap5(b, &trunc5(&sr[31].0), &sib);
        }
    }
    RowMajorMatrix::new(v, w_flag)
}

impl BaseAir<Val> for M1N100Air {
    fn width(&self) -> usize {
        m1n100_width(self.n)
    }
    fn num_public_values(&self) -> usize {
        9 + 5 * self.n
    }
    fn num_periodic_columns(&self) -> usize {
        15
    }
    fn periodic_columns(&self) -> Cow<'_, [Vec<Val>]> {
        Cow::Borrowed(&self.periodic)
    }
    fn main_next_row_columns(&self) -> Vec<usize> {
        // D + G' read nxt[0..12]; the counter toggles read the p and bidx next rows
        let mut c: Vec<usize> = (0..12).collect();
        c.extend(M1N100_FLAG..M1N100_FLAG + 5);
        c.extend((M1N100_FLAG + 12)..(M1N100_FLAG + 12 + self.n.ilog2() as usize));
        c
    }
}

impl<AB: AirBuilder<F = Val>> Air<AB> for M1N100Air {
    fn eval(&self, builder: &mut AB) {
        let n = self.n;
        let main = builder.main();
        let loc: Vec<AB::Expr> = exprs::<AB, _>(main.current_slice());
        let nxt: Vec<AB::Expr> = exprs::<AB, _>(main.next_slice());
        let per: Vec<AB::Expr> = exprs::<AB, _>(builder.periodic_values());
        let pv: Vec<AB::Expr> = exprs::<AB, _>(builder.public_values());
        let (first, trans) = (builder.is_first_row(), builder.is_transition());
        let (f, pt, c) = (per[12].clone(), per[13].clone(), per[14].clone());
        let l = AB::Expr::ONE - f.clone() - pt.clone() - c.clone();
        let rd = Round5 {
            s: loc[0..12].to_vec(),
            u: loc[12..24].to_vec(),
            sn: nxt[0..12].to_vec(),
            rc: per[0..12].to_vec(),
            f: f.clone(),
            pt: pt.clone(),
            c: c.clone(),
            l: l.clone(),
        };
        let (s, u) = (&loc[0..12], &loc[12..24]);
        let b = u[5].clone();
        // flag lanes
        let fl = |i: usize| loc[M1N100_FLAG + i].clone();
        let (p0, p1, p2, p3, p4) = (fl(0), fl(1), fl(2), fl(3), fl(4));
        let (q3, q4, q5) = (fl(5), fl(6), fl(7));
        let (r2, r3, r4, r5) = (fl(8), fl(9), fl(10), fl(11));
        let nbit = n.ilog2() as usize;
        let bidx: Vec<AB::Expr> = (0..nbit).map(|j| fl(12 + j)).collect();
        // 1-12 A_i
        for i in 0..12 {
            builder.assert_zero(rd.sbox(i));
        }
        // 13-24 B_i
        for i in 0..12 {
            let tau = match i {
                0 => l.clone(),
                1..=5 => pt.clone() + l.clone(),
                _ => pt.clone() + l.clone() + c.clone(),
            };
            builder.assert_zero(tau * u[i].clone());
        }
        // 25-36 C_j
        for j in 0..12 {
            builder.assert_zero(rd.round(j));
        }
        // 37-48 D_j: trans C (1 - q5) (s'_j - w_j) - the block-boundary slot-31 C row is
        // EXCLUDED (the next row is the next block's NF start, bound by G' instead)
        for j in 0..12 {
            let w = if j < 5 {
                s[j].clone() + b.clone() * (u[j].clone() - s[j].clone())
            } else if j < 10 {
                u[j - 5].clone() + b.clone() * (s[j - 5].clone() - u[j - 5].clone())
            } else {
                AB::Expr::ZERO
            };
            builder.assert_zero(trans.clone() * c.clone() * (AB::Expr::ONE - q5.clone()) * (nxt[j].clone() - w));
        }
        // 49 E
        builder.assert_zero(c.clone() * b.clone() * (b.clone() - AB::Expr::ONE));
        // 50-54 P_i: the 5-bit slot counter, flip on C rows when all lower bits are one.
        // p0 and p1 flip unconditionally/gated by p0 (degree <= 3); p2's gate p0*p1 is a
        // degree-2 expression (constraint degree 4 - the chunk formula is unchanged at 4);
        // p3, p4 use the q3, q4 columns.
        builder.assert_zero(trans.clone() * ((nxt[M1N100_FLAG].clone() - p0.clone()) - c.clone() * (AB::Expr::ONE - p0.clone() - p0.clone())));
        builder.assert_zero(trans.clone() * ((nxt[M1N100_FLAG + 1].clone() - p1.clone()) - c.clone() * p0.clone() * (AB::Expr::ONE - p1.clone() - p1.clone())));
        builder.assert_zero(trans.clone() * ((nxt[M1N100_FLAG + 2].clone() - p2.clone()) - c.clone() * p0.clone() * p1.clone() * (AB::Expr::ONE - p2.clone() - p2.clone())));
        builder.assert_zero(trans.clone() * ((nxt[M1N100_FLAG + 3].clone() - p3.clone()) - c.clone() * q3.clone() * (AB::Expr::ONE - p3.clone() - p3.clone())));
        builder.assert_zero(trans.clone() * ((nxt[M1N100_FLAG + 4].clone() - p4.clone()) - c.clone() * q4.clone() * (AB::Expr::ONE - p4.clone() - p4.clone())));
        // 55-57 Q defs (same-row, every row): q3 = p0 p1 p2; q4 = q3 p3; q5 = q4 p4
        builder.assert_zero(q3.clone() - p0.clone() * p1.clone() * p2.clone());
        builder.assert_zero(q4.clone() - q3.clone() * p3.clone());
        builder.assert_zero(q5.clone() - q4.clone() * p4.clone());
        // 58-61 R defs: r2 = (1-p0)(1-p1); r3 = r2(1-p2); r4 = r3(1-p3); r5 = r4(1-p4)
        builder.assert_zero(r2.clone() - (AB::Expr::ONE - p0.clone()) * (AB::Expr::ONE - p1.clone()));
        builder.assert_zero(r3.clone() - r2.clone() * (AB::Expr::ONE - p2.clone()));
        builder.assert_zero(r4.clone() - r3.clone() * (AB::Expr::ONE - p3.clone()));
        builder.assert_zero(r5.clone() - r4.clone() * (AB::Expr::ONE - p4.clone()));
        // 62.. the block-index counter: flips at each block end (C q5); starts at 0
        for (j, bj) in bidx.iter().enumerate() {
            let gate = if j == 0 {
                c.clone() * q5.clone()
            } else {
                // the carry: all lower bidx bits are one (N = 4: gate = C q5 b0)
                let mut g = c.clone() * q5.clone();
                for bl in bidx.iter().take(j) {
                    g = g * bl.clone();
                }
                g
            };
            builder.assert_zero(trans.clone() * ((nxt[M1N100_FLAG + 12 + j].clone() - bj.clone()) - gate * (AB::Expr::ONE - bj.clone() - bj.clone())));
            builder.assert_zero(first.clone() * bj.clone());
        }
        // F2': the NF slot's C row carries b = 0
        builder.assert_zero(c.clone() * r5.clone() * b.clone());
        // G (row 0 of the trace = block 0's slot-0 row 0): s[4..8] = IV_NF, s[8..12] = 0
        let iv = iv_nf();
        for k in 0..4 {
            builder.assert_zero(first.clone() * (s[4 + k].clone() - AB::Expr::from(iv[k])));
        }
        for j in 8..12 {
            builder.assert_zero(first.clone() * s[j].clone());
        }
        // the row-0 counter init (p = 0 at the trace start; the defs carry q, r)
        for j in 0..5 {
            builder.assert_zero(first.clone() * fl(j));
        }
        // G' (each block end with a next row): the next block's row 0 has s[4..8] = IV_NF,
        // s[8..12] = 0 (s[0..4] = the next note's nk is free witness data)
        for k in 0..4 {
            builder.assert_zero(trans.clone() * c.clone() * q5.clone() * (nxt[4 + k].clone() - AB::Expr::from(iv[k])));
        }
        for j in 8..12 {
            builder.assert_zero(trans.clone() * c.clone() * q5.clone() * nxt[j].clone());
        }
        // H_i: block i's slot-0 C row binds s[0..5] = NF_i (pv offset 5 + 5i)
        for i in 0..n {
            let sel: AB::Expr = if n == 2 {
                if i == 0 { AB::Expr::ONE - bidx[0].clone() } else { bidx[0].clone() }
            } else {
                // N = 4: the m columns (fl(12 + nbit + i)) = r5 * one-hot(bidx)
                loc[M1N100_FLAG + 12 + nbit + i].clone()
            };
            let hsel = if n == 2 { c.clone() * r5.clone() * sel } else { c.clone() * sel };
            for j in 0..5 {
                builder.assert_zero(hsel.clone() * (s[j].clone() - pv[5 + 5 * i + j].clone()));
            }
        }
        // I: every block's slot-31 C row binds s[0..5] = ROOT (pv[0..5])
        for j in 0..5 {
            builder.assert_zero(c.clone() * q5.clone() * (s[j].clone() - pv[j].clone()));
        }
        // J: the block-end C row's metadata lanes are 0 (sib 0, b 0)
        for k in 0..6 {
            builder.assert_zero(c.clone() * q5.clone() * u[k].clone());
        }
        // (N = 4 only) M defs: m_i = r5 * one-hot_i(bidx)
        if n == 4 {
            for i in 0..4 {
                let d = match i {
                    0 => (AB::Expr::ONE - bidx[0].clone()) * (AB::Expr::ONE - bidx[1].clone()),
                    1 => bidx[0].clone() * (AB::Expr::ONE - bidx[1].clone()),
                    2 => (AB::Expr::ONE - bidx[0].clone()) * bidx[1].clone(),
                    _ => bidx[0].clone() * bidx[1].clone(),
                };
                builder.assert_zero(loc[M1N100_FLAG + 12 + nbit + i].clone() - r5.clone() * d);
            }
        }
    }
}

// ------------------------------------------------------------------------------------------- M2

pub const THASH_WIDTH: usize = 24;
pub const TCTL_WIDTH: usize = 13;

/// T_hash: 32 independent permutations, n = 2^10. Main s[8] u[8] in[8]; preprocessed lvl_h.
#[derive(Clone)]
pub struct THashAir {
    pub periodic: Vec<Vec<Val>>,
}
impl THashAir {
    pub fn new() -> Self {
        Self { periodic: periodic_columns() }
    }
}

/// T_ctl: the control table, n = 2^7. Main in[8] out[4] b; preprocessed lvl, f_null, f_leaf, f_root, f_used.
#[derive(Clone, Copy)]
pub struct TCtlAir;

/// The slot inputs, outputs and bits of the relation, in T_ctl row order (rows 0..31).
fn m2_rows(w: &Witness) -> (Vec<[Val; 8]>, Vec<[Val; 4]>, Vec<u64>) {
    let (mut ins, mut outs, mut bs) = (vec![], vec![], vec![]);
    let mut inp = cat(&w.nk, &iv_nf());
    let mut b = 0;
    for k in 0..SLOT {
        let out = trunc(&perm(inp));
        ins.push(inp);
        outs.push(out);
        bs.push(b);
        let sib;
        (b, sib) = match k {
            0 => (0, w.r),
            1..=30 => (w.bits[k - 1], w.sibs[k - 1]),
            _ => break,
        };
        inp = swap(b, &out, &sib);
    }
    (ins, outs, bs)
}

/// (T_hash main 1024 x 24, T_ctl main 128 x 13)
pub fn m2_traces(w: &Witness) -> (RowMajorMatrix<Val>, RowMajorMatrix<Val>) {
    let per = periodic_columns();
    let (ins, outs, bs) = m2_rows(w);
    let mut th = Vec::with_capacity(1024 * THASH_WIDTH);
    for inp in &ins {
        for (s, u) in slot_rows(*inp, &per) {
            th.extend_from_slice(&s);
            th.extend_from_slice(&u);
            th.extend_from_slice(inp);
        }
    }
    let mut tc = vec![Val::ZERO; 128 * TCTL_WIDTH];
    for k in 0..SLOT {
        let row = &mut tc[k * TCTL_WIDTH..(k + 1) * TCTL_WIDTH];
        row[0..8].copy_from_slice(&ins[k]);
        row[8..12].copy_from_slice(&outs[k]);
        row[12] = Val::from_u64(bs[k]);
    }
    // row 32: in = (ROOT, 0, 0, 0, 0) (forced by N6 from row 31), out = 0, b = 0
    tc[32 * TCTL_WIDTH..32 * TCTL_WIDTH + 4].copy_from_slice(&outs[31]);
    (RowMajorMatrix::new(th, THASH_WIDTH), RowMajorMatrix::new(tc, TCTL_WIDTH))
}

impl BaseAir<Val> for THashAir {
    fn width(&self) -> usize {
        THASH_WIDTH
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<Val>> {
        Some(RowMajorMatrix::new((0..1024).map(|r| Val::from_u64((r / SLOT) as u64)).collect(), 1))
    }
    fn preprocessed_width(&self) -> usize {
        1
    }
    fn num_periodic_columns(&self) -> usize {
        11
    }
    fn periodic_columns(&self) -> Cow<'_, [Vec<Val>]> {
        Cow::Borrowed(&self.periodic)
    }
    fn main_next_row_columns(&self) -> Vec<usize> {
        (0..8).chain(16..24).collect()
    }
    fn preprocessed_next_row_columns(&self) -> Vec<usize> {
        vec![]
    }
}

impl BaseAir<Val> for TCtlAir {
    fn width(&self) -> usize {
        TCTL_WIDTH
    }
    fn num_public_values(&self) -> usize {
        12
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<Val>> {
        let mut v = vec![Val::ZERO; 128 * 5];
        for k in 0..SLOT {
            v[k * 5] = Val::from_u64(k as u64);
            v[k * 5 + 1] = Val::from_bool(k == 0);
            v[k * 5 + 2] = Val::from_bool(k == 1);
            v[k * 5 + 3] = Val::from_bool(k == 31);
            v[k * 5 + 4] = Val::ONE;
        }
        Some(RowMajorMatrix::new(v, 5))
    }
    fn preprocessed_width(&self) -> usize {
        5
    }
    fn main_next_row_columns(&self) -> Vec<usize> {
        (0..8).chain([12]).collect()
    }
    fn preprocessed_next_row_columns(&self) -> Vec<usize> {
        vec![]
    }
}

impl<AB: AirBuilder<F = Val> + InteractionBuilder> Air<AB> for THashAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let loc: Vec<AB::Expr> = exprs::<AB, _>(main.current_slice());
        let nxt: Vec<AB::Expr> = exprs::<AB, _>(main.next_slice());
        let lvl: AB::Expr = builder.preprocessed().current_slice()[0].into();
        let per: Vec<AB::Expr> = exprs::<AB, _>(builder.periodic_values());
        let (f, pt, c) = (per[8].clone(), per[9].clone(), per[10].clone());
        let l = AB::Expr::ONE - f.clone() - pt.clone() - c.clone();
        let rd = Round {
            s: loc[0..8].to_vec(),
            u: loc[8..16].to_vec(),
            sn: nxt[0..8].to_vec(),
            rc: per[0..8].to_vec(),
            f: f.clone(),
            pt: pt.clone(),
            c: c.clone(),
            l: l.clone(),
        };
        let (s, u, inp, inn) = (&loc[0..8], &loc[8..16], &loc[16..24], &nxt[16..24]);
        // 1-8 A_i
        for i in 0..8 {
            builder.assert_zero(rd.sbox(i));
        }
        // 9-16 B'_i: tau'_0 = L + C, tau'_1..7 = Pt + L + C
        for i in 0..8 {
            let tau = if i == 0 { l.clone() + c.clone() } else { pt.clone() + l.clone() + c.clone() };
            builder.assert_zero(tau * u[i].clone());
        }
        // 17-24 C_j
        for j in 0..8 {
            builder.assert_zero(rd.round(j));
        }
        // 25-32 K_j: L (s_j - in_j)
        for j in 0..8 {
            builder.assert_zero(l.clone() * (s[j].clone() - inp[j].clone()));
        }
        // 33-40 M_j: (1 - C)(in'_j - in_j)
        for j in 0..8 {
            builder.assert_zero((AB::Expr::ONE - c.clone()) * (inn[j].clone() - inp[j].clone()));
        }
        // bus P2: receive (lvl_h, in0..7, s0..3) with multiplicity -C on the C row
        let fields: Vec<AB::Expr> = std::iter::once(lvl).chain(inp.iter().cloned()).chain(s[0..4].iter().cloned()).collect();
        builder.push_interaction(BUS, fields, Count::bounded(-c, 1));
    }
}

impl<AB: AirBuilder<F = Val> + InteractionBuilder> Air<AB> for TCtlAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let loc: Vec<AB::Expr> = exprs::<AB, _>(main.current_slice());
        let nxt: Vec<AB::Expr> = exprs::<AB, _>(main.next_slice());
        let pre: Vec<AB::Expr> = exprs::<AB, _>(builder.preprocessed().current_slice());
        let pv: Vec<AB::Expr> = exprs::<AB, _>(builder.public_values());
        let trans = builder.is_transition();
        let (inp, out, b) = (&loc[0..8], &loc[8..12], loc[12].clone());
        let (inn, bn) = (&nxt[0..8], nxt[12].clone());
        let (lvl, f_null, f_leaf, f_root, f_used) =
            (pre[0].clone(), pre[1].clone(), pre[2].clone(), pre[3].clone(), pre[4].clone());
        let one = AB::Expr::ONE;
        let iv = iv_nf();
        // 1-4 N1_k: f_null (in_{4+k} - IV_NF[k])
        for k in 0..4 {
            builder.assert_zero(f_null.clone() * (inp[4 + k].clone() - AB::Expr::from(iv[k])));
        }
        // 5-8 N2_j: f_null (out_j - NF_j)
        for j in 0..4 {
            builder.assert_zero(f_null.clone() * (out[j].clone() - pv[4 + j].clone()));
        }
        // 9-12 N3_j: f_root (out_j - ROOT_j)
        for j in 0..4 {
            builder.assert_zero(f_root.clone() * (out[j].clone() - pv[j].clone()));
        }
        // 13 N4: (f_null + f_leaf) b
        builder.assert_zero((f_null.clone() + f_leaf) * b.clone());
        // 14 N5: b (b - 1)
        builder.assert_zero(b.clone() * (b.clone() - one.clone()));
        // 15-18 N6_j: is_transition (1 - b') (in'_j - out_j)
        for j in 0..4 {
            builder.assert_zero(trans.clone() * (one.clone() - bn.clone()) * (inn[j].clone() - out[j].clone()));
        }
        // 19-22 N7_j: is_transition b' (in'_{4+j} - out_j)
        for j in 0..4 {
            builder.assert_zero(trans.clone() * bn.clone() * (inn[4 + j].clone() - out[j].clone()));
        }
        // 23-26 N8_j: (1 - f_used) out_j; 27 N8_4: (1 - f_used) b; 28-31 N8_{5+j}: (1 - f_used) in_{4+j}
        let pad = one.clone() - f_used.clone();
        for j in 0..4 {
            builder.assert_zero(pad.clone() * out[j].clone());
        }
        builder.assert_zero(pad.clone() * b);
        for j in 0..4 {
            builder.assert_zero(pad.clone() * inp[4 + j].clone());
        }
        // bus P2: send (lvl, in0..7, out0..3) with multiplicity +f_used
        let fields: Vec<AB::Expr> = std::iter::once(lvl).chain(inp.iter().cloned()).chain(out.iter().cloned()).collect();
        builder.push_interaction(BUS, fields, Count::bounded(f_used, 1));
    }
}

/// Exact multiset check of bus P2 (native, no challenges): every T_hash receive equals a T_ctl send.
pub fn bus_balanced(th: &RowMajorMatrix<Val>, tc: &RowMajorMatrix<Val>) -> bool {
    let mut recv: Vec<Vec<u64>> = Vec::new();
    for r in 0..1024 {
        if r % SLOT == SLOT - 1 {
            let row = &th.values[r * THASH_WIDTH..(r + 1) * THASH_WIDTH];
            let mut t = vec![(r / SLOT) as u64];
            t.extend(row[16..24].iter().chain(&row[0..4]).map(|x| x.as_canonical_u64()));
            recv.push(t);
        }
    }
    let mut send: Vec<Vec<u64>> = Vec::new();
    for r in 0..SLOT {
        let row = &tc.values[r * TCTL_WIDTH..(r + 1) * TCTL_WIDTH];
        let mut t = vec![r as u64];
        t.extend(row[0..12].iter().map(|x| x.as_canonical_u64()));
        send.push(t);
    }
    recv.sort();
    send.sort();
    recv == send
}

/// Poseidon2 checks: AIR-SPEC sec. 2 test vector, and a differential test against p3-goldilocks's
/// `default_goldilocks_poseidon2_8()` on `n` random inputs (plus the all-zero and all-(p-1) inputs).
pub fn poseidon2_selftest(n: usize) -> (bool, usize) {
    use p3_symmetric::Permutation;
    let tv_in: [Val; 8] = core::array::from_fn(|i| Val::from_u64(i as u64));
    let tv_out: [u64; 8] = [
        0x020cf04a1b214d14,
        0x84e14aaaeacaed25,
        0x1ae0f640e81c7457,
        0xa4d204cbaeb0d8a5,
        0x0cf637b627b3a7ff,
        0x788d304d948b486b,
        0x7327133ea1949af4,
        0xf415abb924da395b,
    ];
    let tv_ok = perm(tv_in).iter().map(|x| x.as_canonical_u64()).collect::<Vec<_>>() == tv_out;
    let p2 = p3_goldilocks::default_goldilocks_poseidon2_8();
    let mut rng = StdRng::seed_from_u64(0x5032_4446);
    let mut inputs: Vec<[Val; 8]> = vec![[Val::ZERO; 8], [Val::NEG_ONE; 8]];
    for _ in 0..n {
        inputs.push(core::array::from_fn(|_| rand_val(&mut rng)));
    }
    let mut agree = 0;
    for x in &inputs {
        if p2.permute(*x) == perm(*x) {
            agree += 1;
        }
    }
    (tv_ok && agree == inputs.len(), agree)
}

/// Differential test of perm12 against p3-goldilocks width-12 (the official constants + MDS
/// are lifted by hand into me12/mi12; this pins them). Inputs: the all-zero and all-(p-1)
/// states plus n random ones.
pub fn poseidon2_12_selftest(n: usize) -> (bool, usize) {
    use p3_symmetric::Permutation;
    let p2 = p3_goldilocks::default_goldilocks_poseidon2_12();
    let mut rng = StdRng::seed_from_u64(0x5131_3030_4446_3132);
    let mut inputs: Vec<[Val; 12]> = vec![[Val::ZERO; 12], [Val::NEG_ONE; 12]];
    for _ in 0..n {
        inputs.push(core::array::from_fn(|_| rand_val(&mut rng)));
    }
    let mut agree = 0;
    for x in &inputs {
        if p2.permute(*x) == perm12(*x) {
            agree += 1;
        }
    }
    (agree == inputs.len(), agree)
}
