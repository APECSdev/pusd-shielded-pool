//! Plonky3 configurations for p3-batch-stark: Goldilocks, SHA-256 everywhere (Merkle leaves, Merkle
//! nodes, Fiat-Shamir, grinding), FRI over Plonky3's cubic trinomial extension (x^3 = x + 1), with
//! and without the hiding (ZK) PCS. Adapted from Track 5 `research/pq-stark/prover/src/cfg.rs`; the
//! changes are: `cap_height` is a parameter (it was fixed at 0), the OOD and lookup grinding sites of
//! the batch STARK are parameters, and only the cubic extension is built.
//!
//! - Leaf hash:    SerializingHasher<Sha256>        = SHA256(canonical u64 LE bytes of the row(s) [+ salt])
//! - Node hash:    CompressionFunctionFromHasher<Sha256, 2, 32> = SHA256(left || right)
//!                 (NOT p3_sha256::Sha256Compress: that is the raw, unpadded SHA-256 compression
//!                 function, which CashVM's OP_SHA256 cannot compute.)
//! - Challenger:   SerializingChallenger64<Goldilocks, HashChallenger<u8, TapSha256, 32>>
//!                 (TapSha256 = SHA-256 that records its inputs, for the transcript logs)

use std::cell::RefCell;

use p3_challenger::{HashChallenger, SerializingChallenger64};
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::PrimeField64;
use p3_field::PrimeCharacteristicRing;
use p3_field::RawDataSerializable;
use p3_field::extension::CubicTrinomialExtensionField;
use p3_fri::{HidingFriPcs, TwoAdicFriPcs};
use p3_goldilocks::Goldilocks;
use p3_merkle_tree::{MerkleTreeHidingMmcs, MerkleTreeMmcs};
use p3_sha256::Sha256;
use p3_symmetric::{CompressionFunctionFromHasher, CryptographicHasher, SerializingHasher};
use p3_uni_stark::StarkConfig;
use rand::rngs::StdRng;
use serde::{Deserialize, Serialize};

pub type Val = Goldilocks;
pub type EF = CubicTrinomialExtensionField<Val>;
pub const D: usize = 3;

thread_local! {
    pub static TAP: RefCell<Option<Vec<Vec<u8>>>> = const { RefCell::new(None) };
}

pub fn tap_start() {
    TAP.with(|t| *t.borrow_mut() = Some(Vec::new()));
}
pub fn tap_take() -> Vec<Vec<u8>> {
    TAP.with(|t| t.borrow_mut().take().unwrap_or_default())
}

/// SHA-256 that records every input it hashes on this thread while a tap is active.
#[derive(Copy, Clone, Debug, Default)]
pub struct TapSha256;

impl CryptographicHasher<u8, [u8; 32]> for TapSha256 {
    fn hash_iter<I>(&self, input: I) -> [u8; 32]
    where
        I: IntoIterator<Item = u8>,
    {
        let bytes: Vec<u8> = input.into_iter().collect();
        TAP.with(|t| {
            if let Some(v) = t.borrow_mut().as_mut() {
                v.push(bytes.clone());
            }
        });
        Sha256.hash_iter(bytes)
    }
}

/// H40 — the 320-bit SHA-256 composite of the Q100 configuration (Q100-BUILD-SPEC §2):
///     H40(x) = SHA256(0x00 ‖ x)[0..20] ‖ SHA256(0x01 ‖ x)[0..20]
/// Two domain-separated SHA-256 images, truncated 20+20: 320 pseudo-random bits →
/// classical collision 2^160, BHT ≈ 2^106.67 — the same random-function assumption BHT
/// on plain SHA-256 makes. Used for the Merkle leaf hash, the Merkle node hash
/// (left ‖ right = 80-B preimage) and — as TapH40 — the Fiat–Shamir transcript.
#[derive(Copy, Clone, Debug, Default)]
pub struct H40;

impl CryptographicHasher<u8, [u8; 40]> for H40 {
    fn hash_iter<I>(&self, input: I) -> [u8; 40]
    where
        I: IntoIterator<Item = u8>,
    {
        let bytes: Vec<u8> = input.into_iter().collect();
        let mut out = [0u8; 40];
        let d0 = Sha256.hash_iter(core::iter::once(0u8).chain(bytes.iter().copied()));
        out[0..20].copy_from_slice(&d0[0..20]);
        let d1 = Sha256.hash_iter(core::iter::once(1u8).chain(bytes.iter().copied()));
        out[20..40].copy_from_slice(&d1[0..20]);
        out
    }
}

/// TapH40 — H40 that records every input it hashes on this thread while a tap is active.
/// The transcript-log surface the R engine replays: the engine must reproduce both SHA-256
/// images per absorb (0x00- and 0x01-prefixed).
#[derive(Copy, Clone, Debug, Default)]
pub struct TapH40;

impl CryptographicHasher<u8, [u8; 40]> for TapH40 {
    fn hash_iter<I>(&self, input: I) -> [u8; 40]
    where
        I: IntoIterator<Item = u8>,
    {
        let bytes: Vec<u8> = input.into_iter().collect();
        TAP.with(|t| {
            if let Some(v) = t.borrow_mut().as_mut() {
                v.push(bytes.clone());
            }
        });
        H40.hash_iter(bytes)
    }
}

pub type FieldHash = SerializingHasher<Sha256>;
pub type Compress = CompressionFunctionFromHasher<Sha256, 2, 32>;
pub type Challenger = SerializingChallenger64<Val, HashChallenger<u8, TapSha256, 32>>;
pub type Dft = Radix2DitParallel<Val>;

pub type ValMmcs = MerkleTreeMmcs<Val, u8, FieldHash, Compress, 2, 32>;
pub type Pcs = TwoAdicFriPcs<Val, Dft, ValMmcs, ExtensionMmcs<Val, EF, ValMmcs>>;
pub type Cfg = StarkConfig<Pcs, EF, Challenger>;

/// Hiding MMCS: every leaf gets S random base elements (the salt) appended before hashing.
pub type HValMmcs<const S: usize> = MerkleTreeHidingMmcs<Val, u8, FieldHash, Compress, StdRng, 2, 32, S>;
pub type HPcs<const S: usize> =
    HidingFriPcs<Val, Dft, HValMmcs<S>, ExtensionMmcs<Val, EF, HValMmcs<S>>, StdRng>;
pub type HCfg<const S: usize> = StarkConfig<HPcs<S>, EF, Challenger>;

// The Q100 (digest-40) family. REPRESENTATION NOTE: plain serde implements arrays only up to
// length 32 (measured on the lockfile's own serde 1.0.229 — [u8;40] has no Serialize), and the
// pinned p3's Mmcs trait requires Digest: Serialize + Deserialize, so the 40-B composite digest
// is carried as FIVE u64 LANES — [u64; 5] — the same 40 bytes in the serde-representable form.
// Every hashed preimage is byte-identical to the spec: the leaf preimage is the row's
// F::into_byte_stream (the exact SerializingHasher serialization), the node preimage is the
// 80-B left‖right, and the output is the same H40 composite split into lanes.
fn lanes40(d: [u8; 40]) -> [u64; 5] {
    let mut out = [0u64; 5];
    for (i, lane) in out.iter_mut().enumerate() {
        let mut b = [0u8; 8];
        b.copy_from_slice(&d[i * 8..(i + 1) * 8]);
        *lane = u64::from_le_bytes(b);
    }
    out
}

/// The Q100 leaf hash: a row of field elements -> the canonical byte stream -> H40 -> lanes.
#[derive(Copy, Clone, Debug, Default)]
pub struct LeafH40;

impl CryptographicHasher<Val, [u64; 5]> for LeafH40 {
    fn hash_iter<I>(&self, input: I) -> [u64; 5]
    where
        I: IntoIterator<Item = Val>,
    {
        lanes40(H40.hash_iter(<Val as p3_field::RawDataSerializable>::into_byte_stream(input)))
    }
}

/// The Q100 node hash: [u64; 5] sibling digests -> 80 LE bytes -> H40 -> lanes.
#[derive(Copy, Clone, Debug, Default)]
pub struct NodeH40;

impl CryptographicHasher<u64, [u64; 5]> for NodeH40 {
    fn hash_iter<I>(&self, input: I) -> [u64; 5]
    where
        I: IntoIterator<Item = u64>,
    {
        let mut bytes = Vec::new();
        for v in input {
            bytes.extend_from_slice(&v.to_le_bytes());
        }
        lanes40(H40.hash_iter(bytes))
    }
}

pub type Compress40 = CompressionFunctionFromHasher<NodeH40, 2, 5>;
pub type Challenger40 = SerializingChallenger64<Val, TapHashChallenger40>;

pub type ValMmcs40 = MerkleTreeMmcs<Val, u64, LeafH40, Compress40, 2, 5>;
pub type Pcs40 = TwoAdicFriPcs<Val, Dft, ValMmcs40, ExtensionMmcs<Val, EF, ValMmcs40>>;
pub type Cfg40 = StarkConfig<Pcs40, EF, Challenger40>;

pub type HValMmcs40<const S: usize> = MerkleTreeHidingMmcs<Val, u64, LeafH40, Compress40, StdRng, 2, 5, S>;
pub type HPcs40<const S: usize> =
    HidingFriPcs<Val, Dft, HValMmcs40<S>, ExtensionMmcs<Val, EF, HValMmcs40<S>>, StdRng>;
pub type HCfg40<const S: usize> = StarkConfig<HPcs40<S>, EF, Challenger40>;

/// One parameter set. Everything here is verifying-key data.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Params {
    pub name: String,
    pub ext: usize,
    pub log_blowup: usize,
    pub log_final_poly_len: usize,
    pub max_log_arity: usize,
    pub num_queries: usize,
    pub batch_pow_bits: usize,
    pub commit_pow_bits: usize,
    pub query_pow_bits: usize,
    pub ood_pow_bits: usize,
    pub lookup_pow_bits: usize,
    pub zk: bool,
    /// hiding PCS: random codewords per committed matrix (zk only)
    pub num_random_codewords: usize,
    /// hiding MMCS: salt elements per leaf (zk only)
    pub salt: usize,
    /// Merkle cap height requested from the MMCS (the effective height can be lower, see FORMAT.md)
    pub cap_height: usize,
    /// Merkle digest bytes (32 = the deployed t-8 sets; 40 = the Q100 composite)
    pub digest: usize,
    /// Domain-separation element of the Q100 ×2 parallel repetition (proof A: 0, proof B: 1);
    /// absorbed into the challenger's initial buffer before everything else. Not VK data for
    /// any single proof — the PAIR is the product.
    #[serde(default)]
    pub ds: u64,
}

pub fn challenger() -> Challenger {
    Challenger::from_hasher(vec![], TapSha256)
}

/// The Q100 challenger. The domain-separation element of the ×2 parallel repetition is
/// absorbed FIRST: it seeds the HashChallenger's input buffer, so the very first transcript
/// hash carries it — observed before the shape bindings, the commitments, and the 14 public
/// values. The DS is never an AIR public value (the statement is identical for both proofs
/// of a pair); 8-byte LE, the same serialization a field element observes as.
thread_local! {
    /// The sample log (Q100 step 7): every byte the challenger POPS during a verify, in pop
    /// order, when armed. The hash-input tap (TAP) pins the digest chain; this pins the
    /// SAMPLES — the two together determine every challenge exactly.
    pub static STAP: std::cell::RefCell<Option<Vec<u8>>> = const { std::cell::RefCell::new(None) };
}

/// The sample-logging inner challenger: delegates to the HashChallenger, records every popped
/// byte into STAP. Semantics identical (the flush/observe side is untouched); inert unless armed.
pub struct TapHashChallenger40(pub HashChallenger<u8, TapH40, 40>);

impl p3_challenger::CanObserve<u8> for TapHashChallenger40 {
    fn observe(&mut self, value: u8) {
        self.0.observe(value);
    }
}

impl p3_challenger::CanSample<u8> for TapHashChallenger40 {
    fn sample(&mut self) -> u8 {
        let b = self.0.sample();
        STAP.with(|t| {
            if let Some(v) = t.borrow_mut().as_mut() {
                v.push(b);
            }
        });
        b
    }
}

impl Clone for TapHashChallenger40 {
    fn clone(&self) -> Self {
        TapHashChallenger40(self.0.clone())
    }
}

impl core::fmt::Debug for TapHashChallenger40 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TapHashChallenger40").finish()
    }
}

impl p3_challenger::ByteGrindingChallenger for TapHashChallenger40 {}

pub fn challenger40(ds: u64) -> Challenger40 {
    SerializingChallenger64::new(TapHashChallenger40(HashChallenger::new(
        Val::from_u64(ds).to_unique_u64().to_le_bytes().to_vec(),
        TapH40,
    )))
}

fn fri_params<M>(s: &Params, mmcs: M) -> p3_fri::FriParameters<M> {
    p3_fri::FriParameters {
        log_blowup: s.log_blowup,
        log_final_poly_len: s.log_final_poly_len,
        max_log_arity: s.max_log_arity,
        num_queries: s.num_queries,
        batch_proof_of_work_bits: s.batch_pow_bits,
        commit_proof_of_work_bits: s.commit_pow_bits,
        query_proof_of_work_bits: s.query_pow_bits,
        mmcs,
    }
}

pub fn make_cfg(s: &Params) -> Cfg {
    assert!(!s.zk && s.ext == D && s.digest == 32);
    let val_mmcs = ValMmcs::new(FieldHash::new(Sha256), Compress::new(Sha256), s.cap_height);
    let ch_mmcs = ExtensionMmcs::<Val, EF, ValMmcs>::new(val_mmcs.clone());
    let pcs = Pcs::new(Dft::default(), val_mmcs, fri_params(s, ch_mmcs));
    Cfg::new(pcs, challenger())
        .with_ood_proof_of_work_bits(s.ood_pow_bits)
        .with_lookup_proof_of_work_bits(s.lookup_pow_bits)
}

/// `seed` drives the salts and the random codewords. Production proving must use OS randomness;
/// the vectors use fixed seeds so that they are reproducible (see README).
pub fn make_hcfg<const S: usize>(s: &Params, seed: u64) -> HCfg<S> {
    use rand::SeedableRng;
    assert!(s.zk && s.ext == D && s.digest == 32);
    assert_eq!(s.salt, S);
    let val_mmcs = HValMmcs::<S>::new(
        FieldHash::new(Sha256),
        Compress::new(Sha256),
        s.cap_height,
        StdRng::seed_from_u64(seed ^ 0x5a5a_0001),
    );
    let ch_mmcs = ExtensionMmcs::<Val, EF, HValMmcs<S>>::new(val_mmcs.clone());
    let pcs = HPcs::<S>::new(
        Dft::default(),
        val_mmcs,
        fri_params(s, ch_mmcs),
        s.num_random_codewords,
        StdRng::seed_from_u64(seed ^ 0x5a5a_0002),
    );
    HCfg::<S>::new(pcs, challenger())
        .with_ood_proof_of_work_bits(s.ood_pow_bits)
        .with_lookup_proof_of_work_bits(s.lookup_pow_bits)
}

pub fn make_cfg40(s: &Params) -> Cfg40 {
    assert!(!s.zk && s.ext == D && s.digest == 40);
    let val_mmcs = ValMmcs40::new(LeafH40, Compress40::new(NodeH40), s.cap_height);
    let ch_mmcs = ExtensionMmcs::<Val, EF, ValMmcs40>::new(val_mmcs.clone());
    let pcs = Pcs40::new(Dft::default(), val_mmcs, fri_params(s, ch_mmcs));
    Cfg40::new(pcs, challenger40(s.ds))
        .with_ood_proof_of_work_bits(s.ood_pow_bits)
        .with_lookup_proof_of_work_bits(s.lookup_pow_bits)
}

/// Same as `make_hcfg`, on the digest-40 family. The `ds` field seeds the challenger.
pub fn make_hcfg40<const S: usize>(s: &Params, seed: u64) -> HCfg40<S> {
    use rand::SeedableRng;
    assert!(s.zk && s.ext == D && s.digest == 40);
    assert_eq!(s.salt, S);
    let val_mmcs = HValMmcs40::<S>::new(
        LeafH40,
        Compress40::new(NodeH40),
        s.cap_height,
        StdRng::seed_from_u64(seed ^ 0x5a5a_0001),
    );
    let ch_mmcs = ExtensionMmcs::<Val, EF, HValMmcs40<S>>::new(val_mmcs.clone());
    let pcs = HPcs40::<S>::new(
        Dft::default(),
        val_mmcs,
        fri_params(s, ch_mmcs),
        s.num_random_codewords,
        StdRng::seed_from_u64(seed ^ 0x5a5a_0002),
    );
    HCfg40::<S>::new(pcs, challenger40(s.ds))
        .with_ood_proof_of_work_bits(s.ood_pow_bits)
        .with_lookup_proof_of_work_bits(s.lookup_pow_bits)
}

fn mk(name: &str) -> Params {
    Params {
        name: name.into(),
        ext: D,
        log_blowup: 2,
        log_final_poly_len: 2,
        max_log_arity: 1,
        num_queries: 2,
        batch_pow_bits: 0,
        commit_pow_bits: 1,
        query_pow_bits: 1,
        ood_pow_bits: 0,
        lookup_pow_bits: 0,
        zk: false,
        num_random_codewords: 4,
        salt: 4,
        cap_height: 0,
        digest: 32,
        ds: 0,
    }
}

/// Named parameter sets.
/// - PT / PTZ: Plonky3's own batch-test FRI shapes (`FriParameters::new_testing(_, 2)`; ZK: 4 random
///   codewords, 4-element salts, cap height 2 as in `make_config_zk`). Not secure: test vectors only.
/// - Z128 / Z128g: DESIGN-T8 section 0.5 (D = 3, log_blowup 9, one arity-8 fold, final length 256 /
///   32, Q = 24, PoW query 24 / commit 2 / batch 20, rc = 3, salt 2, cap 0).
pub fn all_sets() -> Vec<Params> {
    let pt = mk("PT");
    let mut ptz = mk("PTZ");
    ptz.zk = true;
    ptz.cap_height = 2;
    let z = |name: &str, lf: usize| Params {
        name: name.into(),
        ext: D,
        log_blowup: 9,
        log_final_poly_len: lf,
        max_log_arity: 3,
        num_queries: 24,
        batch_pow_bits: 20,
        commit_pow_bits: 2,
        query_pow_bits: 24,
        ood_pow_bits: 0,
        lookup_pow_bits: 0,
        zk: true,
        num_random_codewords: 3,
        salt: 2,
        cap_height: 0,
        digest: 32,
        ds: 0,
    };
    // Q128: the Q100 set — the SAME FRI geometry as Z128, digest 40 (the H40 composite).
    let q = |name: &str, lf: usize| Params {
        name: name.into(),
        ext: D,
        log_blowup: 9,
        log_final_poly_len: lf,
        max_log_arity: 3,
        num_queries: 24,
        batch_pow_bits: 20,
        commit_pow_bits: 2,
        query_pow_bits: 24,
        ood_pow_bits: 0,
        lookup_pow_bits: 0,
        zk: true,
        num_random_codewords: 3,
        salt: 2,
        cap_height: 0,
        digest: 40,
        ds: 0,
    };
    vec![pt, ptz, z("Z128", 8), z("Z128g", 5), q("Q128", 8)]
}

/// `NAME[+k=v...]`, e.g. `Z128+cap=5`, `Z128+zk=0`, `PT+q=4`.
pub fn get_set(name: &str) -> Params {
    let base = name.split('+').next().unwrap();
    let mut s = all_sets()
        .into_iter()
        .find(|s| s.name == base)
        .unwrap_or_else(|| panic!("unknown set {base}"));
    for kv in name.split('+').skip(1) {
        let (k, v) = kv.split_once('=').expect("k=v");
        let v: usize = v.parse().expect("number");
        match k {
            "lb" => s.log_blowup = v,
            "lf" => s.log_final_poly_len = v,
            "arity" => s.max_log_arity = v,
            "q" => s.num_queries = v,
            "qpow" => s.query_pow_bits = v,
            "cpow" => s.commit_pow_bits = v,
            "bpow" => s.batch_pow_bits = v,
            "oodpow" => s.ood_pow_bits = v,
            "lpow" => s.lookup_pow_bits = v,
            "zk" => s.zk = v != 0,
            "rc" => s.num_random_codewords = v,
            "salt" => s.salt = v,
            "cap" => s.cap_height = v,
            "ds" => s.ds = v as u64,
            _ => panic!("unknown override {k}"),
        }
    }
    s.name = name.to_string();
    s
}
