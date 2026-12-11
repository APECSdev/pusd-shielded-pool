//! verifier.cash Track 8 (S1) prover: Plonky3 p3-batch-stark at the pinned commit, configured with
//! SHA-256 over Goldilocks and the cubic trinomial extension, writing p3b-v1 vectors (FORMAT.md).
//!
//!   pq-stark-batch-prover prove --case NAME --set SET [--shift N|auto] [--seed K] [--sweep] --out F.json
//!   pq-stark-batch-prover pair --case m1q100@LEAF@WSEED --set Q128 [--seed K] [--sweep] --out F.json
//!                                              the x2 DS emission (Q100-BUILD-SPEC step 5): prove the
//!                                              SAME statement under ds=0 and ds=1 in one run — the
//!                                              pair the withdrawal carries, with the cross-challenger
//!                                              rejections as its own oracle
//!   pq-stark-batch-prover check F.json...      decode every proof (and tampered case) and run verify_batch
//!                                              (single vectors and x2 pair vectors)
//!   pq-stark-batch-prover accept --set SET [--shift N|auto] --outdir DIR [--sweep]
//!                                              all five DESIGN-T8 S1 cases; exit 1 on any failure
//!   pq-stark-batch-prover sets                 print the parameter sets
//!   pq-stark-batch-prover s2 ...               Track 8 S2 statement-AIR acceptance (src/s2.rs)
//!
//! Every vector is checked by decoding its bytes back into Plonky3's `BatchProof` and running
//! Plonky3's own `verify_batch` on the decoded proof, with the transcript hash inputs recorded.

mod airs;
mod cfg;
mod dag;
mod shape;
mod stmt;
mod wire;

use std::time::Instant;

use airs::*;
use cfg::*;
use p3_air::{Air, BaseAir, RowWindow};
use p3_batch_stark::{BatchProof, ProverData, StarkInstance, prove_batch, verify_batch};
use p3_batch_stark::folder::VerifierConstraintFolderWithLookups;
use p3_commit::{Pcs, PolynomialSpace};
use p3_field::coset::TwoAdicMultiplicativeCoset;
use p3_matrix::dense::RowMajorMatrixView;
use p3_matrix::stack::VerticalPair;
use p3_uni_stark::{StarkGenericConfig, VerifierConstraintFolder};
use p3_field::{BasedVectorSpace, Field, PrimeCharacteristicRing, PrimeField64};
use p3_matrix::Matrix;
use serde_json::{Value, json};
use wire::{Shape, decode, encode};

pub const PLONKY3_REV: &str = "0d803737b681774186cd283b1fd2d8e493655c82";

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}
fn arg(args: &[String], k: &str) -> Option<String> {
    args.iter().position(|a| a == k).map(|i| args[i + 1].clone())
}

macro_rules! with_cfg {
    // The digest is part of the dispatch: the 32-B (t-8) and 40-B (Q100) families are distinct
    // type families, so a proof of one can never even be handed to a verifier of the other.
    ($set:expr, $seed:expr, |$c:ident| $body:expr) => {{
        let set: &Params = $set;
        match (set.zk, set.salt, set.digest) {
            (false, _, 32) => { let $c = make_cfg(set); $body }
            (false, _, 40) => { let $c = make_cfg40(set); $body }
            (true, 2, 32) => { let $c = make_hcfg::<2>(set, $seed); $body }
            (true, 2, 40) => { let $c = make_hcfg40::<2>(set, $seed); $body }
            (true, 4, 32) => { let $c = make_hcfg::<4>(set, $seed); $body }
            (true, 4, 40) => { let $c = make_hcfg40::<4>(set, $seed); $body }
            _ => panic!("zk salt must be 2 or 4"),
        }
    }};
    // two configs of one type: `$c` (prover, hiding RNGs from `$seed`) and `$s` (verifying-key setup:
    // the preprocessed commitment's salts come from `$setup_seed`)
    ($set:expr, $seed:expr, $setup_seed:expr, |$c:ident, $s:ident| $body:expr) => {{
        let set: &Params = $set;
        match (set.zk, set.salt, set.digest) {
            (false, _, 32) => { let $c = make_cfg(set); let $s = make_cfg(set); $body }
            (false, _, 40) => { let $c = make_cfg40(set); let $s = make_cfg40(set); $body }
            (true, 2, 32) => { let $c = make_hcfg::<2>(set, $seed); let $s = make_hcfg::<2>(set, $setup_seed); $body }
            (true, 2, 40) => { let $c = make_hcfg40::<2>(set, $seed); let $s = make_hcfg40::<2>(set, $setup_seed); $body }
            (true, 4, 32) => { let $c = make_hcfg::<4>(set, $seed); let $s = make_hcfg::<4>(set, $setup_seed); $body }
            (true, 4, 40) => { let $c = make_hcfg40::<4>(set, $seed); let $s = make_hcfg40::<4>(set, $setup_seed); $body }
            _ => panic!("zk salt must be 2 or 4"),
        }
    }};
}

/// Verifying-key setup seed of the Track 8 statement AIRs (M2 has preprocessed columns). The hiding MMCS
/// salts the preprocessed commitment from `StdRng::seed_from_u64(SETUP_SEED ^ 0x5a5a_0001)`, so the
/// commitment is recomputable by anyone from the AIR and this published seed. The prover's own salts
/// come from a separate RNG (its `seed`; OS randomness in production), never from this one.
pub const SETUP_SEED: u64 = 0x7438_5345_5455_5031; // "t8SETUP1"

/// S1 test cases build the verifying key with the prover's config (their stored vectors depend on it);
/// statement cases use the published setup seed.
pub fn setup_seed_for(case_name: &str, seed: u64) -> Option<u64> {
    if case_name.starts_with("m1@") || case_name.starts_with("m2@") || case_name.starts_with("m1q100@")
        || case_name.starts_with("m1n") {
        Some(SETUP_SEED)
    } else {
        let _ = seed;
        None
    }
}

mod s2;

/// Smallest shift that puts every trace on a legal FRI height: log LDE > log_final + log_blowup
/// (strict), i.e. log n + zk > log_final_poly_len.
/// Under ZK also the hiding budget n >= 2 (D * points + Q) per matrix (DESIGN-T8 section 2.4), taken
/// with 2 opening points.
fn auto_shift(s: &Params, logs: &[usize]) -> usize {
    let mut need = s.log_final_poly_len + 1 - (s.zk as usize).min(s.log_final_poly_len + 1);
    if s.zk {
        let budget = 2 * (D * 2 + s.num_queries);
        need = need.max(budget.next_power_of_two().trailing_zeros() as usize);
    }
    need.saturating_sub(*logs.iter().min().unwrap())
}

/// Verifying-key side of a run: AIRs, heights, common data. `common` is rebuilt from the same
/// config (the hiding MMCS salts the preprocessed commitment from the seeded RNG).
struct Vk {
    shape: Shape,
    pre_commitment: Value,
    lookups: Vec<p3_lookup::Lookups<Val>>,
}

/// Decode `bytes` and run Plonky3's verify_batch on the result. Ok(()) = accepted.
macro_rules! check_bytes {
    ($cfg:expr, $airs:expr, $common:expr, $bytes:expr, $shape:expr, $pvs:expr) => {{
        match decode($bytes, $shape) {
            Err(e) => Err(format!("decode: {e}")),
            Ok(v) => match serde_json::from_value::<BatchProof<_>>(v) {
                Err(e) => Err(format!("serde: {e}")),
                Ok(proof) => {
                    // a malformed proof may make Plonky3 panic instead of returning Err; that is a reject
                    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        verify_batch($cfg, $airs, &proof, $pvs, $common)
                    }));
                    match r {
                        Ok(Ok(())) => Ok(()),
                        Ok(Err(e)) => Err(format!("{e:?}")),
                        Err(_) => Err("panic".into()),
                    }
                }
            },
        }
    }};
}

struct Out {
    vector: Value,
    ok: bool,
}

/// natural_domain_for_degree with the config's own Challenge/Challenger pinned (the trait
/// method needs both type parameters; the config always implements exactly one instantiation).
fn nat_dom<SC: StarkGenericConfig>(config: &SC, degree: usize) -> <SC::Pcs as Pcs<SC::Challenge, SC::Challenger>>::Domain {
    Pcs::<SC::Challenge, SC::Challenger>::natural_domain_for_degree(StarkGenericConfig::pcs(config), degree)
}

fn quiet_panics() {
    std::panic::set_hook(Box::new(|_| {}));
}

/// Rejection cases built from the section map (plain tampering of a valid proof, per DESIGN-T8 §8).
fn tamper_cases(bytes: &[u8], sections: &[wire::Section]) -> Vec<Value> {
    let mut out = Vec::new();
    for s in sections.iter().filter(|s| s.len > 0) {
        let mut ats = vec![s.at, s.at + s.len - 1];
        ats.dedup();
        for at in ats {
            out.push(json!({"name": format!("flip {} @{}", s.name, at - s.at),
                "patch": [{"at": at, "hex": hex(&[bytes[at] ^ 0x01])}]}));
        }
    }
    // a field element set to p (non-canonical): first 8 bytes of the first ood section
    if let Some(s) = sections.iter().find(|s| s.name.starts_with("ood[") && s.len >= 8) {
        out.push(json!({"name": "non-canonical ood[0][0] = p", "patch": [{"at": s.at, "hex": hex(&wire::P.to_le_bytes())}]}));
    }
    out.push(json!({"name": "truncate 1", "truncate": bytes.len() - 1}));
    out.push(json!({"name": "extend 1", "insert": {"at": bytes.len(), "hex": "00"}}));
    out
}

fn apply_tamper(valid: &[u8], t: &Value) -> Vec<u8> {
    // `replace`: a whole other proof (S3 other-verifying-key cases), then the usual edits
    let mut b = t.get("replace").and_then(|r| r.as_str()).map(unhex).unwrap_or_else(|| valid.to_vec());
    for p in t["patch"].as_array().into_iter().flatten() {
        let at = p["at"].as_u64().unwrap() as usize;
        let h = unhex(p["hex"].as_str().unwrap());
        b[at..at + h.len()].copy_from_slice(&h);
    }
    if let Some(ins) = t.get("insert") {
        let at = ins["at"].as_u64().unwrap() as usize;
        b.splice(at..at, unhex(ins["hex"].as_str().unwrap()));
    }
    if let Some(n) = t.get("truncate") {
        b.truncate(n.as_u64().unwrap() as usize);
    }
    b
}

pub fn pvs_json(pvs: &[Vec<Val>]) -> Value {
    json!(pvs.iter().map(|p| p.iter().map(|x| x.as_canonical_u64().to_string()).collect::<Vec<_>>()).collect::<Vec<_>>())
}
fn pvs_from_json(v: &Value) -> Vec<Vec<Val>> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|p| p.as_array().unwrap().iter().map(|x| Val::from_u64(x.as_str().unwrap().parse().unwrap())).collect())
        .collect()
}

/// Public values of a case as the statement layer delivers them: decimal strings that must be canonical
/// (< p). Anything else (e.g. NF + p) is rejected here, as the wire format rejects non-canonical elements.
fn pvs_canonical(v: &Value) -> Result<Vec<Vec<Val>>, String> {
    let mut out = Vec::new();
    for p in v.as_array().ok_or("public values")? {
        let mut row = Vec::new();
        for x in p.as_array().ok_or("public values")? {
            let n: u128 = x.as_str().ok_or("public value")?.parse().map_err(|_| "public value".to_string())?;
            if n >= wire::P as u128 {
                return Err("non-canonical public value".into());
            }
            row.push(Val::from_u64(n as u64));
        }
        out.push(row);
    }
    Ok(out)
}

/// Prove one case, encode, decode, verify; optionally run the tamper sweep. Also self-checks the
/// exported DAG on every row of every trace (base constraints only).
fn run_case(case_name: &str, set: &Params, shift_arg: &str, seed: u64, sweep: bool) -> Out {
    let base = case(case_name, 0);
    let shift = if shift_arg == "auto" { auto_shift(set, &base.log_heights) } else { shift_arg.parse().unwrap() };
    let c = case(case_name, shift);
    let zk = set.zk as usize;
    let degs: Vec<usize> = c.log_heights.iter().map(|l| l + zk).collect();
    let trefs: Vec<&_> = c.traces.iter().collect();

    let setup_seed = setup_seed_for(case_name, seed);
    with_cfg!(set, seed, setup_seed.unwrap_or(seed), |config, setup_cfg| {
        let pd = ProverData::from_airs_and_degrees(if setup_seed.is_some() { &setup_cfg } else { &config }, &c.airs, &degs)
            .expect("setup");
        let inst = StarkInstance::new_multiple(&c.airs, &trefs, &c.pvs);
        let t0 = Instant::now();
        let proof = prove_batch(&config, &inst, &pd).expect("prove_batch");
        let prove_ms = t0.elapsed().as_millis();
        let peak_rss_kb = s2::vmhwm_kb();
        verify_batch(&config, &c.airs, &proof, &c.pvs, &pd.common).expect("Plonky3 rejected its own proof");
        let pj = serde_json::to_value(&proof).unwrap();

        let lookups: Vec<_> = pd.common.lookups.clone();
        let pre_order = pd.common.preprocessed.as_ref().map(|g| g.matrix_to_instance.clone());
        let pre_commitment = pd
            .common
            .preprocessed
            .as_ref()
            .map(|g| serde_json::to_value(&g.commitment).unwrap())
            .unwrap_or(Value::Null);
        let vk = Vk {
            shape: shape::derive(set, &c.airs, &c.log_heights, &lookups, pre_order.as_deref()),
            pre_commitment,
            lookups,
        };
        let (bytes, sizes, sections) = encode(&pj, &vk.shape);

        // round trip: bytes -> Plonky3 proof -> verify_batch, recording the transcript
        tap_start();
        let t1 = Instant::now();
        let back = check_bytes!(&config, &c.airs, &pd.common, &bytes, &vk.shape, &c.pvs);
        let verify_ms = t1.elapsed().as_millis();
        let transcript = tap_take();
        let mut ok = back.is_ok();
        if !ok {
            eprintln!("ROUND TRIP FAILED: {back:?}");
        }
        // decode(encode(p)) must reproduce Plonky3's own serde tree exactly
        let same_tree = decode(&bytes, &vk.shape).map(|v| v == pj).unwrap_or(false);
        if !same_tree {
            eprintln!("decode(encode(proof)) differs from the Plonky3 serde tree");
            ok = false;
        }

        // DAG export + row self-check
        let mut dags = Vec::new();
        let mut row_check = Vec::new();
        for (i, air) in c.airs.iter().enumerate() {
            let d = dag::export(air, &vk.lookups[i]);
            let t = &c.traces[i];
            let n = t.height();
            let pre = <TestAir as BaseAir<Val>>::preprocessed_trace(air);
            let periodic = <TestAir as BaseAir<Val>>::periodic_columns(air);
            let mut bad_rows = 0;
            let mut checked = 0;
            for r in 0..n {
                let row = |k: usize| t.row_slice(k % n).unwrap().to_vec();
                let prow = |k: usize| pre.as_ref().map(|p| p.row_slice(k % n).unwrap().to_vec()).unwrap_or_default();
                let per: Vec<Val> = periodic.iter().map(|col| col[r % col.len()]).collect();
                let sel = (
                    if r == 0 { Val::ONE } else { Val::ZERO },
                    if r == n - 1 { Val::ONE } else { Val::ZERO },
                    if r == n - 1 { Val::ZERO } else { Val::ONE },
                );
                let vals = dag::eval_base_row(&d, &row(r), &row(r + 1), &prow(r), &prow(r + 1), &per, &c.pvs[i], sel);
                for v in vals.into_iter().flatten() {
                    checked += 1;
                    if v != Val::ZERO {
                        bad_rows += 1;
                    }
                }
            }
            // and one deliberately broken trace cell must violate some base constraint
            let mut broken_hits = 0;
            if t.width() > 0 {
                let mut tv = t.values.clone();
                tv[t.width() + 0] += Val::ONE; // row 1, column 0
                let tb = p3_matrix::dense::RowMajorMatrix::new(tv, t.width());
                for r in 0..3.min(n) {
                    let row = |k: usize| tb.row_slice(k % n).unwrap().to_vec();
                    let prow = |k: usize| pre.as_ref().map(|p| p.row_slice(k % n).unwrap().to_vec()).unwrap_or_default();
                    let per: Vec<Val> = periodic.iter().map(|col| col[r % col.len()]).collect();
                    let sel = (
                        if r == 0 { Val::ONE } else { Val::ZERO },
                        if r == n - 1 { Val::ONE } else { Val::ZERO },
                        if r == n - 1 { Val::ZERO } else { Val::ONE },
                    );
                    let vals = dag::eval_base_row(&d, &row(r), &row(r + 1), &prow(r), &prow(r + 1), &per, &c.pvs[i], sel);
                    broken_hits += vals.into_iter().flatten().filter(|v| *v != Val::ZERO).count();
                }
            }
            if bad_rows > 0 {
                eprintln!("DAG row check: instance {i}: {bad_rows} nonzero base constraint values on the valid trace");
                ok = false;
            }
            // a lookup-only column (MulLookups' last column) is not covered by base constraints
            let lookup_only = matches!(air, TestAir::MulLookups(_));
            if broken_hits == 0 && !lookup_only {
                eprintln!("DAG row check: instance {i}: a broken cell violates no base constraint");
                ok = false;
            }
            row_check.push(json!({"instance": i, "base_values_checked": checked, "nonzero_on_valid": bad_rows,
                "nonzero_after_breaking_row1_col0": broken_hits}));
            dags.push(d);
        }

        // tamper sweep
        let mut tamper_summary = Value::Null;
        let mut tampered = Vec::new();
        if sweep {
            quiet_panics();
            let cases = tamper_cases(&bytes, &sections);
            let mut unexpected = Vec::new();
            for t in &cases {
                let b = apply_tamper(&bytes, t);
                let r = check_bytes!(&config, &c.airs, &pd.common, &b, &vk.shape, &c.pvs);
                if r.is_ok() {
                    unexpected.push(t["name"].clone());
                }
            }
            // wrong public values (each instance with public values: first value + 1)
            let mut pv_cases = 0;
            for i in 0..c.pvs.len() {
                if c.pvs[i].is_empty() {
                    continue;
                }
                let mut pv = c.pvs.clone();
                pv[i][0] += Val::ONE;
                pv_cases += 1;
                if check_bytes!(&config, &c.airs, &pd.common, &bytes, &vk.shape, &pv).is_ok() {
                    unexpected.push(json!(format!("public value [{i}][0] + 1")));
                }
            }
            let _ = std::panic::take_hook();
            if !unexpected.is_empty() {
                ok = false;
                eprintln!("TAMPER: accepted {unexpected:?}");
            }
            tamper_summary = json!({"cases": cases.len() + pv_cases, "unexpected_accepts": unexpected});
            tampered = cases;
        }

        let vector = json!({
            "format": wire::FORMAT,
            "plonky3_rev": PLONKY3_REV,
            "case": case_name,
            "plonky3_test": format!("p3-batch-stark tests/simple.rs: test_{}{}", if case_name == "both_lookups_zk" { "batch_stark_" } else { "" }, case_name),
            "airs": c.airs.iter().map(|a| a.label()).collect::<Vec<_>>(),
            "log_heights": c.log_heights,
            "shift": shift,
            "seed": seed,
            "setup_seed": setup_seed,
            "set": set,
            "shape": vk.shape,
            "public_values": pvs_json(&c.pvs),
            "preprocessed_commitment": vk.pre_commitment,
            "proof_hex": hex(&bytes),
            "sizes": sizes,
            "sections": sections,
            "prove_ms": prove_ms,
            "peak_rss_kb_after_prove": peak_rss_kb,
            "rayon_threads": std::env::var("RAYON_NUM_THREADS").ok(),
            "rust_verify_ms": verify_ms,
            "rust_verify": if back.is_ok() { "accepted".to_string() } else { format!("REJECTED {back:?}") },
            "decode_encode_identity": same_tree,
            "dag": dags,
            "dag_row_check": row_check,
            "tamper_sweep": tamper_summary,
            "tampered": tampered,
            "transcript_hash_inputs": transcript.iter().map(|b| hex(b)).collect::<Vec<_>>(),
        });
        eprintln!(
            "{case_name}: set={} shift={shift} heights={:?} bytes={} prove={}ms verify={}ms folds={:?} caps={:?} round-trip={} sweep={} -> {}",
            set.name,
            c.log_heights,
            bytes.len(),
            prove_ms,
            verify_ms,
            vk.shape.log_arities,
            vk.shape.rounds.iter().map(|r| (r.name.clone(), r.cap_len)).collect::<Vec<_>>(),
            back.is_ok(),
            vector["tamper_sweep"],
            if ok { "OK" } else { "FAIL" }
        );
        Out { vector, ok }
    })
}

/// The ×2 domain-separated emission (PQAI-Q100-BUILD-SPEC step 5): prove the SAME statement
/// twice — proof A under ds = 0, proof B under ds = 1 — in one run, through the FULL p3b-v1
/// pipeline (encode -> decode -> Plonky3 verify), emitting the pair the withdrawal carries.
/// The pair-level oracles:
///   1. both proofs verify under their own challenger (a round trip through the wire bytes);
///   2. decode(encode(p)) reproduces Plonky3's own serde tree for both (the lane codec exact);
///   3. the two proof byte strings DIFFER (the DS must diverge the transcripts — at the same
///      seed a broken DS would make the hiding proofs byte-identical);
///   4. each proof REJECTS under the other's challenger (the transcript binds its DS);
///   5. the DAG row self-check on the shared witness (identical for both proofs).
/// Q128-family only: the ×2 emission is the digest-40 product; the t-8 challenger has no DS.
fn run_pair(case_name: &str, set: &Params, shift_arg: &str, seed: u64, sweep: bool) -> Out {
    assert_eq!((set.zk, set.salt, set.digest), (true, 2, 40), "the x2 emission runs on the Q128 hiding family");
    let mut set_a = set.clone();
    set_a.ds = 0;
    let mut set_b = set.clone();
    set_b.ds = 1;
    let base = case(case_name, 0);
    let shift = if shift_arg == "auto" { auto_shift(set, &base.log_heights) } else { shift_arg.parse().unwrap() };
    let c = case(case_name, shift);
    let zk = set.zk as usize;
    let degs: Vec<usize> = c.log_heights.iter().map(|l| l + zk).collect();
    let trefs: Vec<&_> = c.traces.iter().collect();

    // the VK side is DS-independent: one ProverData, one shape, one preprocessed commitment
    let setup_seed = setup_seed_for(case_name, seed);
    let setup_cfg = make_hcfg40::<2>(set, setup_seed.unwrap_or(seed));
    let pd = ProverData::from_airs_and_degrees(&setup_cfg, &c.airs, &degs).expect("setup");
    let inst = StarkInstance::new_multiple(&c.airs, &trefs, &c.pvs);
    let cfg_a = make_hcfg40::<2>(&set_a, seed);
    let cfg_b = make_hcfg40::<2>(&set_b, seed);

    let lookups: Vec<_> = pd.common.lookups.clone();
    let pre_order = pd.common.preprocessed.as_ref().map(|g| g.matrix_to_instance.clone());
    let pre_commitment = pd
        .common
        .preprocessed
        .as_ref()
        .map(|g| serde_json::to_value(&g.commitment).unwrap())
        .unwrap_or(Value::Null);
    let vk_shape = shape::derive(set, &c.airs, &c.log_heights, &lookups, pre_order.as_deref());

    // one proof through the full pipeline. A single closure, immutable captures only —
    // the E0499 rule (two closures over the same mutable) does not apply to this shape.
    let prove_one = |set_x: &Params, cfg: &HCfg40<2>, label: &str| -> (Value, bool, Vec<u8>) {
        let t0 = Instant::now();
        let proof = prove_batch(cfg, &inst, &pd).expect("prove_batch");
        let prove_ms = t0.elapsed().as_millis();
        let peak_rss_kb = s2::vmhwm_kb();
        verify_batch(cfg, &c.airs, &proof, &c.pvs, &pd.common).expect("Plonky3 rejected its own proof");
        let pj = serde_json::to_value(&proof).unwrap();
        let (bytes, sizes, sections) = encode(&pj, &vk_shape);

        // round trip: bytes -> Plonky3 proof -> verify_batch, recording the transcript
        tap_start();
        let t1 = Instant::now();
        let back = check_bytes!(cfg, &c.airs, &pd.common, &bytes, &vk_shape, &c.pvs);
        let verify_ms = t1.elapsed().as_millis();
        let transcript = tap_take();
        let mut ok = back.is_ok();
        if !ok {
            eprintln!("ROUND TRIP FAILED ({label}): {back:?}");
        }
        // decode(encode(p)) must reproduce Plonky3's own serde tree exactly (the lane codec)
        let same_tree = decode(&bytes, &vk_shape).map(|v| v == pj).unwrap_or(false);
        if !same_tree {
            eprintln!("decode(encode(proof)) differs from the Plonky3 serde tree ({label})");
            ok = false;
        }

        // tamper sweep on the wire bytes (the lane digest codec gets adversarially exercised:
        // a flipped byte inside a 40-B digest decodes to a DIFFERENT valid lane digest and must
        // still die in the pairing/commitment checks, never in the codec)
        let mut tamper_summary = Value::Null;
        let mut tampered = Vec::new();
        if sweep {
            quiet_panics();
            let cases = tamper_cases(&bytes, &sections);
            let mut unexpected = Vec::new();
            for t in &cases {
                let b = apply_tamper(&bytes, t);
                let r = check_bytes!(cfg, &c.airs, &pd.common, &b, &vk_shape, &c.pvs);
                if r.is_ok() {
                    unexpected.push(t["name"].clone());
                }
            }
            // wrong public values (first value + 1) — the statement is shared by the pair,
            // so this runs per proof, not per pair
            let mut pv_cases = 0;
            for i in 0..c.pvs.len() {
                if c.pvs[i].is_empty() {
                    continue;
                }
                let mut pv = c.pvs.clone();
                pv[i][0] += Val::ONE;
                pv_cases += 1;
                if check_bytes!(cfg, &c.airs, &pd.common, &bytes, &vk_shape, &pv).is_ok() {
                    unexpected.push(json!(format!("public value [{i}][0] + 1")));
                }
            }
            let _ = std::panic::take_hook();
            if !unexpected.is_empty() {
                ok = false;
                eprintln!("TAMPER ({label}): accepted {unexpected:?}");
            }
            tamper_summary = json!({"cases": cases.len() + pv_cases, "unexpected_accepts": unexpected});
            tampered = cases;
        }

        eprintln!(
            "{case_name} {label}: bytes={} prove={}ms verify={}ms round-trip={} same_tree={} sweep={}",
            bytes.len(),
            prove_ms,
            verify_ms,
            back.is_ok(),
            same_tree,
            tamper_summary
        );
        (
            json!({
                "ds": set_x.ds,
                "set": set_x,
                "proof_hex": hex(&bytes),
                "sizes": sizes,
                "sections": sections,
                "prove_ms": prove_ms,
                "peak_rss_kb_after_prove": peak_rss_kb,
                "rust_verify_ms": verify_ms,
                "rust_verify": if back.is_ok() { "accepted".to_string() } else { format!("REJECTED {back:?}") },
                "decode_encode_identity": same_tree,
                "transcript_hash_inputs": transcript.iter().map(|b| hex(b)).collect::<Vec<_>>(),
                "tamper_sweep": tamper_summary,
                "tampered": tampered,
            }),
            ok,
            bytes,
        )
    };

    let (pa, ok_a, bytes_a) = prove_one(&set_a, &cfg_a, "proof A (ds=0)");
    let (pb, ok_b, bytes_b) = prove_one(&set_b, &cfg_b, "proof B (ds=1)");

    // the pair oracles: byte divergence + the cross-challenger rejections
    let bytes_differ = bytes_a != bytes_b;
    if !bytes_differ {
        eprintln!("PAIR: the two proofs are byte-identical — the DS is not diverging the transcripts");
    }
    let cross_ab = check_bytes!(&cfg_b, &c.airs, &pd.common, &bytes_a, &vk_shape, &c.pvs);
    let cross_ba = check_bytes!(&cfg_a, &c.airs, &pd.common, &bytes_b, &vk_shape, &c.pvs);
    if cross_ab.is_ok() || cross_ba.is_ok() {
        eprintln!("PAIR: a proof verified under the wrong challenger");
    }
    let cross = |r: &Result<(), String>| match r {
        Ok(()) => "ACCEPTED (UNEXPECTED)".to_string(),
        Err(e) => format!("REJECTED {e}"),
    };

    // DAG export + row self-check — the witness is shared by both proofs, so this runs once
    let mut dags = Vec::new();
    let mut row_check = Vec::new();
    let mut dag_ok = true;
    for (i, air) in c.airs.iter().enumerate() {
        let d = dag::export(air, &lookups[i]);
        let t = &c.traces[i];
        let n = t.height();
        let pre = <TestAir as BaseAir<Val>>::preprocessed_trace(air);
        let periodic = <TestAir as BaseAir<Val>>::periodic_columns(air);
        let mut bad_rows = 0;
        let mut checked = 0;
        for r in 0..n {
            let row = |k: usize| t.row_slice(k % n).unwrap().to_vec();
            let prow = |k: usize| pre.as_ref().map(|p| p.row_slice(k % n).unwrap().to_vec()).unwrap_or_default();
            let per: Vec<Val> = periodic.iter().map(|col| col[r % col.len()]).collect();
            let sel = (
                if r == 0 { Val::ONE } else { Val::ZERO },
                if r == n - 1 { Val::ONE } else { Val::ZERO },
                if r == n - 1 { Val::ZERO } else { Val::ONE },
            );
            let vals = dag::eval_base_row(&d, &row(r), &row(r + 1), &prow(r), &prow(r + 1), &per, &c.pvs[i], sel);
            for v in vals.into_iter().flatten() {
                checked += 1;
                if v != Val::ZERO {
                    bad_rows += 1;
                }
            }
        }
        // and one deliberately broken trace cell must violate some base constraint
        let mut broken_hits = 0;
        if t.width() > 0 {
            let mut tv = t.values.clone();
            tv[t.width() + 0] += Val::ONE; // row 1, column 0
            let tb = p3_matrix::dense::RowMajorMatrix::new(tv, t.width());
            for r in 0..3.min(n) {
                let row = |k: usize| tb.row_slice(k % n).unwrap().to_vec();
                let prow = |k: usize| pre.as_ref().map(|p| p.row_slice(k % n).unwrap().to_vec()).unwrap_or_default();
                let per: Vec<Val> = periodic.iter().map(|col| col[r % col.len()]).collect();
                let sel = (
                    if r == 0 { Val::ONE } else { Val::ZERO },
                    if r == n - 1 { Val::ONE } else { Val::ZERO },
                    if r == n - 1 { Val::ZERO } else { Val::ONE },
                );
                let vals = dag::eval_base_row(&d, &row(r), &row(r + 1), &prow(r), &prow(r + 1), &per, &c.pvs[i], sel);
                broken_hits += vals.into_iter().flatten().filter(|v| *v != Val::ZERO).count();
            }
        }
        if bad_rows > 0 {
            eprintln!("DAG row check: instance {i}: {bad_rows} nonzero base constraint values on the valid trace");
            dag_ok = false;
        }
        // a lookup-only column (MulLookups' last column) is not covered by base constraints
        let lookup_only = matches!(air, TestAir::MulLookups(_));
        if broken_hits == 0 && !lookup_only {
            eprintln!("DAG row check: instance {i}: a broken cell violates no base constraint");
            dag_ok = false;
        }
        row_check.push(json!({"instance": i, "base_values_checked": checked, "nonzero_on_valid": bad_rows,
            "nonzero_after_breaking_row1_col0": broken_hits}));
        dags.push(d);
    }

    let ok = ok_a && ok_b && bytes_differ && cross_ab.is_err() && cross_ba.is_err() && dag_ok;
    let vector = json!({
        "format": wire::FORMAT,
        "kind": "pair",
        "plonky3_rev": PLONKY3_REV,
        "case": case_name,
        "airs": c.airs.iter().map(|a| a.label()).collect::<Vec<_>>(),
        "log_heights": c.log_heights,
        "shift": shift,
        "seed": seed,
        "setup_seed": setup_seed,
        "set": set,
        "ds": [0u64, 1u64],
        "shape": vk_shape,
        "public_values": pvs_json(&c.pvs),
        "preprocessed_commitment": pre_commitment,
        "dag": dags,
        "dag_row_check": row_check,
        "proofs": [pa, pb],
        "pair": {
            "bytes_differ": bytes_differ,
            "cross_a_under_ds1": cross(&cross_ab),
            "cross_b_under_ds0": cross(&cross_ba),
        },
        "rayon_threads": std::env::var("RAYON_NUM_THREADS").ok(),
    });
    eprintln!(
        "pair {case_name}: set={} shift={shift} bytes_differ={} cross_a_under_ds1={} cross_b_under_ds0={} -> {}",
        set.name,
        bytes_differ,
        cross_ab.is_err(),
        cross_ba.is_err(),
        if ok { "OK" } else { "FAIL" }
    );
    Out { vector, ok }
}

fn write_vector(path: &str, v: &Value) {
    std::fs::write(path, serde_json::to_string_pretty(v).unwrap()).unwrap();
}

fn cmd_prove(args: &[String]) {
    let set = get_set(&arg(args, "--set").expect("--set"));
    // debug (Q100 step 7): PQTAP=<file> records every TapH40 input of this prove
    let tapfile = std::env::var("PQTAP").ok();
    if tapfile.is_some() { tap_start(); }
    let o = run_case(
        &arg(args, "--case").expect("--case"),
        &set,
        &arg(args, "--shift").unwrap_or("0".into()),
        arg(args, "--seed").map(|s| s.parse().unwrap()).unwrap_or(1),
        args.iter().any(|a| a == "--sweep"),
    );
    if let Some(f) = tapfile {
        let tap = tap_take();
        let dump: Vec<String> = tap.iter().map(|b| b.iter().map(|x| format!("{x:02x}")).collect::<String>()).collect();
        std::fs::write(&f, serde_json::to_string_pretty(&dump).unwrap()).unwrap();
    }
    write_vector(&arg(args, "--out").expect("--out"), &o.vector);
    if !o.ok {
        std::process::exit(1);
    }
}

fn cmd_pair(args: &[String]) {
    let set = get_set(&arg(args, "--set").expect("--set"));
    let o = run_pair(
        &arg(args, "--case").expect("--case"),
        &set,
        &arg(args, "--shift").unwrap_or("0".into()),
        arg(args, "--seed").map(|s| s.parse().unwrap()).unwrap_or(7),
        args.iter().any(|a| a == "--sweep"),
    );
    write_vector(&arg(args, "--out").expect("--out"), &o.vector);
    if !o.ok {
        std::process::exit(1);
    }
}

fn cmd_accept(args: &[String]) {
    // `--set P3`: each test with Plonky3's own FRI shape and ZK setting (PT for the plain tests,
    // PTZ for the *_zk tests), at Plonky3's heights
    let set_name = arg(args, "--set").expect("--set");
    let faithful = set_name == "P3";
    let set = get_set(if faithful { "PT" } else { &set_name });
    let shift = arg(args, "--shift").unwrap_or("auto".into());
    let dir = arg(args, "--outdir").expect("--outdir");
    let sweep = args.iter().any(|a| a == "--sweep");
    std::fs::create_dir_all(&dir).unwrap();
    let mut rows = Vec::new();
    let mut all_ok = true;
    for name in CASES {
        let set = if faithful && case(name, 0).zk_in_plonky3 { get_set("PTZ") } else { set.clone() };
        let o = run_case(name, &set, &shift, 1, sweep);
        all_ok &= o.ok;
        // ZK: a second seed must give different proof bytes for the same witness
        let mut fresh = Value::Null;
        if set.zk {
            let o2 = run_case(name, &set, &shift, 2, false);
            let differ = o2.vector["proof_hex"] != o.vector["proof_hex"];
            all_ok &= o2.ok && differ;
            fresh = json!(differ);
        }
        let file = format!("{dir}/{name}-{}.json", set.name.replace('+', "_").replace('=', ""));
        write_vector(&file, &o.vector);
        rows.push(json!({"case": name, "file": file, "ok": o.ok, "bytes": o.vector["sizes"]["total"],
            "prove_ms": o.vector["prove_ms"], "rust_verify_ms": o.vector["rust_verify_ms"],
            "log_heights": o.vector["log_heights"], "log_arities": o.vector["shape"]["log_arities"],
            "tamper_sweep": o.vector["tamper_sweep"], "seed2_bytes_differ": fresh,
            "transcript_hash_inputs": o.vector["transcript_hash_inputs"].as_array().unwrap().len()}));
    }
    let summary = json!({"set": set_name, "all_ok": all_ok, "cases": rows});
    write_vector(&format!("{dir}/accept-{}.json", set_name.replace('+', "_").replace('=', "")), &summary);
    eprintln!("accept {set_name}: {}", if all_ok { "ALL OK" } else { "FAILURES" });
    if !all_ok {
        std::process::exit(1);
    }
}

/// The ×2 vector check: each proof under its own challenger (decode + verify + every tampered
/// case), the cross-challenger rejections, and the byte divergence. Returns (cases, bad).
fn check_pair(v: &Value, f: &str) -> (usize, usize) {
    quiet_panics();
    let set: Params = serde_json::from_value(v["set"].clone()).unwrap();
    assert_eq!((set.zk, set.salt, set.digest), (true, 2, 40), "pair vectors are the Q128 family");
    let shape: Shape = serde_json::from_value(v["shape"].clone()).unwrap();
    let shift = v["shift"].as_u64().unwrap() as usize;
    let seed = v["seed"].as_u64().unwrap();
    let setup_seed = v.get("setup_seed").and_then(|x| x.as_u64());
    let c = case(v["case"].as_str().unwrap(), shift);
    let zk = set.zk as usize;
    let degs: Vec<usize> = c.log_heights.iter().map(|l| l + zk).collect();
    let pvs = pvs_from_json(&v["public_values"]);
    let setup_cfg = make_hcfg40::<2>(&set, setup_seed.unwrap_or(seed));
    let pd = ProverData::from_airs_and_degrees(&setup_cfg, &c.airs, &degs).expect("setup");
    let pre_order = pd.common.preprocessed.as_ref().map(|g| g.matrix_to_instance.clone());
    let derived = shape::derive(&set, &c.airs, &c.log_heights, &pd.common.lookups, pre_order.as_deref());
    let pc = pd
        .common
        .preprocessed
        .as_ref()
        .map(|g| serde_json::to_value(&g.commitment).unwrap())
        .unwrap_or(Value::Null);
    let (mut n, mut bad) = (0, 0);
    if derived != shape || pc != v["preprocessed_commitment"] {
        println!("FAIL {f}: verifying key differs from the vector's shape/preprocessed commitment");
        return (0, 1);
    }
    let proofs = v["proofs"].as_array().unwrap();
    assert_eq!(proofs.len(), 2, "a pair vector carries exactly two proofs");
    let mut cfgs = Vec::new();
    let mut bytess = Vec::new();
    for p in proofs {
        let s: Params = serde_json::from_value(p["set"].clone()).unwrap();
        cfgs.push(make_hcfg40::<2>(&s, seed));
        bytess.push(unhex(p["proof_hex"].as_str().unwrap()));
    }
    for (i, p) in proofs.iter().enumerate() {
        // valid under its own challenger
        let r = check_bytes!(&cfgs[i], &c.airs, &pd.common, &bytess[i], &shape, &pvs);
        n += 1;
        if r.is_err() {
            bad += 1;
            println!("FAIL {f} pair proof {i} (ds={}): rejected under its own DS", proofs[i]["ds"]);
        }
        for t in p["tampered"].as_array().into_iter().flatten() {
            let expect = t.get("expect").and_then(|e| e.as_bool()).unwrap_or(false);
            let tp = t.get("public_values").map(pvs_canonical).unwrap_or_else(|| Ok(pvs.clone()));
            let b = apply_tamper(&bytess[i], t);
            let r = match &tp {
                Ok(pp) => check_bytes!(&cfgs[i], &c.airs, &pd.common, &b, &shape, pp),
                Err(e) => Err(e.clone()),
            };
            n += 1;
            let ok = r.is_ok() == expect;
            if !ok {
                bad += 1;
            }
            if !ok || expect {
                println!("{} {f} pair proof {i} {}: {}", if ok { "ok  " } else { "FAIL" }, t["name"], if r.is_ok() { "ACCEPT" } else { "REJECT" });
            }
        }
    }
    // the pair oracles: each proof must reject under the OTHER's challenger
    let crosses = [
        check_bytes!(&cfgs[1], &c.airs, &pd.common, &bytess[0], &shape, &pvs),
        check_bytes!(&cfgs[0], &c.airs, &pd.common, &bytess[1], &shape, &pvs),
    ];
    for (i, r) in crosses.iter().enumerate() {
        n += 1;
        if r.is_ok() {
            bad += 1;
            println!("FAIL {f} pair cross {i}: a proof verified under the wrong DS");
        }
    }
    n += 1;
    if bytess[0] == bytess[1] {
        bad += 1;
        println!("FAIL {f} pair: the two proofs are byte-identical");
    }
    (n, bad)
}

/// check FILE...: rebuild the verifying key from the vector's case/set/shift/seed, require the same
/// shape and preprocessed commitment, decode proof_hex (+ every tampered case), run verify_batch.
/// A `"kind": "pair"` vector runs the ×2 check (both proofs + the cross-challenger rejections).
fn cmd_check(args: &[String]) {
    quiet_panics();
    // --verdicts OUT.json: write every case's verdict (S3 JS/Rust agreement suite)
    let verdicts_out = arg(args, "--verdicts");
    let files: Vec<String> = args
        .iter()
        .enumerate()
        .filter(|(i, a)| !a.starts_with("--") && !(*i > 0 && args[i - 1] == "--verdicts"))
        .map(|(_, a)| a.clone())
        .collect();
    let mut verdicts: Vec<Value> = Vec::new();
    let mut bad = 0;
    let mut n = 0;
    for f in &files {
        let v: Value = serde_json::from_str(&std::fs::read_to_string(f).unwrap()).unwrap();
        if v.get("kind").and_then(|k| k.as_str()) == Some("pair") {
            let (pn, pbad) = check_pair(&v, f);
            n += pn;
            bad += pbad;
            continue;
        }
        let set: Params = serde_json::from_value(v["set"].clone()).unwrap();
        let shape: Shape = serde_json::from_value(v["shape"].clone()).unwrap();
        let shift = v["shift"].as_u64().unwrap() as usize;
        let seed = v["seed"].as_u64().unwrap();
        let c = case(v["case"].as_str().unwrap(), shift);
        let zk = set.zk as usize;
        let degs: Vec<usize> = c.log_heights.iter().map(|l| l + zk).collect();
        let pvs = pvs_from_json(&v["public_values"]);
        let valid = unhex(v["proof_hex"].as_str().unwrap());
        let setup_seed = v.get("setup_seed").and_then(|x| x.as_u64());
        with_cfg!(&set, seed, setup_seed.unwrap_or(seed), |config, setup_cfg| {
            let pd = ProverData::from_airs_and_degrees(if setup_seed.is_some() { &setup_cfg } else { &config }, &c.airs, &degs)
                .expect("setup");
            let pre_order = pd.common.preprocessed.as_ref().map(|g| g.matrix_to_instance.clone());
            let s2 = shape::derive(&set, &c.airs, &c.log_heights, &pd.common.lookups, pre_order.as_deref());
            let pc = pd.common.preprocessed.as_ref().map(|g| serde_json::to_value(&g.commitment).unwrap()).unwrap_or(Value::Null);
            let vk_ok = s2 == shape && pc == v["preprocessed_commitment"];
            if !vk_ok {
                println!("FAIL {f}: verifying key differs from the vector's shape/preprocessed commitment");
                bad += 1;
            }
            // s3_valid_expect = false: the stored proof is checked under a deliberately different VK (S3 VK variants)
            let valid_expect = v.get("s3_valid_expect").and_then(|e| e.as_bool()).unwrap_or(true);
            let mut cases = if vk_ok { vec![("valid".to_string(), valid.clone(), valid_expect, Ok(pvs.clone()))] } else { vec![] };
            for t in v["tampered"].as_array().into_iter().flatten().filter(|_| vk_ok) {
                // a case may carry its own public values (S3 statement cases) and an expected verdict
                let tp = t.get("public_values").map(pvs_canonical).unwrap_or_else(|| Ok(pvs.clone()));
                let expect = t.get("expect").and_then(|e| e.as_bool()).unwrap_or(false);
                cases.push((t["name"].as_str().unwrap().to_string(), apply_tamper(&valid, t), expect, tp));
            }
            for (name, b, expect, tp) in cases {
                let r = match &tp {
                    Ok(p) => check_bytes!(&config, &c.airs, &pd.common, &b, &shape, p),
                    Err(e) => Err(e.clone()),
                };
                if verdicts_out.is_some() {
                    verdicts.push(json!({"file": f, "name": name, "accept": r.is_ok(),
                        "why": r.as_ref().err().cloned().unwrap_or_default()}));
                }
                n += 1;
                let ok = r.is_ok() == expect;
                if !ok {
                    bad += 1;
                }
                if !ok || expect {
                    println!("{} {f} {name}: {}", if ok { "ok  " } else { "FAIL" }, if r.is_ok() { "ACCEPT" } else { "REJECT" });
                }
            }
        });
    }
    if let Some(out) = verdicts_out {
        std::fs::write(&out, serde_json::to_string(&verdicts).unwrap()).unwrap();
    }
    eprintln!("rust check: {n} cases, {bad} unexpected");
    if bad > 0 {
        std::process::exit(1);
    }
}


/// Q100 step-7 oracle: evaluate the exported DAG at the OOD in exact Rust arithmetic — the JS
/// model's airCheckN mirrored term-for-term (the periodic DFT+Horner, the selector forms, the
/// up-scaling, the Horner fold, the zpConst/kc quotient side, the EF-basis chunk recomb).
/// No transcript machinery: zeta/alpha arrive as CLI lanes (the tap-verified values); the OOD
/// comes from the in-process decode (serde keeps u64s exact — a JS JSON.parse of the dump would
/// f64-round them). --dump prints every node value + the periodic/selector lanes.
/// Usage: dag-ood --vector V.json [--proof N] --zeta c0,c1,c2 --alpha c0,c1,c2 [--dump]
fn cmd_dag_ood(args: &[String]) {
    // debug command: panics are NOT silenced (unlike the release commands)
    let (mut file, mut zeta_s, mut alpha_s) = (String::new(), String::new(), String::new());
    let (mut proof_idx, mut dump, mut p3, mut verify) = (0usize, false, false, false);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--vector" => file = it.next().unwrap().to_string(),
            "--proof" => proof_idx = it.next().unwrap().parse().unwrap(),
            "--zeta" => zeta_s = it.next().unwrap().to_string(),
            "--alpha" => alpha_s = it.next().unwrap().to_string(),
            "--dump" => dump = true,
            "--p3" => p3 = true,
            "--verify" => verify = true,
            _ => panic!("unknown arg {a}"),
        }
    }
    let v: Value = serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
    let shape: Shape = serde_json::from_value(v["shape"].clone()).unwrap();
    let hex = if v.get("kind").and_then(|k| k.as_str()) == Some("pair") {
        v["proofs"][proof_idx]["proof_hex"].as_str().unwrap().to_string()
    } else {
        v["proof_hex"].as_str().unwrap().to_string()
    };
    let bytes = unhex(&hex);
    let tree = decode(&bytes, &shape).expect("decode");

    // the interleaved claim-order OOD buffer: [reals, randoms] per claim (round/matrix/point)
    let bov = &tree["opened_values"]["instances"][0]["base_opened_values"];
    let rand_ov = &tree["opening_proof"][0]; // zk: [rounds][matrices][points][rc]
    let efv = |e: &Value| -> EF {
        <EF as BasedVectorSpace<Val>>::from_basis_coefficients_fn(|i| Val::from_u64(e["value"][i].as_u64().unwrap()))
    };
    let mut ood: Vec<EF> = Vec::new();
    let (mut ov_tl, mut ov_tn) = (0usize, 0usize);
    let mut ov_ch: Vec<usize> = Vec::new();
    for (ri, rs) in shape.rounds.iter().enumerate() {
        for (mi, ms) in rs.matrices.iter().enumerate() {
            for p in 0..ms.points {
                let v0 = ood.len();
                match rs.name.as_str() {
                    "random" => for e in bov["random"].as_array().unwrap() { ood.push(efv(e)); },
                    "trace" => {
                        for e in bov[if p == 0 { "trace_local" } else { "trace_next" }].as_array().unwrap() { ood.push(efv(e)); }
                        if p == 0 { ov_tl = v0; } else { ov_tn = v0; }
                    }
                    "quotient" => {
                        for e in bov["quotient_chunks"][mi].as_array().unwrap() { ood.push(efv(e)); }
                        ov_ch.push(v0);
                    }
                    _ => panic!("unexpected PCS round {}", rs.name),
                }
                for e in rand_ov[ri][mi][p].as_array().unwrap() { ood.push(efv(e)); }
            }
        }
    }
    let lane3 = |s: &str| -> [u64; 3] {
        let q: Vec<u64> = s.split(',').map(|x| x.trim().parse().unwrap()).collect();
        [q[0], q[1], q[2]]
    };
    let lz = lane3(&zeta_s);
    let la = lane3(&alpha_s);
    let efl = |l: [u64; 3]| -> EF { <EF as BasedVectorSpace<Val>>::from_basis_coefficients_fn(|i| Val::from_u64(l[i])) };
    let zeta = efl(lz);
    let alpha = efl(la);

    // field constants (the JS modeln's vk derivation)
    let is = &shape.instances[0];
    let log_n = is.log_n;
    let n = 1u64 << log_n;
    let num_c = is.num_chunks;
    let log_c = num_c.trailing_zeros() as usize;
    let log_qd = is.degree_bits + log_c - shape.zk as usize;
    let chunk_log = log_qd - log_c;
    assert_eq!(chunk_log, log_n, "chunk size differs from n");
    const PM1: u64 = 0xFFFF_FFFF_0000_0000; // the Goldilocks order minus one
    let g2 = |l: usize| -> Val {
        let (mut r, mut b, mut e) = (Val::from_u64(1), Val::from_u64(7), PM1 >> l);
        while e > 0 { if e & 1 == 1 { r = r * b; } b = b * b; e >>= 1; }
        r
    };
    let powv = |b: Val, e: u64| -> Val {
        let (mut r, mut b, mut e) = (Val::from_u64(1), b, e);
        while e > 0 { if e & 1 == 1 { r = r * b; } b = b * b; e >>= 1; }
        r
    };
    let powe = |b: EF, e: u64| -> EF {
        let (mut r, mut b, mut e) = (EF::from_u64(1), b, e);
        while e > 0 { if e & 1 == 1 { r = r * b; } b = b * b; e >>= 1; }
        r
    };
    let g_q = g2(log_qd);
    let shifts: Vec<Val> = (0..num_c).map(|k| Val::from_u64(7) * powv(g_q, k as u64)).collect();
    let kc: Vec<Val> = shifts.iter().map(|s| powv(*s, 1u64 << chunk_log).inverse()).collect();
    let zp_const: Vec<Val> = (0..num_c).map(|k| {
        let mut a = Val::from_u64(1);
        for j in 0..num_c { if j != k { a = a * (powv(shifts[k], 1u64 << chunk_log) * kc[j] - Val::from_u64(1)).inverse(); } }
        a
    }).collect();

    // periodic columns: the DFT conversion + the zeta^(2^(logN-lm)) Horner (the JS per[])
    let dag = &v["dag"][0]; // the vector carries one exported DAG per instance
    let per: Vec<EF> = dag["periodic_columns"].as_array().unwrap().iter().map(|col| {
        let cols: Vec<u64> = col.as_array().unwrap().iter().map(|x| x.as_str().unwrap().parse().unwrap()).collect();
        let m = cols.len();
        let lm = m.trailing_zeros() as usize;
        let wi = g2(lm).inverse();
        let mi = Val::from_u64(m as u64).inverse();
        let coefs: Vec<Val> = (0..m).map(|k| {
            let mut a = Val::from_u64(0);
            for j in 0..m { a = a + Val::from_u64(cols[j]) * powv(wi, (j * k) as u64); }
            a * mi
        }).collect();
        let y = powe(zeta, 1u64 << (log_n - lm));
        let mut acc = EF::from_u64(0);
        for k in (0..m).rev() { acc = acc * y + EF::from_u64(coefs[k].as_canonical_u64()); }
        acc
    }).collect();

    // publics
    let mut pis: Vec<u64> = Vec::new();
    for x in v["public_values"].as_array().unwrap() {
        if let Some(a) = x.as_array() { for s in a { pis.push(s.as_str().unwrap().parse().unwrap()); } }
        else { pis.push(x.as_str().unwrap().parse().unwrap()); }
    }

    // selectors + the DAG eval (the multiplied-through convention, up-scaling by Dd)
    let z_n = powe(zeta, n);
    let zh = z_n - EF::from_u64(1);
    let d1 = zeta - EF::from_u64(1);
    let d2 = zeta - EF::from_u64(g2(log_n).inverse().as_canonical_u64()); // the last-row point is g^(n-1) = inv(g)
    let dd = d1 * d2;
    let nodes = dag["nodes"].as_array().unwrap();
    let mut scale = vec![0usize; nodes.len()];
    let mut val = vec![EF::from_u64(0); nodes.len()];
    let ui = |nd: &Value, k: &str| nd[k].as_u64().unwrap() as usize;
    for (k, nd) in nodes.iter().enumerate() {
        let op = nd["op"].as_str().unwrap();
        let x = match op {
            "main" => ood[(if ui(nd, "row") == 0 { ov_tl } else { ov_tn }) + ui(nd, "col")],
            "periodic" => per[ui(nd, "col")],
            "public" => EF::from_u64(pis[ui(nd, "col")]),
            "const" => EF::from_u64(nd["v"].as_str().unwrap().parse::<u64>().unwrap()),
            "is_first_row" => { scale[k] = 1; zh * d2 }
            "is_last_row" => { scale[k] = 1; zh * d1 }
            "is_transition" => { scale[k] = 1; dd * d2 }
            "add" => {
                let (a, b) = (ui(nd, "a"), ui(nd, "b"));
                scale[k] = scale[a].max(scale[b]);
                let mut x = val[a]; for _ in 0..(scale[k] - scale[a]) { x = x * dd; }
                let mut y = val[b]; for _ in 0..(scale[k] - scale[b]) { y = y * dd; }
                x + y
            }
            "sub" => {
                let (a, b) = (ui(nd, "a"), ui(nd, "b"));
                scale[k] = scale[a].max(scale[b]);
                let mut x = val[a]; for _ in 0..(scale[k] - scale[a]) { x = x * dd; }
                let mut y = val[b]; for _ in 0..(scale[k] - scale[b]) { y = y * dd; }
                x - y
            }
            "mul" => { let (a, b) = (ui(nd, "a"), ui(nd, "b")); scale[k] = scale[a] + scale[b]; val[a] * val[b] }
            "neg" => { let a = ui(nd, "a"); scale[k] = scale[a]; -val[a] }
            _ => panic!("DAG op {op} at node {k}"),
        };
        val[k] = x;
    }
    let constraints = dag["constraints"].as_array().unwrap();
    let max_scale = constraints.iter().map(|c| scale[c["node"].as_u64().unwrap() as usize]).max().unwrap();
    let up = |x: EF, k: usize| -> EF { let mut y = x; for _ in 0..k { y = y * dd; } y };
    let mut lhs = EF::from_u64(0);
    for c in constraints {
        let cn = c["node"].as_u64().unwrap() as usize;
        lhs = lhs * alpha + up(val[cn], max_scale - scale[cn]);
    }
    // the quotient side: zpConst/kc + the EF-basis chunk recomb
    let x_gen = <EF as BasedVectorSpace<Val>>::from_basis_coefficients_fn(|i| if i == 1 { Val::from_u64(1) } else { Val::from_u64(0) });
    let x2 = x_gen * x_gen;
    let mut q = EF::from_u64(0);
    for k in 0..num_c {
        let mut zp = EF::from_u64(zp_const[k].as_canonical_u64());
        for j in 0..num_c { if j != k { zp = zp * (z_n * EF::from_u64(kc[j].as_canonical_u64()) - EF::from_u64(1)); } }
        let rc = ood[ov_ch[k]] + ood[ov_ch[k] + 1] * x_gen + ood[ov_ch[k] + 2] * x2;
        q = q + zp * rc;
    }
    let rhs = up(q * zh, max_scale);
    let lanes = |e: &EF| -> String {
        <EF as BasedVectorSpace<Val>>::as_basis_coefficients_slice(e).iter().map(|x| x.as_canonical_u64().to_string()).collect::<Vec<_>>().join(",")
    };
    if dump {
        for (k, nd) in nodes.iter().enumerate() {
            println!("node {k} {} s{} {}", nd["op"].as_str().unwrap(), scale[k], lanes(&val[k]));
        }
        println!("per: {:?}", per.iter().map(lanes).collect::<Vec<_>>());
        println!("sel zh/dd: {}/{}", lanes(&zh), lanes(&dd));
        for k in 0..num_c { println!("chunk {k}: {} zp: {}", lanes(&ood[ov_ch[k]]), zp_const[k].as_canonical_u64()); }
    }
    println!("ood values: {} (ov tl {ov_tl} tn {ov_tn} ch {ov_ch:?})", ood.len());
    println!("RUST dag-ood LHS: {}", lanes(&lhs));
    println!("RUST dag-ood RHS: {}", lanes(&rhs));
    println!("RUST dag-ood MATCH: {}", lhs == rhs);
    if p3 {
        // the REAL AIR through p3's own VerifierConstraintFolder: the t-9/Q100 statement's
        // eval with the decoded claims + the tap-verified challenges, in p3's convention
        // (the raw selectors, no Dd multiplication; acc == q*zh iff the identity holds).
        let c = case(v["case"].as_str().unwrap(), v["shift"].as_u64().unwrap_or(0) as usize);
        let air = &c.airs[0];
        let log_nc = c.log_heights[0];
        let dom = TwoAdicMultiplicativeCoset::<Val>::new(Val::ONE, log_nc).unwrap();
        let sels = dom.selectors_at_point(zeta);
        let per_air: Vec<EF> = <TestAir as BaseAir<Val>>::periodic_columns(air).iter()
            .map(|col| dom.evaluate_periodic_column_at(col, zeta)).collect();
        let tl: Vec<EF> = (0..is.width).map(|i| ood[ov_tl + i]).collect();
        let tn: Vec<EF> = (0..is.width).map(|i| ood[ov_tn + i]).collect();
        let main = VerticalPair::new(RowMajorMatrixView::new_row(&tl), RowMajorMatrixView::new_row(&tn));
        let pre = VerticalPair::new(RowMajorMatrixView::<EF>::new_row(&[]), RowMajorMatrixView::<EF>::new_row(&[]));
        let pw = RowWindow::from_two_rows(pre.top.values, pre.bottom.values);
        let inner = VerifierConstraintFolder::<Cfg> {
            main, preprocessed: pre, preprocessed_window: pw,
            periodic_values: &per_air, public_values: &c.pvs[0],
            is_first_row: sels.is_first_row, is_last_row: sels.is_last_row, is_transition: sels.is_transition,
            alpha, accumulator: EF::ZERO,
        };
        let mut folder = VerifierConstraintFolderWithLookups::<Cfg> {
            inner,
            permutation: VerticalPair::new(RowMajorMatrixView::<EF>::new_row(&[]), RowMajorMatrixView::<EF>::new_row(&[])),
            permutation_challenges: &[], permutation_values: &[],
        };
        air.eval(&mut folder);
        let p3_acc = folder.inner.accumulator;
        let inv_dd = dd.inverse();
        let mut scaled = lhs; for _ in 0..max_scale { scaled = scaled * inv_dd; }
        println!("P3 real-AIR acc: {}", lanes(&p3_acc));
        println!("q*zh (the expected acc): {}", lanes(&(q * zh)));
        println!("P3 identity (acc == q*zh): {}", p3_acc == q * zh);
        println!("DAG lhs*inv(Dd)^maxScale: {}", lanes(&scaled));
        println!("scaled lhs == p3 acc: {}", scaled == p3_acc);
        println!("per dag == per air: {}", per == per_air);
        let pis_case: Vec<u64> = c.pvs[0].iter().map(|x| x.as_canonical_u64()).collect();
        println!("pvs case == pvs vector: {}", pis_case == pis);
        // p3's own quotient recombination: the verifier's exact chunk-domain construction
        // (natural -> disjoint -> split -> zk-double), the prefix/suffix zps, per chunk.
        let set: Params = serde_json::from_value(v["set"].clone()).unwrap();
        let seed_v = v["seed"].as_u64().unwrap_or(0);
        let (p3q, per_chunk) = with_cfg!(&set, seed_v, |config| {
            // the recombination uses the PRE-randomization disjoint chunk cosets (the verifier
            // returns `quotient_domains` = split_domains(n_chunks), NOT the zk-doubled openings)
            let ext_dom = nat_dom(&config, 1usize << is.degree_bits);
            let qdom = ext_dom.try_create_disjoint_domain(1usize << (is.degree_bits + log_c - shape.zk as usize)).unwrap();
            let zdoms: Vec<_> = qdom.split_domains(num_c);
            let vanish: Vec<EF> = zdoms.iter().map(|d| d.vanishing_poly_at_point(zeta)).collect();
            let mut prefix = EF::ONE;
            let mut zps: Vec<EF> = vanish.iter().map(|&z| { let b = prefix; prefix = prefix * z; b }).collect();
            let mut suffix = EF::ONE;
            for (zp, &z) in zps.iter_mut().zip(&vanish).rev() { *zp = *zp * suffix; suffix = suffix * z; }
            for (k, zp) in zps.iter_mut().enumerate() {
                let mut den = Val::ONE;
                for (j, d) in zdoms.iter().enumerate() { if j != k { den = den * d.vanishing_poly_at_point(zdoms[k].first_point()); } }
                *zp = *zp * EF::from_u64(den.inverse().as_canonical_u64());
            }
            let mut tot = EF::ZERO;
            let mut per_chunk = Vec::new();
            for k in 0..num_c {
                let rc = ood[ov_ch[k]] + ood[ov_ch[k] + 1] * x_gen + ood[ov_ch[k] + 2] * x2;
                tot = tot + zps[k] * rc;
                let mut zpm = EF::from_u64(zp_const[k].as_canonical_u64());
                for j in 0..num_c { if j != k { zpm = zpm * (z_n * EF::from_u64(kc[j].as_canonical_u64()) - EF::from_u64(1)); } }
                per_chunk.push((zps[k] * rc, zpm * rc));
            }
            (tot, per_chunk)
        });
        println!("P3 chunk-domain quotient: {}", lanes(&p3q));
        println!("my q (model recombination): {}", lanes(&q));
        println!("p3 quotient == my q: {}", p3q == q);
        for k in 0..num_c {
            println!("chunk {k}: p3 {} | mine {}", lanes(&per_chunk[k].0), lanes(&per_chunk[k].1));
        }
    }
    if verify {
        // THE REAL THING: Plonky3's own verify_batch on the decoded proof, with the sample tap
        // armed — the logged popped bytes give the REAL alpha/zeta (and every later challenge).
        let c2 = case(v["case"].as_str().unwrap(), v["shift"].as_u64().unwrap_or(0) as usize);
        let set: Params = serde_json::from_value(v["set"].clone()).unwrap();
        let seed_v = v["seed"].as_u64().unwrap_or(0);
        let zk = set.zk as usize;
        let degs: Vec<usize> = c2.log_heights.iter().map(|l| l + zk).collect();
        with_cfg!(&set, seed_v, |config| {
            let pd = ProverData::from_airs_and_degrees(&config, &c2.airs, &degs).expect("setup");
            let proof: BatchProof<_> = serde_json::from_value(tree.clone()).expect("serde");
            STAP.with(|t| *t.borrow_mut() = Some(Vec::new()));
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                verify_batch(&config, &c2.airs, &proof, &c2.pvs, &pd.common)
            }));
            let samples = STAP.with(|t| t.borrow_mut().take()).unwrap_or_default();
            let ok = matches!(&r, Ok(Ok(())));
            println!("REAL verify_batch on the decoded proof: {}", ok);
            if let Ok(Err(e)) = &r { println!("  err: {e:?}"); }
            println!("popped bytes: {}", samples.len());
            for (i, w) in samples.chunks(8).enumerate() {
                if w.len() == 8 {
                    let mut u = [0u8; 8];
                    u.copy_from_slice(w);
                    println!("  sample u64[{}] = {} (pop order)", i, u64::from_le_bytes(u));
                }
            }
        });
    }
    if lhs != rhs { std::process::exit(1); }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("prove") => cmd_prove(&args[2..]),
        Some("pair") => cmd_pair(&args[2..]),
        Some("accept") => cmd_accept(&args[2..]),
        Some("check") => cmd_check(&args[2..]),
        Some("decode-dump") => {
            // debug (Q100 step 7): decode one vector's proof and dump the JSON tree
            let f = arg(&args[2..], "--vector").expect("--vector");
            let v: Value = serde_json::from_str(&std::fs::read_to_string(f).unwrap()).unwrap();
            let set: Params = serde_json::from_value(v["set"].clone()).unwrap();
            let shape: Shape = serde_json::from_value(v["shape"].clone()).unwrap();
            let bytes = unhex(v["proof_hex"].as_str().unwrap());
            match decode(&bytes, &shape) {
                Ok(tree) => { std::fs::write("/tmp/decoded-proof.json", serde_json::to_string_pretty(&tree).unwrap()).unwrap(); println!("decoded OK -> /tmp/decoded-proof.json"); }
                Err(e) => { println!("decode: {e}"); std::process::exit(1); }
            }
        }
        Some("dag-ood") => cmd_dag_ood(&args[2..]),
        Some("s2") => match args.get(2).map(String::as_str) {
            Some("selftest") => s2::cmd_selftest(&args[3..]),
            Some("mutate") => s2::cmd_mutate(&args[3..]),
            Some("forced") => s2::cmd_forced(&args[3..]),
            Some("pvs") => s2::cmd_pvs(&args[3..]),
            Some("qcfg") => s2::cmd_qcfg(&args[3..]),
            Some("batch") => s2::cmd_batch(&args[3..]),
            Some("witness") => s2::cmd_witness(&args[3..]),
            Some("witness5") => s2::cmd_witness5(&args[3..]),
            Some("m1ncheck") => s2::cmd_m1ncheck(&args[3..]),
            Some("m1nmutate") => s2::cmd_m1nmutate(&args[3..]),
            _ => {
                eprintln!("usage: s2 selftest|mutate|forced|pvs|batch|witness|witness5 (see src/s2.rs)");
                std::process::exit(2);
            }
        },
        Some("sets") => {
            for s in all_sets() {
                println!("{}", serde_json::to_string(&s).unwrap());
            }
        }
        _ => {
            eprintln!("usage: prove|accept|check|sets (see src/main.rs)");
            std::process::exit(2);
        }
    }
}
