# q100-prover — the working state of the Q100 prover tranche

The mirrored source of the PQAI Q100 build as it stands in the bench tree
(`apecsdev:~/zkb/groth16_cashscript/research/pq-pool/prover/`, Plonky3 pinned at rev
`0d803737`). The blueprint is `../PQAI-Q100-BUILD-SPEC.md`; the verdict motivating it is
`../PQAI-SOUNDNESS-AND-EXTRACTABILITY.md` §4.3.

## State at this commit (build-spec steps 1–4 DONE: the permutation, the hash family, THE M1 AIR, and the Q128 configuration)

- **`stmt.rs`**: the width-12 machinery is IN and PINNED —
  `perm12` (RC_12 + the M4 three-block M_E + diag12+J M_I, hand-lifted from
  `p3_goldilocks`), `trunc5`, the 12-state padding cats, the Q100 hash family
  (`compress5` / `nf_of` / `leaf_of`), and the Q100 witness layer
  (`Witness5` / `witness5` / `native5` / `public_values5` → ROOT[5]‖NF[5]‖CTX[4] = 14).
  **The oracle: `poseidon2_12_selftest` — 10,002/10,002 agreement with
  `p3_goldilocks::default_goldilocks_poseidon2_12()`** (the all-zero and all-(p−1)
  states plus 10,000 seeded randoms), wired into `s2 selftest` and passing, with the
  entire existing t-8 suite still green (M1/M2 traces, the bus checks, the negative
  control).
- **`stmt.rs` — THE M1 AIR (step 3, the heart): `M1Q100Air` at width 25** (s[12] ‖ u[12] ‖ z;
  15 periodic columns rc0..rc11+F+Pt+C; 14 public values ROOT[5]‖NF[5]‖CTX[4]; rows unchanged at
  1,024) with `m1_trace5`/`slot_rows5`/`periodic_columns5`/`swap5` — the 5-element-digest tree
  walk in-circuit. **76 constraints/row** (A12 sbox, B12 u-gating, C12 rounds, D12 swap — the b
  lane at u[5] read by E/F2 only, D reads the 5 sibling lanes exactly, plus the two pad lanes
  forced to 0 — E, F0/F1/F2 z-flags, G IV + G2 first-row padding (NEW: the 12-word NF preimage's
  4 zero lanes are part of the canonical nullifier), H5 NF-binding, I5 ROOT-binding, J6).
  **PROVEN AT EVERY LEVEL THE BENCH OFFERS**: (1) selftest — trace NF/ROOT == native5 on all
  three leaves, check_all_constraints 0 violations at 76 constraints/row; (2) `mutate` — the
  exhaustive single-cell scan **25,600/25,600 caught**; (3) `forced` — the honest statement
  **proof produced + verify_batch ACCEPTED end-to-end through the real Plonky3 pipeline**, and
  all 9 targeted mutations (sbox/state/sibling/bit=2/z/IV/claimed-NF/foreign-ROOT/other-nk)
  REJECTED; (4) `pvs` — **19/19 wrong public-value cases rejected** (every ROOT/NF/CTX cell +1,
  foreign ROOT/NF/CTX, lane reversals, swaps). The t-8 suite is fully intact alongside.
- **`cfg.rs` — the Q128 configuration (step 4) — IN AND GATED**: `H40` (the 320-bit
  composite `SHA256(0x00‖x)[0..20]‖SHA256(0x01‖x)[0..20]`), `TapH40` (the same + the
  transcript-log tap the R engine replays), the **`[u64; 5]` lane digest representation** —
  THE STEP-4 DISCOVERY: plain serde implements arrays only to length 32 (measured on the
  lockfile's own serde 1.0.229), and the pinned p3's `Mmcs` trait requires
  `Digest: Serialize + Deserialize`, so the 40-B composite digest is carried as FIVE u64
  LANES — the same 40 bytes in the serde-representable form, with every hashed preimage
  byte-identical to the spec (`LeafH40` = the row's `RawDataSerializable::into_byte_stream`
  -> H40 -> lanes; `NodeH40` = the 80-B left‖right -> H40 -> lanes; the salt stays 2 field
  elements per leaf, exactly the t-8 semantics). `Challenger40` = TapH40 with the **DS field**
  seeding the HashChallenger's initial buffer (8-byte LE, observed before the shape bindings,
  the commitments, and the 14 public values). The `Q128` set (the Z128 geometry, digest 40,
  `ds` overridable: `Q128+ds=1`) + `make_cfg40`/`make_hcfg40` + the `with_cfg!` digest
  dispatch — the type system is itself an oracle: a Q128 proof cannot even be type-checked
  against a Z128 verifier. **`s2 qcfg` — THE STEP-4 GATE — ALL AS EXPECTED**: control ds=0
  prove+verify ACCEPTED (~99.6 s), control ds=1 ACCEPTED (~84.7 s), the tap oracle (the
  first transcript absorb = 352 B beginning with the 8-LE DS bytes; 15 buffers / 19,640 B
  total — the R-engine replay surface), the DS cross-checks BOTH directions (a ds=0 proof
  REJECTED by the ds=1 verifier and vice versa — the ×2 repetition's transcript divergence),
  and 4 mutation spot-checks under Q128 REJECTED (sbox, state, claimed NF+1, foreign ROOT).
  Honest cost note: the lane hashers run the trait-default single-lane path (p3_sha256's
  batching is not inherited) — Q128 proves ~85–100 s on the VM vs the Z128 class; an
  optimization tranche only if the wallet path needs it. **The t-8 regression battery is
  fully green after the surgery** (selftest ALL PASS, mutate ALL CAUGHT, forced ALL
  REJECTED with controls accepted, pvs ALL AS EXPECTED).
- The wire/vectors tranche (step 5+) inherits the lane representation: digests serialize as
  5 u64 lanes, not 40-B byte strings — the wire format and the R engine parse lanes.
- Build: `cargo build --release` green on the VM. The s2.rs harness extensions: the Q100
  blocks in cmd_selftest/cmd_mutate/cmd_forced/cmd_pvs (the forced block sits before the
  `run` closure — two closures cannot both capture all/rows; an intermediate file-corruption
  incident from a bad cut was recovered by collapsing the byte-identical duplicated segment,
  asserted before writing).

## Next, in order (the build-spec §4 table)

3. The M1 trace + AIR at width 25 / periodic 15 / 14 public values (the heart — its own
   session; the witness-vs-trace oracle is the same `native`-equality + `full_check`
   pattern the t-8 selftest uses).
4. cfg.rs: the Q100 set + the H40 composites + TapH40 + the DS field.
5. The ×2 emission + the widened wire.
6. Vectors + **the `params8.py --asbuilt` re-measure gate**.
7–10. The engine, the covenant lanes, the gates, the rehearsal.
