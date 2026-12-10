# q100-prover — the working state of the Q100 prover tranche

The mirrored source of the PQAI Q100 build as it stands in the bench tree
(`apecsdev:~/zkb/groth16_cashscript/research/pq-pool/prover/`, Plonky3 pinned at rev
`0d803737`). The blueprint is `../PQAI-Q100-BUILD-SPEC.md`; the verdict motivating it is
`../PQAI-SOUNDNESS-AND-EXTRACTABILITY.md` §4.3.

## State at this commit (build-spec steps 1–3 DONE: the permutation, the hash family, the witness layer, and THE M1 AIR)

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
- **`cfg.rs`**: UNCHANGED so far (the Q100 set, the H40 composite hashers, TapH40 and
  the DS challenger field are the next cfg tranche — build-spec step 4).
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
