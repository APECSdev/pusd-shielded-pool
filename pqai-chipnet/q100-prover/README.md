# q100-prover — the working state of the Q100 prover tranche

The mirrored source of the PQAI Q100 build as it stands in the bench tree
(`apecsdev:~/zkb/groth16_cashscript/research/pq-pool/prover/`, Plonky3 pinned at rev
`0d803737`). The blueprint is `../PQAI-Q100-BUILD-SPEC.md`; the verdict motivating it is
`../PQAI-SOUNDNESS-AND-EXTRACTABILITY.md` §4.3.

## State at this commit (the session's tranche: build-spec steps 1–2)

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
- **`cfg.rs`**: UNCHANGED so far (the Q100 set, the H40 composite hashers, TapH40 and
  the DS challenger field are the next cfg tranche — build-spec step 4).
- Build: `cargo build --release` green on the VM (2m10s incremental); the only warnings
  are "never used" on the new Q100 functions — they are consumed by the next tranche.

## Next, in order (the build-spec §4 table)

3. The M1 trace + AIR at width 25 / periodic 15 / 14 public values (the heart — its own
   session; the witness-vs-trace oracle is the same `native`-equality + `full_check`
   pattern the t-8 selftest uses).
4. cfg.rs: the Q100 set + the H40 composites + TapH40 + the DS field.
5. The ×2 emission + the widened wire.
6. Vectors + **the `params8.py --asbuilt` re-measure gate**.
7–10. The engine, the covenant lanes, the gates, the rehearsal.
