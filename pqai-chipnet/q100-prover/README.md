# q100-prover — the working state of the Q100 prover tranche

The mirrored source of the PQAI Q100 build as it stands in the bench tree
(`apecsdev:~/zkb/groth16_cashscript/research/pq-pool/prover/`, Plonky3 pinned at rev
`0d803737`). The blueprint is `../PQAI-Q100-BUILD-SPEC.md`; the verdict motivating it is
`../PQAI-SOUNDNESS-AND-EXTRACTABILITY.md` §4.3.

## State at this commit (build-spec steps 1–6 DONE: the permutation, the hash family, THE M1 AIR, the Q128 configuration, THE ×2 EMISSION + THE LANE-DIGESTED WIRE, and THE VECTORS + THE λ RE-MEASURE GATE; step 7: the engine — its MODEL LAYER DONE, ALL GATES GREEN, see ../q100-engine/README.md; the generators next)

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
  the commitments, and the 14 public values). Step 7 added **`TapHashChallenger40`** — a
  sample-logging inner challenger (`Challenger40` now runs through it; inert unless the
  `STAP` sample tap is armed): it records every byte the REAL challenger pops during a real
  `verify_batch` run, in pop order — the instrument that exposed the Pop-width-default root
  cause (a transcript-hash oracle pins the digest chain, never the SAMPLE POSITION). The `Q128` set (the Z128 geometry, digest 40,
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
- **`wire.rs` + `main.rs` — THE ×2 EMISSION + THE WIDENED WIRE (step 5) — IN AND GATED**:
  the p3b-v1 digest codec is now size-dispatched — 32 B digests keep the t-8 `[u8;32]`
  byte-array serde form (byte-identical; the stored vectors re-verify), 40 B digests use the
  `[u64;5]` LANE form (the serde constraint made this the representation; the wire bytes are
  the same 40, digest-led little-endian; anything but 32/40 is rejected). **The ×2 emission**
  (`pair --case m1q100@LEAF@WSEED --set Q128 [--seed K] [--sweep] --out F.json`): proves the
  SAME statement twice in one run — proof A under ds=0, proof B under ds=1 — through the FULL
  p3b-v1 pipeline, emitting the pair vector the withdrawal carries. The case layer gained
  `m1q100@LEAF@WSEED[@CTXHASH[@WIT]]` (the Q100 statement in the same CLI form as m1@/m2@;
  the explicit-witness lanes are nk[4] r[4] + 30 siblings × 5 = 158). **The pair oracles, all
  green on the record run (leaf 2^20, wseed 0x71005eed00000003, seed 7)**: both round-trips
  ACCEPT through the wire bytes; `decode(encode(p))` reproduces Plonky3's own serde tree
  EXACTLY for both (the lane codec is exact); **the two proofs are byte-DISTINCT** (86,096 B
  vs 85,616 B — the DS diverges the transcripts; a broken DS would make them identical at one
  seed); **each proof REJECTS under the other's challenger** (both recorded
  `InvalidPowWitness(Batch)` — the grinding target binds to its own transcript, a clean early
  reject); the tamper sweeps **48+48 cases, 0 unexpected accepts** (a flipped byte inside a
  40-B digest decodes to a DIFFERENT valid lane digest and dies in the verification, never in
  the codec); the DAG row self-check on the shared witness passes. `check` re-verifies both
  pair vectors (valid + every tampered case + the cross-rejects + the byte divergence):
  **104 cases, 0 unexpected**. Proof sizes: the Q128 pair ≈ 171.7 KB total (86,096 +
  85,616 B) — inside the spec's ~150–190 KB estimate; +12% per proof vs the t-8 Z128's
  76,720 B (the wider rows + the 40-B digests). Prove ~40 s / proof on the idle VM (135.8 s
  on the loaded first run — VM-load variance); rust verify is ms-class (17–18 ms, release,
  rayon). The pair vectors live on the VM at `prover/vectors/Q100/m1q100-pair-Q128-seed7{,-sweep}.json`.
  The t-8 regression after the codec change: `s2 selftest` ALL PASS + the three stored
  Z128_cap5 vectors re-verify 3/3.
- **THE VECTORS + THE λ RE-MEASURE GATE (step 6) — DONE AND PASSED**: the official Q100 vector
  set = the pair TRIPLE at leaves {0, 1, 16} (wseed 0, seed 900 — the t-9 precedent; the
  `m1q100-pair-{0,1,16}-Q128.json` files, each both DS proofs of the same statement) + the
  seed-7 pair + the seed-7 sweep vector (the step-5 artifacts, kept as the deep gate). **`check`
  re-verifies ALL FIVE: 119 cases, 0 unexpected** (every valid proof under its own challenger,
  every tampered case rejected, the cross-rejects, the byte divergence). **THE λ RE-MEASURE**:
  `params8.py --asbuilt` over the vector tree (the byte-model view of the VK equals the exported
  shape 8/8 — the Q100 group included). Measured, per proof: **λ_IOP 128.06, binding fold1,
  m=5 — IDENTICAL to the deployed set's binding round**; the widened circuit (w 17→25, C 53→76,
  deg 4; quotient coefficients 94→110) cost only −0.52 in ali (174.42) and −0.23 in batch
  (136.10); deep 155.17, fold1 128.06, query 128.70 unchanged. **No PoW bump needed** (the
  +1–2-bit contingency did not trigger), and the per-proof λ RISES 128 → 128.06 (the h=40
  digest term 160, strict 159.2, no longer caps). **The combined Q100 ledger, measurement-backed**:
  classical 2 × 128.06 = 256.12; halved quantum fold1 64.03 → combined 128.06; BHT at h=40 =
  106.67 binds → **λ^Q ≈ 106.7 ≥ 100**. Record: `../q100-asbuilt8-output.txt` (+ the
  deployed-era output preserved on the VM as `asbuilt8-output.t8-deployed.*`). Vector sha256s:
  `m1q100-pair-0-Q128.json` 2be3b639…fddb4 · `m1q100-pair-1-Q128.json` 8d2df6e7…c55d9b2af ·
  `m1q100-pair-16-Q128.json` 9e3c6681…327678a · `m1q100-pair-Q128-seed7.json` 3460cfe7…5eef511 ·
  `m1q100-pair-Q128-seed7-sweep.json` 309600d1…4ad73d29.
- Build: `cargo build --release` green on the VM. The s2.rs harness extensions: the Q100
  blocks in cmd_selftest/cmd_mutate/cmd_forced/cmd_pvs (the forced block sits before the
  `run` closure — two closures cannot both capture all/rows; an intermediate file-corruption
  incident from a bad cut was recovered by collapsing the byte-identical duplicated segment,
  asserted before writing).
- **THE M1-N TRANSCHE (the owner's GO 2026-12-11; pusd `186ee43` — ALL GATES GREEN)**:
  `M1N100Air` — N = 2/4 notes in ONE withdrawal, one table of 2^(10+log₂N) rows = N sequential
  1,024-row note-blocks (slot 0 = the NF_i derivation, slot 31's C row = the SHARED root), the
  per-block gating via a CONSTRAINED 5-bit slot counter + log₂N block-index bits as MAIN columns
  (the 15-column periodic table UNTOUCHED — no VK-blob growth; max constraint degree 4 keeps the
  SAME 8 quotient chunks as the deployed degree-3, the chunk formula verified against p3
  uni-stark at the pin). **The design deviation, recorded**: the gen-2 sketch's "one-hot periodic
  selectors of period 32N" (interleaved) would break the adjacent D-chain and blow the witness
  blob — the sequential-blocks layout shipped instead. **The shared-tree landmine**: the first
  witness draft built each note in its OWN tree and the shared-ROOT constraint failed exactly at
  block 0's end — the fix is the bottom-up sparse shared-tree construction (`native5n` asserts
  every walk converges). **MEASURED**: m1n2 = 106,746 B (width 37, nPub 19, 106 constraints/row),
  m1n4 = 107,938 B (width 42, nPub 29, 122/row — only +1.2 KB over N=2); both prove+verify+round-trip;
  the ×2 DS pairs byte-divergent with cross-challenger rejections; **the exhaustive mutation sweeps
  75,776/75,776 (m1n2) and 172,032/172,032 (m1n4) ALL CAUGHT**. **The λ re-check (params8
  --asbuilt)**: m1n2 λ_IOP **127.92** (query-bound, m=4), m1n4 **126.66** (query-bound, m=3) — the
  single-note 128.06 regression intact, the BHT 320-bit bound (106.67) still binding → **the
  ≥ 100-bit quantum posture holds for every M1-N shape**. Tooling: `s2 m1ncheck` + `s2 m1nmutate`;
  the case grammar `m1n<N>@LEAF0,LEAF1,…@WSEED[@CTXHASH[@WIT]]` (the comma leaf list; the
  witness = N×(nk[4]+r[4]) + 30×5 sibling lanes). Vectors: `vectors/Q100-M1N/{m1n2,m1n4}-pair-0-Q128.json`
  + the mutation reports. The engine + covenant side (the fit, the W N-insert, the gates) is the
  `q100-engine` record — see `../q100-engine/README.md`'s M1-N section and the build-spec row 11.

## Next, in order (the build-spec §4 table)

3. The M1 trace + AIR at width 25 / periodic 15 / 14 public values (the heart — its own
   session; the witness-vs-trace oracle is the same `native`-equality + `full_check`
   pattern the t-8 selftest uses).
4. cfg.rs: the Q100 set + the H40 composites + TapH40 + the DS field.
7–10. The engine — its MODEL LAYER is DONE, all gates green (`../q100-engine/README.md`;
   next: the GENERATORS genn100/gena100 — the 5-lane pushes, the H40 node-hash sequences,
   the ×2 kind↔run plan, the QRY re-split — plus the per-input op/budget table), then the
   covenant lanes, the gates, the rehearsal.
