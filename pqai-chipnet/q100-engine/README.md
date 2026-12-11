# r100 — the Q100 engine workbench (PQAI-Q100-BUILD-SPEC step 7: THE MODEL LAYER COMPLETE, ALL GATES GREEN)

The Q100 port of Track 8's pool verifier stack: the model layer (the JS reference +
witness encoder) parameterized by the digest width, with the t-8 path kept byte-identical
(the regression oracle). Working tree on the VM: `pq-pool/r100/`; this is the mirror.

## Files

- `h40.mjs` — the 320-bit composite `H40(x) = SHA256(0x00‖x)[0..20] ‖ SHA256(0x01‖x)[0..20]`
  (cfg.rs H40 — the Merkle leaf/node hash AND the Fiat-Shamir transcript digest at width 40),
  `digestFn(h)` (32 → plain SHA-256, 40 → H40), and the digest-parameterized record-tree
  builders (`canonicalTree`/`lifoPrograms`/`lifoRun` — copies of the Track 4 scheme with the
  node hash as the digest function at h; the upstream copies bake `sha(a,b)[0..h]`, which at
  h=40 would be a 32-byte digest labeled 40 — exactly the weakened-digest class Q100 forbids).
- `modeln100.mjs` — `modeln.mjs` parameterized: the digest width from `set.digest` (32/40),
  the `[u64;5]`-lane caps/siblings at 40, the Pop/sampling at 40 (5 samples per digest,
  tail-first, rehash = H40(digest)), the DS repetition seed (`transcriptN(..., ds)` — the
  challenger's initial 8-byte LE buffer, absorbed before the shape bindings), and every
  Merkle/leaf hash through `digestFn(vk.h)`.
- `modela100.mjs` — `modela.mjs` (the layout-a model) at the same parameterization: 12 or 14
  public values, the path bytes at vk.h, the DS threading through `encodeA`/`verifyModelA`.
- `test-model.mjs` — the model gates (the run: `node test-model.mjs
  ../prover/vectors/S2/m1-t9-0-Z128_cap5.json`).
- `dbg-*.mjs` + `js-nodedump.mjs` — the debug harnesses of the verification campaign (kept
  for the record).

## THE GATES — ALL GREEN

- **GATE 1 (the digest-32 regression): GREEN.** modeln100/modela100 at digest 32 reproduce the
  ORIGINAL Track 8 model byte-for-byte on the t-9 S2 vector: the transcript hashes (×14),
  every encoded witness item (L/PTH/ACC/TBL/PT/G), both verdicts.
- **GATE 2 (the Q100 acceptance): GREEN — the step-7 blocker RESOLVED.**
  Proof A (ds=0) ACCEPTED under its own DS seed; proof B (ds=1) ACCEPTED under its own; both
  cross-DS runs REJECTED (`PoW` — the ×2 independence at the model level). The wire sizes
  (the engine generators' input classes): **PT 8,968 B (FIN 6,144) · L/query 1,008 B ·
  PTH/query 3,080 B · TBL 312 B · ACC 24 B · G 40 B.**
- **The Rust `dag-ood` oracle: MATCH on BOTH generations** — the exported-DAG evaluation at
  the OOD in exact Rust arithmetic reproduces the identity on the t-9 AND the Q100 with the
  tap-verified challenges (`prover dag-ood --vector V --zeta a,b,c --alpha a,b,c [--dump]
  [--p3] [--verify]`).

## THE STEP-7 BLOCKER — ROOT-CAUSED AND FIXED (the record)

GATE 2 initially rejected at the AIR-at-OOD identity with every upstream input byte/tap-verified.
The debugging ladder (all committed in the dbg harnesses + the Rust command):

1. The JS AIR eval and the Rust mirror agreed (identical lhs/rhs) — the divergence was real,
   not a JS artifact.
2. The p3 real-AIR folder (`VerifierConstraintFolderWithLookups`, the M1Q100Air's own eval
   with my decoded claims): `acc == q·zh` FAILED — while the real `verify_batch` ACCEPTS the
   same proof — and my DAG lhs scaled == p3's folder acc (the export is faithful) and my
   quotient recombination == p3's own chunk-domain recompose (reproduce_quotient_from_chunks
   mirrored through the pre-randomization disjoint cosets). Everything agreed except the
   identity itself.
3. **THE SAMPLE TAP (the new instrumentation): a logging inner challenger (`TapHashChallenger40`
   in cfg.rs, `STAP`) — records every byte the REAL challenger pops during a real
   `verify_batch` run. The tap showed the REAL zeta = (9609010762813392746, 850106922236270952,
   8755190037083334054) while my model printed (850106922236270952, 8755190037083334054,
   10371542423675070389) — the model's lanes were the real's SHIFTED BY ONE WINDOW.**
4. **ROOT CAUSE: `transcriptN`'s zeta stage built its Pop with `new Pop(H(...), t.hashes)` —
   the Pop constructor's width parameter DEFAULTS TO 32.** At digest 32 (the whole t-8
   lineage) the default was coincidentally correct; at 40 the zeta's pop started one window
   (8 bytes) late. The transcript HASH chain is IDENTICAL either way (the tap of hash inputs
   cannot catch it — only the SAMPLES shift). One-line fix: pass `Hf, vk.h`. The t-8 path is
   untouched (the fix is a no-op at 32 — GATE 1 re-run byte-identical).

**THE LESSON (recorded for the R engine and every future width-parameterized port): a
transcript-hash oracle pins the DIGEST CHAIN, never the SAMPLE POSITION. Any width change
needs a sample-position oracle — the STAP instrumentation is exactly that, and it stays.**

## The verification ledger (everything upstream of the fixed pop, all byte/tap-verified)

- The transcript: all 12 hash inputs byte-identical with the Rust verify tap (my TapH40
  logging during the real verify); the DS seed leads the first absorb; the batch PoW's
  grind-adjacent double-flush collapsed (d1 == d2) is provably equivalent.
- The wire parse: every section byte-count matches `sections`; the OOD buffer's claim-order
  interleaving ([reals, randoms] per claim) byte-verified inside the transcript absorb.
- The input trees' canonical roots MATCH the committed caps (the H40 leaf hash, the walk,
  the query indices).
- The PVs: byte-verified inside the first transcript absorb AND equal to the case's own PVs.
- The periodic columns: the content EXACTLY the crate's RC_12 constants (lane 0 carries the
  internal rounds); the conversion + evaluation double-verified (coefficient form vs the
  direct 1,024-point Lagrange domain sum — identical on both generations), and equal to p3's
  own `evaluate_periodic_column_at`.
- The DAG: the row check (rows 0-2) + the p3 folder cross-check (my scaled lhs == the real
  AIR's acc) — the export is faithful at the OOD too.
- The vk derivation: a full field-by-field diff t-8 vs Q100 — only width/numPublic/h/numVals
  differ; the quotient-side constants identical (same geometry).
- The selector formulas: `selectors_at_point` read from the p3 source and confirmed as the
  model's ×Dd forms (is_first = zh/(zeta−1), is_last = zh/(zeta−inv(g)), is_trans =
  zeta − inv(g); ×Dd gives the model's multiplied-through leaves).
- The quotient recombination: `recompose_quotient_from_chunks` read from source — the
  pre-randomization disjoint chunk cosets (NOT the zk-doubled opening domains), the
  prefix/suffix vanishing products == the model's zpConst/kc formula; the chunk recomposition
  `from_ext_basis_coefficients` = Σ basis_j·coeffs[j] (the same x^j basis as the model).
- The grinding: `check_witness(bits=0, ·)` returns immediately (no absorb, no sample) —
  read from the p3 source; the model's skip of the 0-bit grind is CORRECT.

## The landmines recorded (all measured; the earlier list superseded)

1. **The Pop width default (THE root cause — see above).**
2. **The transcript-hash oracle blind spot** — hash inputs pin digests, not sample positions;
   the STAP (the sample tap) closes it. Arm it by setting `STAP` before a verify; the popped
   bytes print in pop order (`dag-ood --verify`).
3. `check_witness(0, ·)`: nothing happens (no absorb, no pop) — despite the transcript
   doc's phrasing, the `ood_pow_witness` (0) is never absorbed at 0 bits.
4. The recombination's chunk domains = the PRE-randomization disjoint cosets: the verifier's
   `quotient_domains` = `qdom.split_domains(2^(log_chunks+zk))` over the
   `2^(degree_bits+log_chunks)` disjoint domain; the ZK doubling applies to the OPENING
   argument's domains only. Using the zk-doubled domains makes the leave-one-out denominators
   ZERO (identical subgroups → "Tried to invert zero").
5. The verifier's chunk count: `num_chunks = 1 << (log_chunks + zk)` committed (8 = 4 × 2);
   the model's C = 8 with chunkLog = logN ✓ unchanged.
6. serde_json keeps u64s exact — the f64-rounding trap is JS's `JSON.parse` only; the
   in-process Rust decode is safe to compare against.
7. The `Pcs::natural_domain_for_degree` needs its Challenge/Challenger type parameters pinned
   (the `nat_dom` helper in main.rs); the domain = the SHIFT-ONE subgroup (never a coset).
8. The qcfg tap wraps the PROVE of a different statement — the vector's own
   `transcript_hash_inputs` (the VERIFY tap, written by the record run) is the right oracle.
9. The tap is thread-local: the rayon grinding workers' hashes never record.
10. The p3 `HashChallenger` is a sponge: observe clears the output; flush chains
    input = digest; samples pop the output tail-first (BE-of-window);
    `SerializingChallenger64`'s EF sample = 3 base samples with a rejection loop on
    `value < p` (the model's throw never fired in practice — 2^−32 per sample).

## Debug aids (env/arg-gated, kept; the prover's release path unaffected)

- `prover dag-ood ...` — the Rust DAG-at-OOD oracle (`--dump` per-node values, `--p3` the
  real-AIR folder + p3's own chunk recombination, `--verify` the real verify_batch with the
  sample tap).
- cfg.rs's `TapHashChallenger40`/`STAP` — the sample-logging inner challenger (inert unless
  armed); `Challenger40` now runs through it.
- main.rs's `decode-dump` + the PQTAP env dump (superseded by the vector's own tap field).

## The next tranche (the engine proper)

The model layer is DONE. The generators follow: `genn100`/`gena100` (the CashVM script at
digest 40 — the 5-lane pushes, the H40 node-hash op sequences, the ×2 kind↔run plan with the
DS pinned per kind, the FIN push = 256×24 B per proof as the HEAD-size driver), the QRY
re-split, the per-input op+budget table (the deliverable; the measured input classes above
are its ingredients), then the gates (9) and the chipnet re-rehearsal.
