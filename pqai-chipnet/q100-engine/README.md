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

## STEP 7, PART 2 — THE ENGINE GENERATORS: BUILT, GRADED GREEN, THE PER-INPUT OP/BUDGET TABLE DELIVERED

`genn100.mjs` / `gena100.mjs` / `layouta100.mjs` — the digest-parameterized copies of r/genn/gena/layouta
(at digest 32 every branch is inert; the t-8 path stays BYTE-IDENTICAL — GATE 1 re-run green after every
change: R 118 B, the code blobs, the W covenant, every witness item, every transaction byte = the r/ stack
on the S2 vector + the 2tx+W plan, both VMs accepting everywhere).

**GATE 2 (the Q100 engine grading, `grade-a100.mjs`): GREEN — all three official pair vectors (leaves
{0,1,16}), both proofs each (6/6), every R input accepted by both libauth VMs, every budget respected.**
The negative control (`neg-control.mjs`): proof A under ds=1 program — REJECTED (the PoW binds the DS).

**The measured plan (per proof; the withdrawal-tx plan that PAIRS the ds=0/ds=1 runs is row 8):**
2 transactions — tx0: HEAD + CODE x3 + FIN + QRY x6 (11 inputs, 89,492 B); tx1: the same + the W slot
(12 inputs, 89,985 B). R = 177 B (P2S <= 201). nc = 3 (the parts [[0,28],[28,33],[33,76]] — partsOf
default), 2 queries per QRY input (12 QRY inputs; 3 would exceed the 10,000-B unlocking: L 1,008 +
PTH 3,080 per query).

**The per-input op/budget table (libauth BCH 2026, op = max(std, cons) + defineBytes, budget = (41 +
unlocking) x 800):**

| role | unlocking | op-cost | budget | share |
|---|--:|--:|--:|--:|
| HEAD (kind 0) | 2,948 B | 1.59M | 2.39M | 66.5% |
| CODE1/2/3 (kind 0) | 9,999 B (padded) | 6.81M / 5.64M / 6.48M | 8.03M | 84.8% / 70.2% / 80.7% |
| FIN | 6,462 B | 4.45M | 5.20M | 85.5% |
| QRY (x6, both kinds) | 8,188 B | 6.22M | 6.58M | 94.5% |
| HEAD (kind 1) | 2,948 B | 0.66M | 2.39M | 27.6% |
| CODE (kind 1, trivial) | 9,974 B | 0.31M | 8.01M | 3.9% |
| W | 817 B | row 8 (the S2 genesis ring holds 32-B roots — the Q100 W/ring rebuild is the covenant-carriers step) | | |

**The honest on-chain cost: 179,477 B per proof = 358,954 B the pair** (~359 KB; ~359,000 sats at
>= 1 sat/B; ~$0.90 at the $250/BCH reference — above the earlier 250-290 KB estimate: the H40 composite
doubles every node/transcript hash, the 5-lane witness, and +46 KB over the t-8's 132,904-B plan. The
QRY inputs are the tightest at 94.5%; the same witness-pad lever applies to them if the sweeps (row 9)
show variance).

**THE WITNESS PAD (the step-7 cost fix).** The op budget is (41 + unlocking) x 800, and the CODE parts
at digest 40 land within ~1% of the balanced-blob budget — measured, the best hand-rebalanced 3-part
split still exceeded one input by 91 ops (the heavy constraints c25-c33 cannot be split at finer than
constraint granularity). The fix: an INERT PAD ITEM in each CODE input witness (`padBlobs`, digest 40
only), filling the unlocking to ~10 KB — the budget rises to 8.03M against parts measured <= 6.81M
(15-30% margins), at +13 KB per proof. The first attempt (a dummy defined function INSIDE the blob)
broke the program structure globally — the blob is one outer function of nested defines and the pad
disturbed the define-binding scan; the witness pad (the role DEPTH +1, a plain extra push, checked
nowhere) is the clean shape.

**The debugging ladder (all measured, the landmines):**
1. **THE SPLIT-ORDER TRAP (the H40 asm):** CashVM SPLIT pushes (head, tail) with the TAIL on top —
   `NIP` after SPLIT keeps the TAIL; `20 SPLIT DROP` keeps the head. The first H40 asm used NIP and
   kept the 12-byte hash tails — every digest wrong. A standalone asm test on the VM (h40fn vs the
   script) caught it in minutes.
2. **THE DUPLICATE freshLevel:** gena.mjs carries its OWN copy of the F1-F16 fresh-run functions for
   the layout-a' walk (genn's `merkleFns` serves the b/b2 layouts) — a digest patch must touch BOTH.
   The first pass patched only genn's: the record climb hashed plain SHA-256 at digest 40, so every
   QRY cap comparison failed with a 32-B "digest" against a 40-B cap slice (located via the built-in
   NOP markers: the death was in the tree walk after q-final).
3. **THE VECTOR-CTX HARNESS MISMATCH:** the final HEAD runs `ctxCode()` (CTX = SHA-256 of outputs[1..])
   whenever plan.ctx is not 'witness' — the Q100 pair vectors' proven CTX is not the t-9 payout recipe
   (the vectors carry no t9_payouts), so the honest grading mode is ctx:'witness'; the ctxCode()
   production check is exercised in row 8 with the real withdrawal outputs.
4. **The ACC push prefix is 2 B (4c 18)** — the t-8's LIM arithmetic (10,000 - 3 - 25) was never
   exercised at the cap; the true per-CODE-input overhead is 32 B.
5. **The programA cache split:** the harness must build pg with the SAME opts as spendA (a mismatch
   produced witnesses against a different program's pins — every input failing after the defines).
6. The r100 walk carries three inert debug marks (w/wf/wc per tree, emitted only under opts.markers).

**The engine files:** `genn100.mjs` (969 L) / `gena100.mjs` (522 L) / `layouta100.mjs` (94 L) /
`test-engine32.mjs` (GATE 1) / `grade-a100.mjs` (GATE 2 + the table) / `neg-control.mjs` (the DS
binding) / `dbg-engine.mjs` (the marker harness).

## The next tranche (row 8): the covenant lanes — the withdrawal-tx plan that pairs the ds=0/ds=1 runs
(one thread vs two, the kind-derived DS vs the per-program constant, the G-binding across the A/B
boundary), the Q100 W/genesis ring (40-B roots), the d/w carrier lanes — then the gates (9) and the
chipnet re-rehearsal.
