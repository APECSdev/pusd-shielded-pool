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

## ROW 8 — THE PAIR WITHDRAWAL: THE 4-TX PLAN, THE RECEIPT CHAIN, THE W AT 40 B — ALL GREEN

The row-8 deliverable (the covenant carriers at digest 40 + the withdrawal tx plan) is DONE and gated. The
design that closed the ×2 on-chain binding problem:

**ONE R, FOUR SLOTS.** The plan is 4 transactions; the SLOT is read at runtime from input 0's thread token
(the minting baton -> slot 0; an immutable NFT's commitment first byte -> k). ONE program serves both runs:
the DS cannot be a baked constant (the shared CODE/FIN/QRY bodies serve both openers), so the transcript's
DS seeding DERIVES it at runtime from the slot: `slot = kindCode(input 0's token); ds = slot >> 1` (slots
0/1 -> ds 0, slots 2/3 -> ds 1) — `pairDs`-gated in the emit, so the non-pair path is the constant push,
byte-identical (GATE 1 re-verified green after every change).

**THE RECEIPT CHAIN (the on-chain A=B binding — the security-critical piece).** Without a binding, an
attacker runs the A-chain honestly over their OWN note and forges only the B-proof — one forgery, the
repetition defeated. The chain:
- tx0 (slot 0, the A-opener, ds 0): verifies proof A; returns the baton (out0); mints NFT_1A =
  1|SHA256(TTAG|G_A|1) (G-checked at tx1) and THE STATEMENT RECEIPT NFT_2B = 2|SHA256(TTAG|ROOT|NF|CTXW|2)
  (mint-checked against tx0's OWN just-verified statement);
- tx1 (slot 1, the A-tail): checks NFT_1A against its re-derived G_A (the ptItems consistency); burns it;
- tx2 (slot 2, the B-opener, ds 1): checks NFT_2B against the receipt RECOMPUTED FROM ITS OWN HEAD TAIL ->
  proof A's statement == proof B's statement ON CHAIN; holds the baton at its LAST input (a padded trivial
  role); returns the baton (out0); mints NFT_3B = 3|SHA256(TTAG|G_B|3) (G-checked at tx3);
- tx3 (slot 3, the B-tail, final): checks NFT_3B; the ctxCode (CTXW == SHA256(tx3's outputs[1..])); the W
  slot rules; W rides the last input.
An honest proof of a foreign statement cannot be had without a witness, so the pair costs TWO forgeries —
the ×2 security holds on chain. The same proof cannot run twice: the DS is slot-derived, so proof A at slot
2 fails its own ds=1 PoW (the negative control bites on all four vectors).

**The W covenant at digest 40**: `buildW` is tail-parameterized — TAIL100 = [['ROOT', 40], ['NF', 40],
['CTXW', 32]] (115 B; the push headers 0x28/0x28/0x20 checked per item). The ring takes 40-B leaves
unchanged (its node hashes stay SHA-256 — only the M1 digests widened); the SMT/keyOf/nfRoot/histRoot are
byte-width-agnostic. `pool100.mjs` carries makePool100/poolOf100/genesisStatePair (the bench vectors use a
SYNTHETIC ring — they are proven over the prover's own witness5 secrets, not genesis notes; the real
genesis rides the rehearsal) and wSpend100/nextState.

**THE p12gl JS REFERENCE (the M1-tree hash at width 12) — PINNED.** The official p3-goldilocks constants
(RC12_INIT/FINAL/INTERNAL, DIAG12) extracted verbatim from the pinned crate checkout (hex STRINGS in
p12-consts.json — u64 > 2^53 cannot ride JSON numbers, the recorded f64 landmine); the Q100 family
NF = T5(P12(nk||IV_NF)), leaf = T5(P12(NF||r)), node = T5(P12(a||b)) per stmt.rs. PINNED against the Rust
via the new `s2 witness5` dump command (the prover's own witness5 outputs): 2 witnesses, nf_of/leaf_of/
compress5/the path fold all byte-exact (`p12-pin.mjs`). TWO PRIME-ARITHMETIC LANDMINES en route, both
recorded: the first sbox used a wrong-associativity x^7 chain; the Goldilocks prime itself was miswritten
(2^64 - 2^32 - 1 vs the correct 2^64 - 2^32 + 1 — every digest wrong until the prime was fixed).

**genesis100.mjs**: the static genesis at digest 40 (the "t9 genesis" note secrets, the width-12 tree, the
40-B ring slots, the W genesis commitment) — the internal oracle: 32/32 path folds recompute their epoch
roots, the epoch roots land in the ring. The real-note parity vs the OFFICIAL VECTORS does not apply (they
are witness5-seeded, not genesis notes — the step-6 record's "the t-9 precedent" refers to the leaf-index
choice, not the secrets).

**GATES (grade-pair100.mjs):**
- GATE 1 (the digest-32 regression): STILL byte-identical (R 118 B, the t-8 2tx+W plan) after every pair
  change — re-verified last.
- GATE 2 (the pair withdrawal): ALL FOUR official pair vectors (leaves {0,1,16} + seed7) GREEN — every R
  input of all 4 txs accepted by BOTH libauth VMs, every budget respected, the whole-tx verify green where
  the fixture values conserve (tx0/tx3), the W accepted (41.7% of its budget).
- THE NEGATIVE CONTROLS: the statement mix (tx2 under a foreign receipt) REJECTED (vacuous only when the
  graded vector IS the control's receipt source — pair-1 grading pair-1); proof A twice (A in the ds=1
  slot) REJECTED on all four vectors (the PoW binds its own transcript).

**THE MEASURED PLAN (per withdrawal, 4 txs):** tx0 65,983 B (11 inputs) + tx1 65,738 B (8) + tx2 66,329 B
(9: + the baton input) + tx3 65,292 B (9: + W) = **273,336 B** (~273 KB; ~273,000 sats at >= 1 sat/B; ~
$0.68 at the $250/BCH reference). R = 177 B (P2S <= 201). nc=3, 2 queries/QRY input, 3 QRY inputs/tx.

**THE PER-INPUT OP/BUDGET TABLE (libauth BCH 2026, op = max(std,cons) + defineBytes 51,709):**

| role | unlocking | op-cost | budget | share |
|---|--:|--:|--:|--:|
| HEAD (openers, slots 0/2) | 2,948 B | 1.63M/1.64M | 2.39M | 68.1%/68.5% |
| HEAD (tails, slots 1/3) | 2,948 B | 0.68M | 2.39M | 28.5%/28.4% |
| CODE1/2/3 (openers) | 9,999 B (padded) | 6.83/5.66/6.50M | 8.03M | 85%/70.5%/80.9% |
| CODE (tails, trivial) | 9,974 B (padded) | 0.33M | 8.01M | 4.1% |
| BATON (tx2's last input) | 9,994 B (a padded dummy item) | 0.09M | 8.03M | ~1% |
| FIN | 6,462 B | 4.47M | 5.20M | 85.9% |
| QRY (x3/tx, all slots) | 8,188 B | 6.24M | 6.58M | 94.8% |
| W (tx3's last input) | 817 B | 0.29M | 0.69M | 41.7% |

**THE DEBUGGING LEDGER (three landmine classes found the hard way, all recorded in the sources):**
1. **THE PHANTOM STACK NAME**: the runtime-DS derivation was emitted as TWO raw() calls each declaring an
   outs 'd' — one real item, TWO model names -> every downstream roll depth +1 -> the runtime rolls one
   past the stack ("requested depth == stack depth"). The model's stack bookkeeping must count NET pushes,
   and a multi-raw emission needs ONE name for ONE item. Found by the SLP-stack dump (the pair's TRN outs
   carried a ghost 'd' the nonpair's did not).
2. **OP_CAT is y||x (x = the TOP)**: the receipt's right-to-left fold needs NO rolls — rolling first
   INVERTS the pair order (ROOT||NF||CTXW||2 became CTXW||2||NF...) and every receipt mismatches. The
   fixed build folds naturally: [ROOT, NF, CTXW] + push 2 + CAT + CAT + CAT.
3. **libauth's hash256 is the DOUBLE hash**: the JS receiptOf used it where the script uses single
   OP_SHA256 — the measured `0210715d` vs `0220cec5` class. The JS side now uses createHash('sha256').
Plus the harness fixtures: the whole-tx verify needs the source values to conserve (t >= 1 inputs carry
the previous tx's 5,000-sat outputs); the baton's trivial role needs a padded unlocking (a 1-B unlocking
buys a 33.6k-op budget against ~90k of defines).

**The engine files (this tranche's deltas):** `gena100.mjs` (the PAIR thread sections, the RCPT shared
function, the slot-2 baton role, inCount+1) / `genn100.mjs` (the pairDs runtime-DS derivation) /
`layouta100.mjs` (spendPair, the pair tx wiring, receiptOf, the baton witness pad) / `pool100.mjs` (the
W-side at 40 B) / `p12gl.mjs` + `p12-consts.json` + `p12-pin.mjs` (the JS hash reference, pinned) /
`genesis100.mjs` / `grade-pair100.mjs` (the gates). The Rust prover gained ONE debug command: `s2 witness5`
(the witness dump for the pin; main.rs dispatch + s2.rs cmd_witness5, ~30 lines, the established aid
pattern).

**NOT IN THIS TRANCHE (the honest scope): the d-lane (the deposit covenant) and the W's FLUSH branch at
width 12** — the flush computes the tree append IN SCRIPT ("41 Poseidon2 compressions", the 8-lane
measurement) and the 12-lane permutation is ~50% heavier per compression, so the flush input's budget must
be re-measured (a split across inputs is the likely answer — the t-8's own pattern). That plus the chipnet
re-rehearsal is the next tranche; the genesis100/p12gl reference (this tranche) is its prerequisite.

## ROW 8 PART 2 — THE IN-SCRIPT P12 (the d-lane prerequisite): PINNED 504/504, THE WORKER MEASUREMENT DECIDED

The t-8 flush runs 41 Poseidon2 compressions IN SCRIPT (S0's 7,567-B blob, 574,314 op/compression, 13 per
worker). At width 12 the straight-line port measures ~10.5 KB — OVER what a 10,000-B worker unlocking can
carry — so **the 22 partial rounds are ONE OP_BEGIN/UNTIL loop over an rc data blob riding the ALTSTACK**
(the blob = 22 chunks × 9 B: the 8 LE value bytes + one 0x00 sign byte so BIN2NUM is sign-safe — a bare
8-byte chunk with the high bit set decodes NEGATIVE, the VM-number landmine). The altstack discipline
(hand-derived; the invariant is alt = [counter, rest] with rest ON TOP at every iteration entry):
`<22> TOALTSTACK <rcblob> TOALTSTACK BEGIN <body> UNTIL FROMALTSTACK DROP FROMALTSTACK DROP`, the body per
iteration: `FROMALTSTACK 9 SPLIT` (rest → head9 + rest2) → `FROMALTSTACK 1SUB DUP TOALTSTACK` (c−1 parked,
main keeps a copy) → `roll(rest2) TOALTSTACK` (re-parked ON TOP) → `roll(head9) BIN2NUM` (→ rc) → the
round body (z0: roll, P MOD, +rc, sbox; S = Σ the 12 lanes; the 12 diag lanes y_i = S + d_i·x_i — lanes
3/6/9/10/11 need MUL+MOD) → `12 ROLL NOT UNTIL` (the c−1 copy at the lane block's bottom rolls up as the
exit test; the parked copy is the next counter).

**THE PIN (test-p12.mjs, `p2/results/q100-p2.json`)**: 504/504 inputs agree with p12gl (which is itself
pinned byte-exact vs the Rust `s2 witness5` dumps) — the full 12-lane perm AND the 5-lane compress; 100/100
plain rejections (a wrong expected lane ±1/±p). **perm12 = 7,203 B, ~994K op** (min 990,736 / mean 993,979;
7,420 instructions — fixed); **compress5 = 7,034 B**.

**THE WORKER MEASUREMENT (flush-fit12.mjs, `p2/results/q100-flush-fit.json`)**: the S0 chained-compression
worker at digest 40 — **nMax = 8 compressions per 10,000-B input** (98.49% of the 8,032,800 budget; 9
compressions rejected at 100.09%); **per-compression = 983,633 op in-loop** (vs the t-8's 574,314 — the
1.71x the perm measurement predicted); fixed per input 49,556 BCHN-adjusted. **The k=4 (16-deposit) flush:
41 compressions → 6 worker inputs → 60,000 B of worker unlockings** (vs the t-8's 4 workers / 40,000 B —
the flush tx lands ≈ 65-66 KB with D + W; measured exactly in the dpool100 tranche).

**THE LANDMINE LEDGER (four new classes, all recorded in the sources):**
1. **THE MODEL/BYTES DIVERGENCE**: `raw(parts, pops)` after a ROLL-reorder pops the WRONG name — the
   model's splice and the bytes' target disagree. EVERY reorder must go through `Stk.roll` (name-based),
   never a raw SWAP+pop.
2. **THE LIVE-ARRAY**: `const L = b.st` — the array shifts under the rolls; snapshot `const L = [...b.st]`.
3. **THE BLOCK-ORDERED EMISSION**: me12 emits PER BLOCK, so outOrder's global order only holds WITHIN a
   block — outOrder [1..11, 0] leaves lane 0 inside block 0's group (position 3), NOT on top; cross-block
   layouts need an explicit `st.roll(lanes[0])` (the partial loop needs z0 physically on top).
4. **THE LAZY-REDUCTION CHECK TRAP**: the last init M_E's outputs are UNREDUCED by design (congruent, not
   equal) — NUMEQUAL against canonical values fails; reduce (`P MOD`) before comparing (the t-8 carried
   the same laziness; its checks never hit it because the sboxes reduce).
Plus the design-time notes: the flat consts JSON (EI[r*12+j] — no nested rounds), and a self-inflicted
harness bug (a trailing `1` pushed after the final NUMEQUAL — cost a false alarm on an otherwise-green
me12; the depth-2 "failure" was the check construction, not the code).

**Files (mirrored at `q100-engine/p2/`)**: `p2gl12.mjs` (the generator: me12 = the 3-block M4 form —
row j = M4·u_{j>>2}, u_b = S + v_b, S[k] = v_0[k]+v_1[k]+v_2[k], applied with p2gl8's 10-add chain per
block; the looped partials; the finals with the <p> MOD + p + rc entry cleanup) / `test-p12.mjs` (the pin)
/ `flush-fit12.mjs` (the measurement) / `dbg-me12.mjs` + `dbg-stages.mjs` (the stage bisects — kept for the
next digest change) / `results/q100-{p2,flush-fit}.json`.

## ROW 8 PART 3 — THE D-LANE COMPLETE: THE 73-CASE BATTERY GREEN (the deposit covenant + the flush at digest 40)

The t-9 S4 port (d/dcov.mjs + d/dpool.mjs + d/test-d.mjs) to the Q100 hash family, in `d100/`:

**THE D COVENANT** (`dcov100.mjs`): the commitment stays **65 B** — `0x44 ‖ queue(32) ‖ depHash(32)` — because
the queue and depHash are SHA-256 DIGESTS (the chain rolls as `SHA-256(chain32 ‖ C40)`, the frontier hash is
`SHA-256(count ‖ FR)`); only the INPUTS widened: the leaf C = 40 B / 5 lanes < p, the frontier FR = 26 × 40 B,
the queue fold consumes 40-B leaves. THE LANDMINE THAT COST THE FIRST DEBUG PASS: assuming "digest 40 ⇒ every
D-side value 40 B" — the prologue's SIZE-73 check failed on the real 65-B commitment (the trace showed the
unsplit 65-B item); the queue chain's zero is Z32, the frontier's empty is Z40 (TWO different zero constants in
one covenant). Deposit branch: SHA-256(len ‖ chain) = queue, 0 ≤ len < 16, C 40 B with every lane < p, output
0 = `0x44 ‖ SHA-256(len+1 ‖ chain') ‖ depHash`, value = in + D + f. Flush branch: the blob checked against
HASH256, run as function 2 over [LV, FR, count, MID, RING, queue, dep] (DEPTH 7).

**THE FLUSH BLOB (2,560 B)**: the queue fold (16 × 40-B leaves from chain = Z32), the frontier check
(SHA-256(count ‖ FR) = depHash, count % 16 = 0, count ≤ 2^30−16), the MID split (7 × 40 = 280 B:
A8 ‖ B8 ‖ H10 ‖ H17 ‖ H24 ‖ ROOT ‖ X), the W check at input 1, **the ring check at the Q100 sizes**
(RING = 176 B: the old slot 40 B ‖ sib0 40 B ‖ sib1..3 3 × 32 B — the leaf sibling is a 40-B slot value, the
hash siblings are 32-B), the IO builder over the 6 workers, and the D'/W' outputs. THE PEND HAZARD (found the
hard way): the worker-3 template ends in a constant op — an unflushed `pend` floats PAST the level-emissions
(the levels emit no items) and the built IO disagrees with the honest IO's op order; the template call must be
followed by an explicit `flushPend()`.

**THE 6-WORKER SPLIT — REBALANCED AT 7, NOT 8**: the S0-shape measurement said nMax = 8 (98.49%), but the
t-9 byte-program interpreter costs ~16K op/compression MORE than the S0 loop — the live 8-compression worker
measured **8.05M = 100.18% — OVER the 8.03M budget**. The split is balanced at 7:
w1 = A8 (7) · w2 = B4+C4→B8 (7) · w3 = X16 + levels 4-9 (7) · w4 = levels 10-16 (7) · w5 = levels 17-23 (7) ·
w6 = levels 24-29 + ROOT (6) — 41 compressions, every worker ≤ 90%.

**THE RING-WALK FIX (the latent liveness bug, fixed + regression-proven)**: the t-8's W/D ring walks split all
four siblings at 32 B, but the Q100 ring slots hold 40-B roots — any withdrawal whose leaf-level path sibling
is a real root (an odd-slot root, or any slot after 16 flushes) would fail-closed on the 128-B HS check. The
fix (in `w/wcov.mjs` + the D blob's ring check): uniform 40-B ring leaves (**Z40 empty slots** — `Z40` now
exported from `w/smt.mjs`; genesis100/pool100's slots updated), the walk splits sib0 at 40 and sib1..3 at 32,
and the ROOT≠empty check compares 40 zero bytes. **REGRESSION: all four official pair vectors re-graded GREEN
post-fix** (the pair 273,344 B, the W unlocking 825 B; pair-1's statement-mix control still the recorded
vacuous-by-design case). The battery then proves the fix LIVE at the wraparound: the epoch-16/17 cases (the
stale root 0 rejected, the newest root accepted, root 1 accepted, slot 0 = root 16) — withdrawals whose ring
paths hold real 40-B roots.

**THE BATTERY (`test-d100.mjs` → `d100/results/q100-d.json`): 73 cases, 0 unexpected — PASS** (the t-8's
72-case bar + one more lane case): seq 8/8 (4 flushes, every root = the OFFLINE tree, histRoot = the ring, a
withdrawal per flush) · deposit 16/16 · lane 4/4 · flush 1/1 · frontier 7/7 · ring 4/4 · mid 8/8 (the
consistent-wrong-claim cases re-indexed to the 6-worker boundaries: the wrong ROOT → w6, H10 → w3, A8 → w1,
B8 → w2, X → w3 at l0=4) · io 6/6 · wout 5/5 · dout 3/3 · wbranch 3/3 (the fake D / fake W) · premature 2/2
· wrap 5/5 (17 flushes, 272 deposits, the epoch-16 expiry) · edge 5/5 (l0 = 29, the full tree at 2^30−16,
count 2^30 rejected, count 0, the synthetic lane=p queue → worker 1 rejects).

**MEASURED (the honest Q100 cost table)**:
| item | bytes | op | share |
|---|--:|--:|--:|
| D redeem / W redeem (P2SH32) | 313 / 671 | – | – |
| flush blob (+ the 112-B level function) / worker blob (+ interpreter) | 2,560 / 7,218 | – | – |
| **deposit tx** (2 in / 2 out) | **675** | D 20.1K | 5.8% |
| **flush tx** (8 in / 3 out) | **66,391–66,393** | 53.1M in all | max 90.0% |
| – D (unlocking 5,027 B) | | 786K | 19.4% |
| – W (674 B) | | 47.6K | 8.3% |
| – workers 1-5 (10,000 B each, 7 compressions) | | 7.14–7.23M | 89.0–90.0% |
| – worker 6 (10,000 B, 6 compressions + ROOT) | | 6.14M | 76.4% |

vs the t-8 (645 B deposit / 42.1 KB flush / 4 workers): the Q100 flush costs ~66 KB ≈ 1.58× — the width-12
compression (1.71×) plus two more worker inputs. The worker UTXOs stay anyone-can-spend-into-the-flush
(the t-8's analysis carries: fund at dust, broadcast the setup with the flush).

**Files (mirrored at `q100-engine/d100/` + the fixed `q100-engine/w/`)**: `dcov100.mjs` (the scripts) /
`dpool100.mjs` (the JS reference, the tx builders, the stand-in R100 + the Q100-tail withdrawal builder) /
`test-d100.mjs` (the battery) / `smoke-d100.mjs` (the quick end-to-end: 16 deposits → flush → withdrawal) /
`results/q100-d.json` / the ring-fix deltas in `w/smt.mjs` (Z40), `w/wcov.mjs` (the walk), `genesis100.mjs` +
`pool100.mjs` (Z40 slots).

## The next tranche (row 9): the gates + the chipnet re-rehearsal + the d-lane
(one thread vs two, the kind-derived DS vs the per-program constant, the G-binding across the A/B
boundary), the Q100 W/genesis ring (40-B roots), the d/w carrier lanes — then the gates (9) and the
chipnet re-rehearsal.


## THE M1-N ENGINE + POOL TRANCHE (the owner's GO 2026-12-11; pusd `25f318c` + `8803faf` — all gates green)

**THE DEATH-CENSORING DISCOVERY (the instrument that solved the fit)**: the density-limited VM's
reported operationCost is CENSORED AT DEATH — the VM dies the moment it exceeds the (41+unl)×800
budget, so an "op slightly over budget" reading carries NO information about the true op (the
previous session's "the pads are NET-ZERO" conclusion compared two censored readings and was wrong).
The decisive instrument: the density-UNLIMITED VMs — `r100uStd`/`r100uCons` in the vm.mjs harness
(`densityControlBaseLength: 1e9`). TRUE ops (the grade formula max(std,cons)+defineBytes): m1n2 FIN
5.39M / QRY 5.61M; m1n4 FIN 5.80M / QRY 5.91M. The push law measured directly (`pushlaw.mjs`): a
data push costs ~1 op per byte, INPUTBYTECODE the same — **the inert pads buy budget at ~799 op/B
net**. (A pad-size env override without the fItems parser pin produces phantom early OP_VERIFY
failures — the parser pin must always follow the pad size.)

**THE FIT (five parts)**: (1) `PAD_TABLE {2: [384, 2304], 4: [1024, 2560]}` in gena100 (the fItems
PADF length follows); (2) the 4-tx plan spread for the 100-KB whole-tx gate (the grade's counts
generalize; QPQ=1 stays forced by the 10-KB unlocking cap — the m1n per-query data is 5,070/5,321 B);
(3) **the m1n4 parts rebalance** — partsOf balances CODE BYTES (the DAG-node cost), not runtime op,
and [35,122] ran 8.34M against the 10-KB-CAPPED 8.03M CODE budget (padW already maxes the input),
while the R's ~48 B/blob SHA-pin structure caps nc at 3 (R = 236 B at nc=4 > the 201-B P2S limit) —
`PARTS_TABLE` in modela100 pins the measured op-balanced [[0,29],[29,50],[50,122]] (7.66M/7.62M/6.62M);
(4) the T>2 non-pair thread wiring: ONLY the opener emits the thread — the middle txs burn their
commit NFT and emit tokenless carriers (a minting-capability output requires a spent minting input of
the same category — the token-validation law); (5) the m1n≥4 baton pad 9,990 → 1,024 B (the baton's
measured op is 0.36M; the 9,990 B busted m1n4's tx2 past 100 KB).

**THE W N-INSERT** (`w/wcov.mjs` buildW + `pool100.mjs`): N CHAINED SMT walks — walk i proves K_i
ABSENT in the root that already carries inserts 0..i-1, so the absence chain itself rejects a
duplicated key ON CHAIN; explicit pairwise NF-inequality checks close the 64-bit key-collision
corner; the W output-0 value drops N×D. **N=1 BYTE-IDENTICAL (671 B — verified against the pre-m1n
module)**. The pool side: `tailN`, `wSpendN` (the sequential-tree witness, JS chain asserts O_0 =
the committed root, O_i = N_{i-1}), `nextStateN`.

**THE GATES (all with the committed defaults, no env overrides)**: the m1n2 grade GREEN 344,203 B
over 4 tx (FIN 97.6%, QRY 94.5%); the m1n4 grade GREEN 360,147 B over 4 tx (FIN 95.9%, QRY 93.2%);
the N=1 grade BYTE-IDENTICAL 179,477 B; the pair gates with the W as a FULL gate member: N=1
273,158 B / m1n2 358,692 B / m1n4 366,246 B — every whole-tx ok, both negative controls bite;
`test-wn100.mjs` (the W-N battery): the honest N=2/N=4 accept both VMs, the state advance chains,
all four negative classes (duplicated NF, stale-chain, already-present key, value underpay) reject;
`test-model.mjs` ALL OK. **En route a pre-existing row-8 fixture bug fixed**: tx2's output-count
formula added a phantom W slot, emitting one 5,000-sat carrier more than its inputs summed — the
whole-tx value-sum check has failed on tx2 since row 8, invisible to the per-input gate (R carries
no value checks); the count is now exactly unl.length.

**GATE 1's VM leg — the known artifact (NOT the m1n tranche)**: the digest-32 W fails IDENTICALLY
on both stacks (r/ untouched) because the row-8 w/ Z40 rework retired the digest-32 W walk in the
SHARED w/ tree (smt.mjs/wcov.mjs modified Dec 11); the byte-identity leg — GATE 1's actual purpose —
is GREEN. The w/ tree is left alone (it serves the deployed 40-B covenants).

**M1-N COMPLETE — THE DRIVER SHIPPED (pusd `ebd69b0`) AND THE REAL REHEARSAL CONFIRMED ON CHIPNET
(2026-12-12)**: a fresh N=2 pool — genesis `04f50886…` @370869, 16 DISTINCT deposits @370872 (the
deposits-index bug found by the dry run; the row-10 set was degenerate), the flush `41113e8a…`
@370874, the 2-note withdrawal the 4-tx chain `e8003246…`/`40c89922…`/`0e991696…`/`d08892ab…`
(358,724 B) CONFIRMED @370887 — 2×65,000-sat payouts, the W N-insert advanced on chain, both proofs
verified by the network. The full record: the chipnet100 README + the build-spec row 11. The
measurement harnesses: `dbg-true.mjs` (the unlimited-VM
true-op probe), `dbg-code.mjs` (the per-parts CODE op), `pushlaw.mjs` (the push-cost law),
`vkprobe.mjs` (the vk geometry), `test-wn100.mjs` (the W-N battery).
