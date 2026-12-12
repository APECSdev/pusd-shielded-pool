# PQAI GENERATION 2 — the design contract (2026-12-10, the owner's GOs)

The owner's orders this session (binding, near-verbatim): (1) the S5 relayer is CUT (a wallet
integration is the eventual path); (2) **GO: M1-N multi-note withdrawals**; (3) **GO: the
simulation-extractability write-up + external review**; (4) **8 denomination pools** (the
CashFusion tier model — the owner named CashShuffle); (5) the flush queue should be SMALLER
than 16 (the recommendation taken: **k=2, 4-deposit chunks** across the tier fleet); (6) the
honest quantum level must move **toward ~100-bit** ("there will be A LOT of criticism about
64-bit security being TOO CHEAP TO ATTACK"); (7) **GO: the raised-parameter generation**
(rebuild the prover + the engine, re-run the gates). UX note: multi-tx withdrawals may be
abstracted in the wallet UI (the owner's call).

Everything below is the contract the next tranches execute. Sources: `DESIGN-T9.md`, the Track 8

> **EXECUTION STATE (updated after build-spec steps 1–6 + step 7's model layer):** the contract below is
> executing exactly as written. The soundness/extractability write-up
> (`PQAI-SOUNDNESS-AND-EXTRACTABILITY.md`) DELIVERED the §1.2 adjudication: the deployed set's
> honest quantum level is **~64-bit** (Grover-halved fold1 64.03; the ~85-bit figure was the BHT
> ceiling, never the level), and route 1 (the exact quantum model) computes under 100 — so
> **Q100 = route 2 is CONFIRMED**: ×2 domain-separated parallel repetition + every binding digest
> widened to h = 40 (~106.7-bit quantum, ~256-bit classical). The build of record is
> `PQAI-Q100-BUILD-SPEC.md`; **steps 1–6 of the 10-step code-touch list are DONE and gated**
> (the width-12 permutation, the 5-element digest family, the width-25 M1 AIR, the Q128
> configuration with the DS challenger, the ×2 emission through the lane-digested p3b-v1
> wire, and THE λ RE-MEASURE GATE PASSED on the regenerated vectors: measured λ_IOP 128.06,
> binding fold1, m=5, identical to the deployed set — no PoW bump; per-proof λ rises
> 128 → 128.06; combined classical 256.12; halved quantum 128.06; BHT 106.67 binds →
> **λ^Q ≈ 106.7 ≥ 100, measurement-backed** — every oracle green, the t-8 regression intact:
> the pair proofs byte-distinct, each rejecting under the other's challenger, tamper sweeps
> 48+48 clean, `check` 119/0 over all five vectors). **Step 7 (the engine) — its MODEL LAYER
> is DONE, all gates green** (`q100-engine/README.md`: the digest-32 regression byte-identical;
> the Q100 pair acceptance A(ds=0)/B(ds=1) under their own DS seeds with both cross-DS runs
> rejected; the wire sizes measured — PT 8,968 · L/query 1,008 · PTH/query 3,080 · TBL 312 ·
> ACC 24 · G 40; the Rust at-OOD oracle matching both generations). Next: step 7's engine
> GENERATORS + the per-input op/budget table, then the covenant/gates/re-rehearsal steps. **~64-bit describes the
> zero-value testnet rehearsal pool ONLY — the owner has confirmed it is NOT the product; mainnet
> ships on the Q100 build, on the owner's GO.**
report + `design-t8/params8.py` (the soundness calculator, read this session), `design-t8/
tables8-output.txt` (the deployed set's per-round terms), `pq-hash/SPEC.md §4.5` (the quantum
adversary section), the prover sources (`prover/src/*.rs`), and the chipnet rehearsal record.

## 1. Q100 — the honest ~100-bit-quantum generation

### 1.1 Where the level actually sits today (the two ceilings, from the sources)

The deployed M1/Z128 set (`prover/cfg.rs`: queries 24, batch_pow 20, commit_pow 2, query_pow 24,
4-element digests) computes, classically (params8.py, `tables8-output.txt`):

    lambda_IOP 128.06 (binding round fold1, m=5); lambda 128, strict-digest 127.21
    raw (no PoW): ali 174.94, deep 155.17, batch 116.33, fold1 126.06, query 104.70
    PoW per site: batch 12(+8→20), fold1 2, query 24

Two quantum ceilings:

- **The IOP ceiling.** The SPEC §4.5 quantum view: Grover halves the grinding bits, and quantum
  random-oracle analyses of BCS-compiled IOPs (Chiesa–Manohar–Spooner, TCC 2019) give roughly
  λ_IOP/2 — indicative ~64-bit for a 128-bit classical set. This is the binding number, and it
  is INDICATIVE, not computed for our set.
- **The collision ceiling.** BHT quantum collision on 32-B digests ≈ 2^(8h/3) = ~85-bit (the
  level of SHA-256 itself — the figure the reports publish).

**The published "~85-bit quantum" is the friendlier of the two. The generation-2 soundness
write-up must compute the deployed set's quantum level exactly and then make the Q100 number
true by construction.** Note the trap the owner's instinct caught: adding PoW bits does NOT
raise the quantum level (they halve under Grover). The RAW round terms must carry the target.

### 1.2 The Q100 target parameters — THE SWEEP RAN (2026-12-10, the finding is binding)

The sweep (`q100-sweep2.py`/`q100-diag.py`/`q100-sweep3.py`, committed alongside this doc,
run against params8.py exactly as the calculator computes the deployed set) CLOSED the naive
route with measurements:

- **No (m, log_blowup, Q) shape reaches classical λ_IOP ≥ 200.** The box swept m ≤ 32,
  lb ≤ 13, Q ≤ 128, max_log_arity 1–3. The binding term is the FRI fold round, and it is
  NEAR ITS CEILING AT THE DEPLOYED SHAPE: fold1 = 128.06 at (m=5, lb=9, ar=3); every
  enlargement LOWERS it (m=32, lb=13, Q=96 → 96.1; finer folds → 126.9–128.1; bigger m →
  115.8 at m=16). The query round scales freely (Q=64 → 303 bits) but cannot lift the min.
- **Conclusion: the deployed Z128 set is essentially optimal within this protocol shape —
  the maintainer's parameterization was well-chosen, and a ~100-bit-quantum target CANNOT be
  reached by re-parameterizing it.**

The two viable routes, in the order the write-up (§4) will adjudicate them:

1. **The exact quantum model (first).** The ~64-bit figure is the SPEC's blanket halving
   heuristic ("indicative only; this track neither proves nor measures them"). The per-round
   list-decoding bounds are information-theoretic; how much of the round term survives a
   quantum adversary is precisely the question the extractability/soundness write-up must
   settle with citations (CMS TCC 2019 and successors). If the honest computed level lands
   ≥ ~100 at the current shape, no parameter change is needed and we publish the computation.
2. **Parallel repetition (the guaranteed route).** Two INDEPENDENT Fiat-Shamir proofs of the
   same statement, domain-separated, verified by the script back-to-back: soundness errors
   multiply, so classical ≈ 128+128 = 256 and the halved quantum view ≈ 128 ≥ 100. Cost,
   honestly: ~2× proof bytes (~150 KB at Z128, ~170–190 KB with the 5-element digest) and
   ~2× the verifier inputs (the QRY class) — the withdrawal moves toward ~250–290 KB over
   2–3 transactions, ≈ $0.47–0.55. The per-input budgets hold (each QRY input stays under
   its cap; the tx count grows). The FS-repetition derivation is part of the write-up.
3. **The 5-element digest** rides along either way: BHT quantum collision 85 → 106.7 bits.

The Q100 decision tree: the write-up computes the exact quantum level → if < 100, ship
repetition (route 2) + the digest widening; either way the published number is computed,
not indicative.

- **Classical λ_IOP ≥ 200** (so the halved quantum term ≥ 100). Levers, in the calculator's own
  terms: the raw fold1/query/batch terms rise via **m** (the ADK list size; today 5, the sweep
  range is 3..24 — large-m is large-LDE, costing trace/commit bytes), **ρ** (the FRI rate;
  today 2^-9, tighter = better raw terms = more fold rounds), and **num_queries** (the raw
  query term scales linearly; today 24). The PoW bits stay sized only for the classical margin.
- **Digests 4 → 5 elements** (256 → 320 bits): the classical digest term 4h 128 → 160; the BHT
  quantum collision 8h/3: 85 → **106.7-bit** (6 elements = 384-bit would give the 128-quantum
  parity the design already names; 5 clears the ~100 target with margin).
- **The sweep protocol** (the first execution tranche): a driver over `params8.py`/`bytes8.py`
  importing the round formulas, sweeping (m, ρ, queries, pow) with the constraint: every RAW
  round term ≥ 200 classically; report the byte model per candidate; pick the smallest-bytes
  set that clears the bar. Deliverable: the Q100 set definition + the tables (the generation-2
  `tables8` output) + the exact quantum computation (the halving applied per term, stated as
  the indicative CMS framework it is, with the derivation in the write-up).

### 1.3 The implementation surfaces (Q100)

1. **The AIR digest** (`prover/src/stmt.rs`): `trunc` 4 → 5 elements; the M1 leaf/node values
   widen; the witness/tree JS reference (`w/genesis.mjs`, `d/dpool.mjs` lanes) widens in step.
2. **The wire** (`prover/src/wire.rs` + the bench `encodeA`): commitment/Merkle digests 32 → 40 B.
3. **The on-chain engine** (R): the digest reads/comparisons widen; the per-input op re-measured
   against the (41+unlocking)×800 budgets (the QRY inputs ran at ~90.9% at Z128 — Q100 needs
   more QRY inputs, each under the 10-KB unlocking cap; the withdrawal grows toward the
   ~190–220-KB/2–3-tx shape quoted to the owner).
4. **The prover cfg** (`prover/src/cfg.rs`): the Q100 set.
5. **Re-run**: vectors, the agreement suites, the gates (acceptance/red-team/sweep equivalents),
   SOUNDNESS-T8-style review of the new tables, then the chipnet re-rehearsal.
6. **The beauty to publish**: NO ceremony, NO trusted setup, NO migration — a STARK re-parameterizes
   by rebuilding. (The Groth16 pool cannot raise its quantum level at any price.)

### 1.4 What Q100 does NOT touch (stated for the record)

Deposits (no proof, ~733 B), the flush (pure covenant computation), and the pool's covenants
(except the digest-width constants in the R/W checks). The growth lands on withdrawals only.

## 2. M1-N — multi-note withdrawals (N = 2, 4)

Against the real code (read this session): M1 = 1,024-row trace = 32-slot blocks (slot 0 = the
NF derivation, 1..30 = the tree path, 31 = pad), 17 columns, 11 periodic columns, 12 public
values (ROOT[4]‖NF[4]‖CTX[4]).

- **Trace**: 2^(10+log₂N) rows, N note-blocks, one-hot periodic selectors of period 32N gate
  which (nkᵢ → NFᵢ) is live; the path constraints identical per block; ONE shared ROOT.
- **Public values**: 4 + 4N + 4 lanes — the HEAD tail grows 3×32 B → (2+N)×32 B (N=4: 192 B).
- **W covenant**: the N-insert branch — N SMT walks per withdrawal (~0.2M op each; W sits at
  ~35% of budget at N=1; the unlocking stays ≪ the 10-KB cap through N=4).
- **Proof bytes** (DESIGN-T9 §4 estimates): ~+3 KB per doubling + one arity-8 FRI round per
  3 bits; N=4 ≈ 85–95 KB at Z128 (re-priced at Q100 by the §1.2 sweep); the script does N
  inserts. Prover memory ~1.06 GB × N — N ≤ 4 practical.
- **λ re-check**: the tables move with the trace height (2^12 at N=4) — re-run the calculator
  at the new height as part of §1.2.
- **Case format**: `m1n@…` with N (nk, r, sibs) triples; the driver's `withdraw` gains `--notes i,j,…`.

**BUILD STATE (2026-12-11 sessions, the owner's GO executed — the spec above vs what shipped, honestly)**:
- **The trace deviated from the sketch, with cause**: "one-hot periodic selectors of period 32N" (an
  interleaved layout) would have broken the adjacent D-chain, and period-1024N periodic columns would
  have blown the witness blob (1024N × 8 B of coefficients). The shipped `M1N100Air` = N *sequential*
  1,024-row note-blocks in one table of 2^(10+log₂N) rows, all per-block gating via a CONSTRAINED 5-bit
  slot counter + log₂N block-index bits as MAIN columns — the 15-column periodic table untouched (no
  VK-blob growth), max constraint degree 4 → the SAME 8 quotient chunks as the deployed degree-3 (the
  chunk formula verified against p3 uni-stark at the pin).
- **The shared-root witness landmine**: the first draft built each note in its OWN random tree — the AIR's
  shared-ROOT constraint failed exactly at block 0's end; the fix = a bottom-up sparse shared-tree
  construction (every walk converges; `native5n` asserts it).
- **MEASURED (the Rust tranche, pusd `186ee43`)**: m1n2 = 106,746 B (width 37, nPub 19 = ROOT[5]‖NF₀[5]‖NF₁[5]‖CTX[4], 106 constraints/row), m1n4 = 107,938 B (width 42, nPub 29, 122/row — only +1.2 KB over N=2); both prove+verify+round-trip; the ×2 DS pairs byte-divergent with cross-challenger rejections; **the exhaustive mutation sweeps 75,776/75,776 (m1n2) and 172,032/172,032 (m1n4) ALL CAUGHT**; the λ re-check: **m1n2 λ_IOP 127.92 (query-bound, m=4), m1n4 126.66 (query-bound, m=3)** — the BHT 320-bit bound (106.67) still binds both → **the ≥ 100-bit quantum posture holds for every M1-N shape**.
- **The engine fit (pusd `25f318c`, all gates green)**: the m1n2 grade 344,203 B over 4 tx (FIN 97.6%, QRY 94.5%); the m1n4 grade 360,147 B over 4 tx (FIN 95.9%, QRY 93.2%) — via the sized pads (the measured true-op instrument: the density-limited VM's op reading is DEATH-CENSORED; the unlimited VMs give the true ops and the pads buy ~799 op/B net), the 4-tx plan spread for the 100-KB whole-tx gate, the m1n4 parts rebalance (the op-balanced [[0,29],[29,50],[50,122]] — partsOf balances code bytes, not runtime op, and the R's ~48 B/blob SHA-pins cap nc at 3), and the m1n≥4 baton pad shrink. The N=1 shapes BYTE-IDENTICAL throughout (179,477 B grade; the row-8 pair shape).
- **The W N-insert (pusd `8803faf`, the battery green)**: wcov buildW runs N CHAINED SMT walks (walk i proves K_i ABSENT in the root that already carries inserts 0..i-1 — the absence chain itself rejects a duplicated key on chain; explicit pairwise NF checks close the key-collision corner); the W output-0 value drops N×D; N=1 BYTE-IDENTICAL (671 B). The honest N=2 ACCEPT (W unl 1,069 B, redeem 871 B), N=4 ACCEPT (1,644/1,294 B); the state advance chains; all four negative classes (duplicated NF, stale-chain, already-present key, value underpay) REJECT. The PAIR GATES fully green with the W as a gate member: N=1 273,158 B / m1n2 358,692 B / m1n4 366,246 B, every whole-tx ok.
- **COMPLETE (2026-12-12)**: the driver `--notes` flow (pusd `ebd69b0`; the full dry lifecycle green
end-to-end; the deposits-index bug found by the dry — the row-10 notes were degenerate, fixed) + THE
REAL CHIPNET REHEARSAL, all CONFIRMED merkle-verified: a fresh N=2 pool (pool cat `c99e0809…`),
genesis `04f50886…` @370869, 16 DISTINCT deposits @370872, the flush `41113e8a…` (66,577 B) @370874
with the root == the offline tree, then **the first N=2 domain-separated post-quantum STARK withdrawal
on a live network** — the m1n2 pair proved in 231 s, the 4-tx chain `e8003246…` → `40c89922…` →
`0e991696…` → `d08892ab…` (358,724 B over 4 txs + the 5,270-B fund), CONFIRMED @370886/370887, 2
payouts of 65,000 sats executed publicly, the W N-insert advanced on chain with both nullifier keys,
the receipt chain complete — both proofs verified by the network. **M1-N IS BUILT, GATED, AND LIVE.**
Next: the tier fleet (§3), then mainnet on the owner's GO. (The m1n4 shape stays bench-proven; a
4-note rehearsal = the same driver with `--n 4`.)

## 3. The tier fleet — 8 pools × k=2

- **Tiers (FINAL — Shape B, the owner's GO 2026-12-10 — the FULL DESIGN STORY)**: the product
  framing settled first ("convenient value storage & transfer", NOT payments — the owner's
  words), then the ladder followed the Tornado Cash anatomy the owner directed. The evolution
  (all recorded): the 1–2.5–5 banknote proposal REJECTED → the 10x-per-tier CashShuffle
  skeleton with the top at the owner's cap → the sub-1M rungs cut on the withdrawal-cost
  evidence → the geometric sqrt(10) mids REJECTED as too low ("I want the DOLLAR values in
  between") → the 1–5–10 banknote mids (half the top rung) → the TC comparison reframed the
  product (TC = 4 pure-10x decades, 0.1/1/10/100 ETH, ~$250–$250k, floor set by the fixed
  withdrawal gas, NO mids — because TC was strictly storage; WE also support wallet transfer,
  so the mids stay) → the top extension (the repeat-deposit fingerprint: without big rungs a
  $20k user must hammer the max rung eight times — a timing/size linkability pattern of its
  own; the top rung is a PRIVACY feature) → **SHAPE B CONFIRMED ("i agree! YES!")**:
  **THE FINAL LADDER (SEVEN tiers) = 10,000,000 · 50,000,000 · 100,000,000 · 500,000,000 ·
  1,000,000,000 · 5,000,000,000 · 10,000,000,000 sats** (= 0.1 · 0.5 · 1 · 5 · 10 · 50 ·
  100 BCH ≈ **$25 · $125 · $250 · $1,250 · $2,500 · $12,500 · $25,000** at ~$250/BCH;
  steps alternate x5/x2). THE STRUCTURE: Tornado Cash's four pure-10x decades (0.1/1/10/100
  BCH — the storage rungs, one per decade, exactly TC-on-BCH) PLUS the owner's dollar-space
  mids between them (0.5/5/50 BCH — the transfer rungs, half the top rung each). THE FLOOR
  = the TC floor (0.1 BCH): the fixed ~$0.33 withdrawal is 1.3% of the note (TC's own floor
  rule — TC ran worse at ~$20–100 gas on a ~$250 floor); the retired 1M/5M rungs carried
  14.5%/4.9% round-trip costs = payments-tier economics, and below the floor the
  CashFusion-class tools are the better fit. THE TOP = 100 BCH ≈ $25,000 (TC's real top in
  dollars was ~$250k — scaled to BCH); anything larger = multiple transactions (the owner's
  cap rule, now applied above the new top). Costs at the new rungs: withdrawal 0.13% at $250,
  0.0033% at $25,000 — value-independent, negligible up high. Amounts compose across tiers;
  a tier = one deployment of the same covenant with a different D (no code change).
- **k — DECIDED BY THE OWNER (2026-12-12): k=3 (8-deposit flush chunks)**. The k-port history:
  the k-parameterization BUILT and gated (PQAI_K_LOG 2/3/4; the k=4 default = the deployed shape,
  73/73 with the outcomes identical to the recorded oracle) — **k=2 is GEOMETRICALLY IMPOSSIBLE on
  the six-worker flush shape** (the 28-level path needs 28 compress-levels at ~1.0M op each; every
  8-level segment ≈ 8.15M > the 8.03M per-input budget; 6+7+7+7 = 27 < 28; the 7/7/7/7 cut blew
  worker 3 at 89.3% + 1 level). **k=3 = 73/73 GREEN** (the flush 66,201 B; w3 89.98%, w4-6 ~89%).
  The owner's Q&A settled the semantics for the record: deposits into a chunk may come from ANY
  wallets (the queue is a shared FIFO pot — that IS the mixing); whoever holds a NOTE SECRET
  withdraws (the depositing wallet is never needed — the payout goes to any address; M1-N carries
  several notes in ONE proof); the ONLY withdrawal restriction = the deposit must be in a LANDED
  FLUSH (in the queue it waits for the chunk to fill; in the tree it is withdrawable FOREVER — the
  cumulative tree carries every landed note under every later root: the wrap gate proves a flush-0
  note withdrawing against root 16). The stranding corner (a dying tier leaves ≤ 2^k−1 queued) is
  relieved by the permissionless top-up: anyone deposits the missing slots — ordinary withdrawable
  notes — and the chunk flushes, landing everyone. No admin key exists anywhere.
- **QUEUE VISIBILITY (the owner's ask 2026-12-12)**: the flush queue is fully public on chain —
  every deposit is a plain tx at the pool's published D-covenant locking and every flush spends
  both state UTXOs, so anyone counts the queued deposits since the last flush (a block explorer's
  address page, a wallet's queue-depth indicator, or the committed `queue-scan.mjs` probe — all
  with nothing but the public lockings + a public electrum; verified against the live m1n2 pool:
  16 deposits counted from the chain alone, queue 0). Deposits until the next flush = 2^k −
  queued. The covenant keeps the same books — the D covenant's commitment binds a hash of the
  whole queue and every flush re-derives it on chain — so the public count and the covenant's
  accounting can never disagree.

**THE LIVE k=3 SELF-FUNDING REHEARSAL — CONFIRMED ON PUBLIC CHIPNET (2026-12-12, the owner's GO).**
The full lifecycle at the production parameters (D 1,000,000 / PHI 210,000 / k=3 / the m1n2 pair):
genesis @371674, 16 chained deposits, flush 0 + flush 1 (both 66,391 B, the roots byte-equal the
offline tree), the 2-note pair withdrawal (the 4-tx chain @371687-371689) — **every size, fee, and
output byte-exact the dry prediction**: fees 395,171 = 1.106 sat/B, the two 790,000 payouts, and
the PROVEN CHANGE OUTPUT 379,299 returned to the withdrawer. The net withdrawer cost = the miner
fees (~400k all-in) — covered by the prepaid PHI with margin, NO operator subsidy anywhere in the
run. The public queue-scan reproduces the pool's books from the chain alone. The full txid ledger
lives in the chipnet100 README; the build-spec row 14 is the stamp.
- **THE SELF-FUNDING FEE MODEL (the owner's order 2026-12-12: "let's make the withdrawal
  self-funding too")** — every fee is prepaid by the users; no operator subsidy exists anywhere:
  - **The deposit leg**: the depositor pays D + f (f = the per-deposit flush share, 10,000 sats).
  - **The flush leg**: the covenant releases BATCH×f per flush; it pays the flush's own miner fee
    (KEEPER_FEE = 70,000) and the SURPLUS goes to a keeper output at an address the flush-runner
    chooses — a permissionless, PAID public duty, funded entirely by the prepaid f's. At k=3:
    8×10,000 = 80,000 released per flush; the keeper surplus = 10,000. Even a self-rescue by a
    stranded depositor costs zero in flush fees.
  - **The withdrawal leg**: PHI is sized to the REAL chain cost (the measured grades: the N=1 chain
    ≈ 203k sats all-in; the m1n2 chain ≈ 400k = 200k/note) ⇒ **PHI = 210,000 flat per note** at
    D = 1,000,000 (the covenant default — PHI must fit beneath D; the demo D = 100,000 could never
    be self-funding and that is disclosed). The mechanics: the withdrawer's own fund tx fronts
    tx0-2's fees, and tx3 RETURNS the PHI release as a CHANGE OUTPUT — proven via the CTX (the CTX
    binds outputs[1..] injectively, so the change is part of the proven statement; the W covenant
    pins no output count and the beyond-T tokenless checks admit it). Net withdrawer cost = the
    chain's miner fees ≈ PHI×N, by sizing. The first run's estimate table is self-correcting: the
    state records the measured {n3, tx3} and the next withdrawal sizes its change from it.
  - **Honest record**: the chipnet rehearsals ran a placeholder PHI (35,000) under-sized against
    the real chain cost (~300k sats of the rehearsal wallet's subsidy in the m1n2 run) — disclosed
    on the research page and corrected in the driver BEFORE the tier fleet.
- **Deployment**: each tier = its own category (its own D + W + ring); the driver is already
  parameterized; a fleet manifest (the registry holds one entry per tier).
- **The honest trade, published**: 8 tiers split deposit volume 8 ways — per-tier anonymity
  grows slower (the CashFusion-accepted cost); mitigated by volume, not code.

## 4. The soundness/extractability write-up (GO item 3) — DELIVERED (2026-12-10)

**`PQAI-SOUNDNESS-AND-EXTRACTABILITY.md` is WRITTEN (this directory). The verdict it reaches:**
- **THE 64-VS-85 AMBIGUITY RESOLVED: the deployed pool's honest quantum level is ~64-bit**
  (the Grover-halved fold1 round, 64.03), NOT ~85 — the 85.33 was the BHT *ceiling* on the
  256-bit digests (an upper bound on what the hashes support), never the achieved level.
  The site's honest-gaps line + the two-pools quantum row are corrected accordingly.
- **Q100 = ROUTE 2, CONFIRMED BY THE WRITE-UP'S COMPUTATION** (route 1 closed twice over:
  the sweep found no shape at classical ≥ 200, and the h=32 BHT ceiling caps any
  single-proof quantum below 100): **parallel repetition (×2, domain-separated) + EVERY
  binding digest widened to h=40 (the 5-element digest)** → λ^Q ≈ **106.7** (BHT-bound,
  6.67 bits of margin over 100), classical ≈ **256**. THE HARD BUILD RULE the write-up
  adds: the BHT ceiling binds at the NARROWEST binding digest in the path — the AIR lanes,
  the wire digests, the FRI commitment digests AND the FS transcript digest must ALL go to
  320 bits, or the ceiling stays 85.33 and Q100 fails. The mandatory λ_IOP re-measure gate
  (params8 --asbuilt on the rebuilt vectors) applies before any published Q100 figure.
- Costs restated at the owner's $250/BCH reference: the withdrawal at Q100 ≈ 250,000–290,000
  sats over 2–3 txs (~$0.63–0.73; the earlier $0.47–0.55 was at $186/BCH).
- External-review priorities (the write-up §6): (1) simulation extractability (assumed,
  not proved — unchanged); (2) the parallel-repetition independence condition; (3)
  BATCHING-PROOF.md + the [ADK]/[Sta21] interface; (4) the re-measured Q100 ledger.

The commissioned scope (delivered in full):
(a) the extraction property statement for the batch-stark IOP; (b) the BCIKS20 Thm 7.2
application (powers batching); (c) the FRI step (BATCHING-PROOF.md's result, restated for
review); (d) **the exact quantum computation of the deployed Z128 set AND the Q100 set** (the
Grover-halved terms per round, the CMS-halving caveat, the BHT digest bound at h=32 and h=40)
— resolving the 64-vs-85 ambiguity in the published record; (e) the assumptions list, plainly.
External review = the owner picks the reviewer or the publication route.

## 4b. The censorship-resistance lens (the owner's standing directive, 2026-12-10 — the TC lesson)

"LET'S BE SURE TO STAY AWARE OF THIS DURING THE REMAINDER OF THE DESIGN PROCESS." The anatomy
of the Tornado Cash attack: OFAC sanctioned the CONTRACT ADDRESSES (Aug 2022); the developers
were prosecuted (Pertsev — NL, 2024; Storm — US, convicted on the money-transmitting count,
2025); the UIs and RELAYERS were seized — while the immutable contracts kept running. TC
died at its EDGES, not at its core. Design consequence for this pool — every remainder-of-
process decision is checked against:

1. **NO relayer, ever** (already cut by the owner) — TC's relayers were the choke point that
   knew user IPs and served takedown targets. Our wallet broadcasts its own action txs
   through public electrum servers; there is no pooled service to seize.
2. **No operator/admin key in any supply or liveness path** (the generation-2+ ruling,
   applied here too) — nothing to demand from anyone, nothing to cut off.
3. **No fee flow to any integrator from the pool itself** — TC's prosecution theory fed on
   relayer fees + the TORN token. Our fees are carved in-proof from the actor's own notes
   (Q100: paid to the pool's own mechanics, miners otherwise). An integrator builds a
   client; they never operate the pool. **THE OWNER'S READ (2026-12-10, near-verbatim):
   "imo, this was THE REAL REASON — they were PROFITING!!"** — and the record backs it: the
   count that landed on Storm was the UNLICENSED MONEY-TRANSMITTING-BUSINESS count (the
   laundering counts hung), a statute that requires a business + revenue; Pertsev personally
   ran a relayer; TORN made the team stakeholders in volume. The code was speech; the FEES
   turned it into a business, and businesses are prosecutable. THE DESIGN RULE THAT FOLLOWS:
   whoever profits from operating a privacy tool becomes its owner in the eyes of a
   prosecutor — this design leaves no such entity to exist. The PQAI flush incentive φ is
   permissionless (any participant flushes any round, sized to cover the flusher's own tx
   costs — a miner-fee analog, no exclusive position, no revenue stream) and there is no
   token, no DAO, no fee percentage, no curated relayer list anywhere in the design.
4. **No single serveable point for the proving assets** — GitHub releases + mirrors (IPFS
   content-addressing is the natural hardening; the site's pending IPFS directive converges
   with this).
5. **The client must be REPLACEABLE, never load-bearing** — the protocol, the tooling, the
   registry, and the witness recipes are published; ANY wallet can implement the pool. One
   implementation being seized or sanctioned never kills the pool. Multiplicity is the defense.
6. **The realistic recognition harm is exchange-level flagging of pool-adjacent outputs**
   (the post-OFAC-TC pattern), not code seizure — the design answer is the fresh payout
   address per withdrawal (already the shape) + the published-protocol posture (a technical
   reference, not a product pitch).

## 5. Order of execution (the next tranches)

1. **The Q100 parameter sweep** (params8.py driver; deliverable: the Q100 set + tables + the
   quantum computation draft) — everything downstream prices against it.
2. **The soundness/extractability write-up** (rests on 1).
3. **The Q100 implementation** (digest widening through AIR/wire/engine; the gates). **THE BUILD SPEC IS WRITTEN AND THE FIRST PROVER TRANCHE IS GREEN — see `PQAI-Q100-BUILD-SPEC.md` (this directory: the exact surfaces, constructions, code-touch list and per-step oracles) and `q100-prover/` (the mirrored working state). The spec records the security finding that forces the in-circuit widening: the LEAF-COLLISION DOUBLE-SPEND — a colliding witness pair spends one deposit twice (the nullifier set burns NF and NF′, not the leaf), so the leaf/node hash collision resistance is a direct theft binder. As of this commit: `perm12` (the official RC_12 + MDS, hand-lifted from the pinned p3-goldilocks) is PINNED 10,002/10,002 against `default_goldilocks_poseidon2_12()`; the Q100 hash family + the Witness5 layer (ROOT[5]‖NF[5]‖CTX[4] = 14 public values) are in; the full t-8 suite still passes.**
4. **M1-N** (on the Q100 base; the calculator re-check at 2^12; the W N-insert branch).
5. **The k=2 covenant rebuild** (independent of 1–4; can interleave).
6. **The 8-tier chipnet fleet rehearsal** (the driver runs the full lifecycle per tier).
7. Mainnet on the owner's GO — no ceremony stands in the way, because none exists.
