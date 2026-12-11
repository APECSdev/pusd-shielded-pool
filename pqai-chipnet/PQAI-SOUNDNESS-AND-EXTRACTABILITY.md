# PQAI Soundness and Extractability — the generation-2 write-up

Status: research; externally reviewable by design. Every λ figure in this document is
**classical bit-security** unless explicitly marked quantum (λ^Q). The quantum figures are
COMPUTED under the cited indicative framework — they are not proved for this protocol, and
nothing in this document claims they are. The measurement oracle is `params8.py --asbuilt`
(zk-verifier-bench `research/pq-stark/design-t8/`), which reads every shape from the 45
committed vectors; the classical table below is its output, re-run for this document.

Companions: `PQAI-GENERATION-2-DESIGN.md` (§4 commissioned this document),
zk-verifier-bench `research/pq-stark/REPORT.md` §T8.6/T8.9 (Track 8's own soundness
summary and caveats), `research/pq-stark/BATCHING-PROOF.md` (the FRI step),
groth16_cashscript `research/pq-pool/SOUNDNESS-T9.md` (the pool covenant lemmas L1–L7).

---

## 0. Summary — the verdict

| set | classical λ | quantum λ^Q (indicative) | binding constraint |
|---|--:|--:|---|
| **Z128, as deployed on chipnet** | **128** (strict reading 127.21) | **≈ 64** | the Grover-halved fold1 round (64.03) |
| **Q100, the generation-2 target** | **≈ 256** | **≈ 106.7** | the BHT digest ceiling at h = 40 (106.67) |

Three conclusions:

1. **The 64-vs-85 ambiguity in the published record is resolved: the deployed pool's
   honest quantum level is ≈ 64 bits, not ≈ 85.** The ~85-bit figure that circulated
   (including on our own research page) is the BHT *ceiling* on a 256-bit digest surface —
   an upper bound on what the hashes can support, not the level the protocol achieves. The
   binding quantum constraint is the halved IOP term: fold1 at 128.06 classical halves to
   64.03, and 64.03 < 85.33. The site's honest-gaps line is corrected accordingly (see §7).
2. **Route 1 — keeping the single-proof shape and re-parameterizing to a quantum ≥ 100 —
   is closed, twice over.** (a) The parameter sweep measured that no (m ≤ 32,
   log_blowup ≤ 13, Q ≤ 128, max_log_arity 1–3) shape reaches classical λ_IOP ≥ 200: the
   FRI fold round binds at its ceiling (fold1 = 128.06 at the deployed shape) and every
   enlargement *lowers* it. A halved-quantum ≥ 100 needs a classical ≥ 200. (b)
   Independently: every binding digest at 256 bits caps the quantum level at the BHT
   ceiling 85.33 < 100, whatever the IOP terms do.
3. **Route 2 ships: parallel repetition (×2, domain-separated) + widening every binding
   digest to 320 bits (h = 40, the 5-element digest).** Soundness errors multiply under the
   stated independence condition; Grover costs add. Combined halved IOP ≈ 128.06, capped by
   the h = 40 BHT ceiling at 106.67 → **λ^Q ≈ 106.7 ≥ 100, with 6.67 bits of margin**;
   classical ≈ 256. Cost, honestly: ~2× proof bytes (~150 KB at the current digest,
   ~170–190 KB with the 5-element lanes) and ~2× verifier inputs — the withdrawal moves to
   ~250–290 KB over 2–3 transactions, ≈ 250,000–290,000 sats at ≥ 1 sat/B (≈ $0.63–0.73
   at the $250/BCH reference). No ceremony, no trusted setup, no migration — a STARK
   re-parameterizes by rebuilding.

---

## 1. Scope and the statement

The pool's withdrawal proof is Track 8's **M1** statement: a zero-knowledge depth-30
Poseidon2-Goldilocks Merkle-membership proof of the note leaf `T(P(NF‖r))` under the
script-pinned ROOT, plus the nullifier derivation and the CTX transaction binding, over a
17-column / 1,024-row AIR. The on-chain verifier is Track 8's layout a′ program (2
transactions, 14 inputs, ~120 KB per withdrawal), run under the pool covenant of Track 9b
(SOUNDNESS-T9 L1–L7: state uniqueness, the SMT nullifier set, ring provenance,
one-nullifier-per-leaf, conservation, withdrawal binding). This document covers the STARK
layer; the covenant lemmas are restated where they interact.

The deployed parameter set (M1, Z128, cap 0 / cap 5 — identical soundness), per the
as-built oracle:

```
rounds (with PoW):  ali 174.94 · deep 155.17 · batch 136.33 · fold1 128.06 · query 128.70
raw (no PoW):        ali 174.94 · deep 155.17 · batch 116.33 · fold1 126.06 · query 104.70
PoW per site:       batch 12 · fold1 2 · query 24   (deployed batch PoW = 20)
λ_IOP = 128.06 (binding round: fold1); λ = min(λ_IOP, 4h) = 128; strict digest 127.21
```

## 2. The classical ledger — what rests on what

- **The binding round (fold1, 128.06) is a plain fold** covered by the DEEP-ALI front end
  ([ADK] Thm 2) directly. The pool's λ does **not** rest on the powers-batching proof.
- The **batching round** (136.33 with PoW 20; 8.33 bits of margin over 128) is a direct
  application of **[BCIKS20] Thm 7.2** (the weighted Johnson-regime curve theorem) —
  published. The remaining FRI step (per-height α′ ladders, degree-a roll-ins) is proved
  in **BATCHING-PROOF.md Theorem 2**, which follows [BCIKS20] Lemma 8.2 step by step.
  That proof is **internally reviewed, not externally** — an explicit review target.
- The **DEEP-ALI front end** (multi-table ALI, the shared ζ, list sizes, knowledge
  extraction, the Fiat–Shamir step) is inherited from **[ADK] Thm 2** and was not
  re-proved; [ADK]'s own analysis defers to [Sta21], which the Track 8 session could not
  read. Narrow interface needed: if the instance is false, the DEEP quotients of at least
  one LDE height have no joint correlated agreement above α0 — an event that precedes the
  α′ draw.
- **Digest term.** λ = min(λ_IOP, 4h) with h the binding digest length in bytes (h = 32
  as deployed): 4h = 128 under the birthday convention; the strict reading of the
  Fiat–Shamir digest term gives 127.21 and caps the deployed set's strict classical level.
  At h = 40 the strict reading is ~159.2 and no longer caps (§4.3).

## 3. The extraction statement

What an accepting proof means, and where the gaps are:

1. **Knowledge content (inherited).** Round-by-round (RBR) soundness with the per-round
   lemmas of Track 8 §T8.6 means: except with the compiled error probability, an accepting
   transcript implies the existence of a trace satisfying the M1 AIR — the depth-30
   Poseidon2 path from `T(P(NF‖r))` to ROOT, the nullifier derivation, and the CTX
   binding. The extraction mechanism is [ADK] Thm 2's knowledge extraction for the
   DEEP-ALI front end. **AIR ⇒ relation is proved row-type by row-type for M1** (T8.6).
2. **Same-bytes replay is excluded directly.** A verbatim replay of a withdrawal proof
   against new outputs fails: CTX is computed over the outputs and is bound into the
   statement; the same proof bytes with changed outputs change every challenge while the
   openings stay fixed, so they are rejected except with negligible probability. The
   transaction families test exactly this on chain.
3. **The gap, stated as it has always been stated: simulation extractability of the
   compiled ZK proof is assumed, not proved.** What is missing is the proof that a mempool
   observer cannot *craft a fresh proof* re-binding someone else's satisfying trace to new
   outputs (a new CTX). ZK holds by construction; FRI-layer hiding is open. This document
   does not close that gap; it is the **primary open item for external review**, and the
   pool record carries it verbatim.

## 4. The exact quantum computation

### 4.1 The framework (indicative, cited)

- **Grover halving.** Grinding (PoW) bits are a quadratic search: g bits classically are
  ~g/2 against Grover. More broadly, the quantum random-oracle analyses of BCS-compiled
  IOPs (Chiesa–Manohar–Spooner, TCC 2019) give **roughly λ_IOP/2** for the compiled
  protocol. The sources label this *indicative only* — "this track neither proves nor
  measures them" — and so does this document. The per-round halving table below applies
  the framework mechanically to the as-built ledger.
- **BHT collision ceiling.** Quantum collision search (Brassard–Høyer–Tapp, with quantum
  random-access memory) finds collisions in ~2^(n/3) on an n-bit hash: an n-bit binding
  digest surface supports at most **8h/3** bits of quantum security (h the digest length
  in bytes). 256 bits → 85.33; 320 bits → 106.67; 384 bits → 128. BHT assumes QRAM;
  without it the attacker is weaker and the ceiling generous — stated in the attacker's
  favor throughout.
- **Parallel repetition under Grover.** Two independent searches compose additively in
  cost: winning both instances costs ~2^(λ1/2) + 2^(λ2/2), i.e. the halved bits **add**.

### 4.2 The deployed Z128 set — resolving 64 vs 85

Applying the halving framework to the as-built ledger (raw term halved + PoW halved):

| round | classical | quantum (indicative) |
|---|--:|--:|
| ali | 174.94 | ≈ 87.5 |
| deep | 155.17 | ≈ 77.6 |
| batch | 136.33 | ≈ 68.2 (raw 58.17 + PoW 10) |
| **fold1** | **128.06** | **≈ 64.03** (raw 63.03 + PoW 1) |
| query | 128.70 | ≈ 64.35 (raw 52.35 + PoW 12) |
| digest term | 128 (strict 127.21) | BHT ceiling 85.33 |

**λ^Q (deployed) = min(64.03, 85.33) = 64.03 ≈ 64 bits.**

The resolution: the ~85-bit figure in the Track 8 caveats ("generic quantum collision
search on either reaches about 85 bits") is a statement about **the hashes** — the ceiling
on any 256-bit digest surface (the SHA-256 commitments and the 4-element Poseidon2-Goldilocks
digests are both 256-bit). It was never the achieved level. The achieved level is the
halved binding round, ~64. The two numbers coexisted in the record as an ambiguity; this
section is the adjudication. **The honest public quantum figure for the deployed pool is
~64-bit (indicative), with the 85.3 BHT ceiling as the bound on what its digests could
ever have supported.**

### 4.3 The Q100 set — route 2, the shipped decision

**Route 1 is closed by measurement twice over** (Summary point 2): the parameter sweep
(q100-sweep, committed in this directory) found no shape reaching classical λ_IOP ≥ 200 —
fold1 is at its structural ceiling and every enlargement lowers it (m = 16 → 115.8;
m = 32 / lb = 13 / Q = 96 → 96.1) — and the h = 32 BHT ceiling (85.33) caps any
single-proof quantum level below 100 regardless. The deployed Z128 geometry is near-optimal
for this protocol shape; the maintainer parameterized it well.

**Route 2: two Fiat–Shamir proofs of the same M1 statement, domain-separated, verified
back-to-back by the script.**

- *The independence condition, stated.* The two transcripts are compiled with distinct
  domain separators, so their challenge functions are independent random-oracle instances.
  Under RBR soundness, a cheating prover must corrupt both instances against independent
  challenges; the soundness errors multiply (classical), and the Grover costs add
  (quantum). This is the standard parallel-repetition condition for FS-compiled
  arguments; if an external reviewer wants it as a theorem rather than a condition, that
  proof is a review deliverable — this document flags rather than asserts it.
- *The digest widening, stated as a rule.* **The BHT ceiling binds at the narrowest
  binding digest in the path.** Q100 therefore widens **every** binding digest to
  320 bits (h = 40, the 5-element digest): the in-circuit Poseidon2 lanes (the AIR's
  digest truncation 4 → 5 elements; the leaf and node widening), the wire digests
  (ROOT and NF carriers, 32 → 40 B), the FRI commitment digests, and the Fiat–Shamir
  transcript digest. Missing any one surface leaves the ceiling at 85.33 and Q100 fails.
  (The 6-element / 384-bit variant — h = 48, BHT 128 — would give full parity with the
  doubled-halved IOP; recorded as the future option, not required for the ≥ 100 target.)

**The numbers.**

| quantity | per proof | combined (×2, domain-separated) |
|---|--:|--:|
| classical λ_IOP | 128.06 (fold1; ADK-covered) | ≈ 256.12 |
| classical digest term (h = 40) | 4h = 160 (strict ~159.2) — no longer binding | ~320 — not binding |
| classical λ | 128.06 (strict reading deficit gone at h = 40) | **≈ 256** |
| halved quantum IOP | ≈ 64.03 | ≈ 128.06 |
| BHT ceiling (h = 40) | 106.67 | 106.67 |
| **λ^Q** | — | **≈ 106.7** (the digest binds; 6.67 bits of margin) |

**The re-measure gate — PASSED (2026-12-10, measured on the as-built Q100 vectors).**
Widening the AIR's digest lanes changes the hash circuit; the per-round terms were re-run on
the Q100 build (`params8.py --asbuilt` over the committed pair vectors, 8/8 byte-model ==
exported-shape). **Measured: λ_IOP 128.06, binding fold1, m=5 — IDENTICAL to the deployed
set's binding round.** The widened circuit (w 17→25, C 53→76, deg 4; the quotient
coefficients grew 94→110) cost only −0.52 in ali (174.42) and −0.23 in batch (136.10);
deep (155.17), fold1 (128.06) and query (128.70) are unchanged. **No PoW bump was needed**
(the +1–2-bit contingency did not trigger), and the per-proof λ RISES 128 → 128.06 (the
h = 40 digest term 160, strict 159.2, no longer caps). The §4.3 table stands as published,
now measurement-backed: combined classical 2 × 128.06 = 256.12; halved quantum fold1
64.03 → combined 128.06; BHT 106.67 binds; **λ^Q ≈ 106.7 ≥ 100 — confirmed by measurement**
(record: `q100-asbuilt8-output.txt` + the vector hashes in `q100-prover/README.md`).

**Costs (measured base, doubled honestly).** The a′ M1 proof measures ~74–79 KB; two
proofs ≈ 150 KB at the current digest, ~170–190 KB with the 5-element lanes. The
withdrawal plan moves from 2 txs / ~133 KB to **2–3 txs / ~250–290 KB**, ≈ 250,000–290,000
sats at ≥ 1 sat/B (≈ $0.63–0.73 at the $250/BCH reference; the earlier $0.47–0.55 figure
was computed at $186/BCH). Each QRY-class verifier input stays under its per-input op
budget; the transaction count grows. **M1-N inherits the Q100 level per statement** — the
same ×2 repetition over the taller 2^(10+log₂N) table. **The λ re-check is now MEASURED
(the as-built M1N100Air, params8 --asbuilt)**: m1n2 λ_IOP **127.92** (query-bound, m=4; ali 174.27,
deep 154.82, batch 135.84, fold1 128.09, fold2 132.90) and m1n4 λ_IOP **126.66** (query-bound, m=3;
ali 174.48, deep 154.66, batch 136.27, fold1 128.63, fold2 133.85); the single-note 128.06 regression
intact; and the BHT 320-bit-digest bound (106.67) still binds both shapes → **the ≥ 100-bit quantum
posture holds for every M1-N shape** (the ×2 DS pair: classical ≈ 2×λ_IOP, the BHT bound binds).

## 5. The assumptions, plainly

1. The Grover-halving view (λ^Q ≈ λ_IOP/2, PoW g → g/2) is the indicative CMS framework,
   not a proof for this protocol; no per-round quantum constants exist in the record.
2. BHT assumes QRAM. Without QRAM the digest ceilings are higher (generous to the
   attacker); every ceiling here is stated at the attacker-favorable reading.
3. Parallel-repetition soundness is asserted under the domain-separation independence
   condition (§4.3); the fully general theorem for FS-compiled arguments is a review item,
   flagged.
4. Simulation extractability of the compiled ZK proof is assumed, not proved (§3.3) —
   unchanged from Track 8; the primary external-review target.
5. BATCHING-PROOF.md is internally reviewed only; the DEEP-ALI front end is inherited from
   [ADK] Thm 2, whose [Sta21] analysis was not read in the Track 8 session.
6. The 5-element digest changes the AIR; λ_IOP re-measure is a mandatory gate before any
   published Q100 figure.
7. λ = min(λ_IOP, 4h) uses the birthday convention; the deployed set's strict reading is
   127.21 classical. At h = 40 the strict deficit disappears (the strict term ~159.2 no
   longer binds).
8. Every λ figure is protocol-level. The pool's covenant lemmas (SOUNDNESS-T9 L1–L7) are
   a separate layer and were reviewed there; the on-chain rehearsal tested the composed
   system end to end (conservation exact, all inputs VM-evaluated).

## 6. What this decides on the ground

- The generation-2 quantum target is **not reachable by re-parameterizing the deployed
  single-proof shape** (closed by measurement); it ships as **parallel repetition + the
  5-element digest**, at λ^Q ≈ 106.7 (indicative) / λ ≈ 256 (classical).
- The Q100 build checklist (contract §1.2) gains one hard rule from this document: **widen
  every binding digest surface to h = 40** — AIR lanes, wire digests, FRI commitments, and
  the FS transcript digest alike — and re-run `params8.py --asbuilt` on the rebuilt
  vectors before publishing any level.
- The site's honest-gaps line: **DONE in source** (commit `ee9b4c3`, 2026-12-10 — the ~64-bit
  adjudication + the gen-2 answer are on `/research/pqai`; the TC-lessons section shipped in the
  same content cycle, commit `55294db`). The deployed pool's quantum figure is **~64-bit
  (indicative)**, with 85.33 the BHT ceiling on its 256-bit digests — the level and the ceiling
  must not be conflated again.
- External review priorities, in order: (1) simulation extractability (§3.3); (2) the
  parallel-repetition condition (§4.3); (3) BATCHING-PROOF.md and the [ADK]/[Sta21]
  front-end interface (§2); (4) the re-measured Q100 ledger once built (§4.3 gate).

## 7. Sources

- zk-verifier-bench `research/pq-stark/REPORT.md` §T8.6 (soundness summary), §T8.9 (the
  post-quantum caveats — the origin of the 85-bit ceiling figure), §T8.10 (sources).
- zk-verifier-bench `research/pq-stark/BATCHING-PROOF.md` (the powers-batching statement,
  Theorem 2, the numbers §6) and `research/pq-stark/design-t8/params8.py --asbuilt` (the
  measurement oracle re-run for this document).
- zk-verifier-bench `research/pq-hash/SPEC.md` §4.5 (the halving heuristic and the BHT
  figures, "indicative only; this track neither proves nor measures them").
- groth16_cashscript `research/pq-pool/SOUNDNESS-T9.md` (the covenant lemmas L1–L7) and
  `research/pq-pool/DESIGN-T9.md` (M1-N, the a′ plan, proof sizes).
- `pqai-chipnet/q100-sweep/` (the parameter sweep that closed route 1) and
  `pqai-chipnet/PQAI-GENERATION-2-DESIGN.md` §4 (the commissioning scope).
- Citations by the labels used in those reports: [BCIKS20] Thm 7.2 (the weighted
  Johnson-regime curve theorem); [ADK] Thm 2 (the DEEP-ALI front end, knowledge
  extraction, the FS step); [Sta21]; Chiesa–Manohar–Spooner TCC 2019 (quantum
  random-oracle analyses of BCS-compiled IOPs); Brassard–Høyer–Tapp (BHT).
