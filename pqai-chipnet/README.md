# PQAI STARK Pool — the chipnet dress rehearsal (2026-12-10)

The PQAI STARK Pool ("Post-Quantum AI" branding, per the owner's 2026-12-10 naming order; formally the
post-quantum pool of the Track 8 STARK verifier + the Track 9b pool design, `DESIGN-T9.md`) ran its full
dress rehearsal ON PUBLIC CHIPNET: genesis → 16 deposits → flush 1 → 16 deposits → flush 2 →
withdrawal 1 (note@root0) → withdrawal 2 (note@root1). Every transaction was VM-evaluated
consensus + standard before broadcast; every confirmation is merkle-verified against the block header;
all fees ≥ 1 sat/B. The full record lives in `pqai-chipnet-state.json`; the two fresh M1 STARK proofs
(the only chipnet-bound proofs in existence for this pool) in `pqai-proof-note{3,20}-root{0,1}.json`.

## The pool (all on-chain, explorer-verifiable)

| | |
|---|---|
| pool category | `0d179635bde95fa48c3e2634987064fa39813d0d4c066590f697581665085660` |
| thread category | `00ccc7d8fb007ada9b2f1995203a16153707639c0dd8d00806daf879eaae418b` |
| genesis (D + W born, no minting NFT) | `f382f41d9cfde05e7efb9b72e66aeb1cfa685f43ea667a04aa1f8cf519c8c9e5` @ block **368908** |
| D-locking (P2SH32) | `aa202299d833c65b4ee79a8a…` |
| W-locking (P2SH32) | `aa20ee567520d2269f0ea7c8…` |
| R (the on-chain STARK verifier engine) | **118 B**, sha256 `defcf408f0120f18…` — a raw scriptPubKey ≤ 201 B ⇒ standard-relayable |
| worker locking | `74539d76aa20b858998f…` (43 B P2S) |

Explorer: `https://explorer.selene.cash/tx/<txid>?network=chipnet` (all probed 200).

## The lifecycle (all CONFIRMED, merkle-verified)

| step | txid | block | size | fee | notes |
|---|---|---|---|---|---|
| deposit round 0 (×16, chained) | `101f9757…` → `3869e569…` | **368911** | 733 B each | 2,000 each (2.7 sat/B) | D-covenant 5.8% op |
| flush 1 (D+W+4 workers) | `aada77dd4c029c725b2a238d9e956be6321456209b415c55a75e42536aed0492` | **368913** | 42,113 B | 50,000 (1.19 sat/B) | root `57fc4121…` = the offline Poseidon2 tree; ring slot 0; workers 87.9/90.5/90.2/65.8% |
| deposit round 1 (×16, chained) | tail `26036148…` | **368914** | 733 B each | 2,000 each | |
| flush 2 | `d18c40d2c2d7acaa9f69e761122fbe903262341d124b0938ae8732602f759e01` | **368916** | 42,113 B | 50,000 (1.19 sat/B) | root `7a99ffde…` → ring slot 1 |
| withdrawal 1 — note 3 @ root 0 | fund `3b7f5a95…` + tx0 `3e4ffb7fa92b27aa46d432fc53b64a7bec89f1ede9afebe4b933cd197ce140a3` + tx1 `e4677590498bf622bfb9a881c41b3f2950e069d69ee2aee35acec9f5fc205d6b` | **368921** | 91,229 + 41,673 B | 100,000 (1.10) + 48,000 (1.15 sat/B) | **a real M1 STARK proof (74,800 B) verified on chain**; QRY inputs ~90.9%; W (nullifier SMT insert) 35.2%; payout 65,000 sats public |
| withdrawal 2 — note 20 @ root 1 | fund `3f817f7b…` + tx0 `d37f2ac6e3626276081c58802c342f88bb2e264efe83e17f4d69fec7c2205ee4` + tx1 `8ab37e5b0aadca45a68d905c1aa458595da747c7e291c468cc492cd573848e98` | **368925** | 91,229 + 41,705 B | 100,000 + 48,000 | second ring root; SMT now carries BOTH keys; W 33.8% |

**Conservation, exact**: W holds 3,100,000 sats = 30 unspent notes × D (100,000) + the 100,000 float;
D returned to its 100,000 float after each flush; the nullifier set holds exactly the 2 withdrawn keys;
the ring holds exactly the 2 flushed roots (epoch 2).

**The proving**: the Plonky3-based `pq-pool-prover` (built from `research/pq-pool/prover`, Plonky3 pinned
at rev `0d803737…`) generates a fresh M1 statement per withdrawal — the explicit witness (nk, r, the 30
Poseidon2 siblings) against the flushed root, with CTX = SHA-256 over tx1's outputs[1..] (the payout).
42–51 s per proof on the apecsdev VM at `RAYON_NUM_THREADS=4` (the 2.5–5.6 s reference figures are from an
unloaded host); verify 21 ms; the vector's public values (root, NF, CTX) were checked against the pool
state before broadcast.

## What this proves on a real network

1. The whole stack (D/W covenants, the 4-worker flush with 41 Poseidon2-Goldilocks compressions computed
   IN SCRIPT, the 118-B R engine, the 2-tx a′ withdrawal) deploys and runs under TODAY's standard relay
   rules — no raised limits, no non-standard lockings, exactly as the regtest POLICY=1 run predicted.
2. A post-quantum STARK proof (hash-only assumptions, NO trusted setup, NO ceremony) is generated for a
   real chipnet statement and VERIFIED BY CONSENSUS on public chain.
3. The nullifier SMT (the double-spend prevention) and the 16-slot root ring (the validity window) enforce
   on real chain: two withdrawals against two different roots, each inserting its nullifier.

## Chipnet deltas from the S4 regtest fixtures (all driver-side, zero reference-source edits)

> **HISTORICAL — the t-8/2026-12-10 rehearsal's parameter set.** The CURRENT driver parameter set is the
> SELF-FUNDING shape (the owner's orders 2026-12-12): D = 1,000,000 (the covenant default — PHI must fit
> beneath D), PHI = 210,000 flat/note (the measured real chain cost: the N=1 chain ≈ 203k sats, the m1n2
> chain ≈ 400k), the proven change output returning the PHI release, k=3 (PQAI_K_LOG), f = 10,000,
> KEEPER_FEE = 70,000. See `q100-engine/chipnet100/README.md` (the fee model) and the gen-2 design §3.

- **D = 100,000 sats** (regtest 1,000,000; the t-8 demo denomination — under-sized for self-funding, which
  is exactly why the rehearsals ran a subsidized placeholder PHI and the correction is documented). The
  withdrawal fee floor forces the denomination: the payout is D − PHI and tx fees must clear the chain
  at ≥ 1 sat/B.
- **HEAD_CARRIER = 90,000** (fixture 200,000; R checks no values) and **PHI = 35,000** (fixture 50,000):
  empirical sizes are tx0 = 91,229 B (11 inputs) and tx1 = 41,673 B (6 inputs) ⇒ tx0 fee 100,000
  (1.10 sat/B), tx1 fee 48,000 (1.15 sat/B), payout 65,000 sats.
- All funding/anchor/carrier UTXOs lock to the ops wallet's P2PKH (signed) instead of the regtest
  P2SH32(OP_1) anyone-spendable fixtures. The deposit's fund input keeps the P2PKH override post-build
  (sign it AFTER the change-output override — the sighash covers the outputs).
- Anchors: two SEPARATE wallet txs ⇒ two separate categories (a shared anchor would have given the
  thread and the pool one category, keeping a live minting baton of the pool category — breaking L1).
- Payouts land on the ops wallet's P2PKH (public, explorer-visible).

## Landmines recorded (new this session)

1. **The electrum scripthash is SINGLE sha256, reversed** — libauth's `hash256` is DOUBLE; using it
   yields a valid-looking-but-wrong scripthash (0 UTXOs, silently).
2. **Sign AFTER every output override** — the BCH sighash covers the outputs; overriding a locking after
   signing invalidates the signature (NULLFAIL).
3. **The P2PKH unlock is `0x41 ‖ sig(64) ‖ 0x41 ‖ 0x21 ‖ pubkey(33)`** — the push opcode LEADS (writing
   `sig ‖ 0x41` produces a malformed OP_PUSHBYTES_65).
4. **The electrum merkle fold hashes INTERNAL-order bytes** — reverse the display-hex txid and each
   sibling before pairing; no final reversal; compare against the header's bytes 36..68.
5. **The electrum socket idles out during long proves** (~50 s) — reconnect + retry per call.
6. `secp.signMessageHashSchnorr` is an instance method in libauth 3.1.0-next.8, not a module export.

## Standing honest record (updated 2026-12-10, the generation-2 directives)

NOT built (unchanged facts): simulation extractability is assumed, not proved; BATCHING-PROOF.md is
internally reviewed only; denominations are FIXED; the anonymity set grows in flush-sized chunks. Both
reports self-label "research, not a leaderboard entry" — the rehearsal changes their deployment
status, not their review status. **No trusted setup exists or is needed anywhere in this pool.**

**The honest quantum level — ADJUDICATED (see `PQAI-SOUNDNESS-AND-EXTRACTABILITY.md`, delivered
2026-12-10): the deployed rehearsal pool's level is ~64-bit against a quantum adversary (128-bit
classical)** — the Grover-halved binding round binds at 64.03; the circulating ~85-bit figure was the
BHT collision CEILING on the 256-bit digests (an upper bound), never the level; the two must not be
conflated. The site's honest record carries the same adjudication.

THE GENERATION-2 PROGRAM (the owner's GOs, 2026-12-10 — see `PQAI-GENERATION-2-DESIGN.md`, the design
contract, and the Q100 sweep committed with it): the S5 relayer is **CUT** (a wallet integration is
the eventual path — not owed); **S6 M1-N multi-note withdrawals: GO EXECUTED — the prover cases (m1n2 106,746 B / m1n4 107,938 B, the mutation sweeps 100% caught, the λ re-check ≥ 100-bit holding for every shape), the engine fit (both grades green: 344,203 B / 360,147 B over 4 txs, the N=1 shapes byte-identical), the W N-insert covenant (the battery green, the pair gates fully green with the live W), AND the driver `--notes` flow + THE REAL CHIPNET REHEARSAL — the first N=2 domain-separated post-quantum STARK withdrawal on a live network, the 4-tx chain CONFIRMED @370887 with the payouts executed — M1-N IS COMPLETE: BUILT, GATED, AND LIVE (pusd `ebd69b0` + the records)**; the extractability/soundness
write-up (carrying the exact quantum computation): **GO**; the deployment target is **5 denomination
pools × k=2 (4-deposit flush chunks)** — the FINAL tier ladder (SHAPE B, the owner's GO — the TC anatomy: four pure-10x decades 0.1/1/10/100 BCH PLUS the owner's dollar-space mids 0.5/5/50 BCH for the wallet-transfer use case; floor = the TC floor 0.1 BCH where the fixed ~$0.33 withdrawal is 1.3%; top = 100 BCH ≈ $25,000, larger values in multiple txs; the sub-10M rungs cut — 14.5%/4.9% round trips were payments-tier economics): **10M · 50M · 100M · 500M · 1B · 5B · 10B sats** (0.1–100 BCH ≈ $25–$25,000, steps x5/x2, SEVEN tiers); the quantum goal is an honest **computed ≥ 100-bit**.

**THE Q100 BUILD — IN FLIGHT (the adjudication closed the decision tree: route 1 — the exact
quantum model — was computed by the write-up and lands under 100; route 2 — ×2 domain-separated
parallel repetition + every binding digest widened to h=40 — is CONFIRMED and building; the naive
re-parameterization route was closed by the tranche-1 sweep measurement — the deployed Z128 geometry
is near-optimal).** The build of record is **`PQAI-Q100-BUILD-SPEC.md`** (the 10-step code-touch
list); **steps 1–6 are DONE and gated, and step 7's MODEL LAYER is DONE with all gates green** (see `q100-prover/README.md` + `q100-engine/README.md`): (1) the width-12
Poseidon2-Goldilocks permutation, crate-pinned by a 10,002/10,002 differential selftest;
(2) the 5-element digest family + the witness layer (ROOT[5]‖NF[5]‖CTX[4]); (3) THE M1 AIR at
width 25 (76 constraints/row) — proven at every level (selftest 0 violations; the exhaustive
single-cell mutation scan 25,600/25,600; the honest statement accepted end-to-end through the real
Plonky3 pipeline with 9/9 targeted mutations rejected; 19/19 wrong-public-value cases rejected);
(4) the Q128 configuration — the 320-bit SHA-256 composite (H40) for the Merkle nodes and the
transcript, the domain-separated challenger (the DS field absorbed before everything else), the
`[u64;5]` lane digest representation (serde's 32-array limit forced it; hashing byte-identical),
and the `s2 qcfg` gate ALL AS EXPECTED (both DS controls prove+verify; the DS cross-checks reject
in both directions; 4 mutations rejected); (5) THE ×2 EMISSION + THE WIDENED WIRE — the p3b-v1
digest codec size-dispatched (32 B = the t-8 byte form, byte-identical, the stored vectors
re-verify; 40 B = the `[u64;5]` lane form, `decode(encode(p))` == Plonky3's own serde tree),
and the `pair` command proving the same statement under ds=0/ds=1 in one run: both round-trips
ACCEPT, the proofs byte-DISTINCT (86,096/85,616 B ≈ 171.7 KB the pair), each REJECTS under the
other's challenger, tamper sweeps 48+48 with 0 accepts, `check` re-verifies 104/0); (6) THE
VECTORS + THE λ RE-MEASURE GATE — the official pair triple regenerated at leaves {0,1,16}
(wseed 0, seed 900, the t-9 precedent; `check` re-verifies all five Q100 vectors: 119 cases,
0 unexpected) and `params8.py --asbuilt` re-run over them (8/8 byte-model == exported-shape):
**measured λ_IOP 128.06, binding fold1, m=5 — IDENTICAL to the deployed set; no PoW bump
needed; the per-proof λ rises 128 → 128.06** (the h=40 digest term 160 no longer caps);
combined classical 2 × 128.06 = 256.12; halved quantum fold1 64.03 → combined 128.06; BHT
106.67 binds → **λ^Q ≈ 106.7 ≥ 100 — the Q100 claim is now measurement-backed** (record:
`q100-asbuilt8-output.txt`). **Step 7 (the engine) — the MODEL LAYER is DONE, all gates green** (`q100-engine/README.md`):
the digest-width-parameterized model layer (h40.mjs + modeln100/modela100) with the t-8 path
kept byte-identical — GATE 1 (the digest-32 regression) GREEN; GATE 2 (the Q100 acceptance)
GREEN: A(ds=0) ACCEPT, B(ds=1) ACCEPT, both cross-DS runs REJECTED (PoW); the wire sizes
measured (PT 8,968 B / FIN 6,144 · L/query 1,008 · PTH/query 3,080 · TBL 312 · ACC 24 ·
G 40); the Rust `dag-ood` at-OOD oracle MATCHes both generations. The step-7 blocker (an
AIR-at-OOD divergence with every upstream input tap-verified) was ROOT-CAUSED to a one-line
Pop width default (32 at digest 40 → the zeta popped one window late; a transcript-hash
oracle pins the digest chain, NEVER the sample position — the new STAP sample tap closes that
class). Next: the engine GENERATORS (genn100/gena100 + the per-input op/budget table), then
the covenant carriers, the gates, and the chipnet re-rehearsal — **mainnet only on the Q100
build, on the owner's GO.**

## Files

- `chipnet-pqai.mjs` — the driver (phases: setup | genesis | deposits | flush | withdraw | status;
  state-checkpointed, idempotent re-runs). Runs from `groth16_cashscript/research/pq-pool/chipnet/`
  importing the reference modules verbatim.
- `pqai-faucet-claim.mjs` — the chipnet.bch.ninja PoW faucet claimer (22 claims funded the rehearsal).
- `keygen.mjs` — the ops wallet generator (the wallet itself: `.secrets/pqai-chipnet-ops.json`, mode 600,
  never in the repo).
- `pqai-chipnet-state.json` — the full pool state (categories, outpoints, notes with their lane secrets,
  roots, keys, every txid).
- `pqai-proof-note{3,20}-root{0,1}.json` — the two chipnet-bound M1 proofs (vk + proof + public values).

## Reproduce

```
# on the apecsdev VM, from groth16_cashscript/research/pq-pool/chipnet/:
~/bin/node chipnet-pqai.mjs --secrets pqai-ops-wallet.json --state pqai-chipnet-state.json setup
~/bin/node chipnet-pqai.mjs ... genesis          # builds R from vector 0 + the fresh categories
~/bin/node chipnet-pqai.mjs ... deposits          # ×2 rounds
~/bin/node chipnet-pqai.mjs ... flush             # ×2
~/bin/node chipnet-pqai.mjs ... withdraw --note 3  --root 0
~/bin/node chipnet-pqai.mjs ... withdraw --note 20 --root 1
```

The prover: `cargo build --release` in `../prover` (Plonky3 git-pinned at `0d803737…`; the build fetched
from GitHub this session — the `--offline` cache had been cleaned).
