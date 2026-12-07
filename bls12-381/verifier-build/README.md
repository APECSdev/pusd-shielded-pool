# The BLS12-381 on-chain verifier under OUR ceremony VK — the build gate (2026-12-07)

The migration-pipeline step 4 tranche: the **role-2-shaped BLS12-381 Groth16 on-chain
verifier built and gated under OUR three-slot ceremony key** (`pool4_bls_final.zkey`,
sha256 `757882beff8eeca3299f1aabf84d3eb432e29f1266daf5d9873e170d23c919c4`; the
ceremony record: `docs/BLS12-381-CEREMONY-PACKAGE-2026-12-07.md` in hushyourmoney).

## The shape choice — RESOLVED by measurement + review status

| candidate | VM rules | shape | status |
|---|---|---|---|
| **`chunked/bls12-381/bls-native-sound`** | **current bch-2026** | **ONE standard tx, 4 P2SH32 inputs, same 81-B redeem** | **reviewed 2026-10-26 (independent), proof-point validation + domain checks** — CHOSEN |
| `chunked/bls12-381/sound-si-gls` | the PROPOSED bch-spec VM (100,000-B scripts, `(10000+len)×800` budget) | ONE input | reviewed but **undeployable on current consensus rules** — the future |
| the grouped-residue form (`chunked/grouped`) | current | 3 txs / 26 inputs / 204,424 B / 160.95M op | cheaper per the Nito-handoff numbers, but NOT the one-program role-2 shape the pool hook rides |

The role-2 target is `bls-native-sound`: one program P2SH32, four inputs sharing one
redeem, the hook rides role 2 exactly as the deployed BN254 `bch-groth16-bn254-sound-native`
does (27,624 B / 3 inputs / 20.72M op). The BLS premium, now measured under a REAL proof:
**score 36,245 vs 27,624 BN254 (+8.6 KB), op 25.92M vs 20.72M (+25%), inputs 4 vs 3** —
the price of the 381-bit curve on current BCH.

## The port: `math.mjs` goes VK-parametric (the BN254 `BN_VK_FIXTURES` pattern)

The bench pinned a TOY VK (α=3·G1, β=5·G2, γ=7·G2, δ=11·G2, IC=(2,4,6)·G1) whose
trapdoor let it synthesize arbitrary proofs (`synthetic()`/`mint()`/`fxSpec()`). Under
a ceremony key no trapdoor exists, so:

- `BLS_VK_FIXTURES=<file>` loads a `{vk, fixtures}` file — the vk in snarkjs
  verification-key JSON form, the fixtures in snarkjs proof form — both converted to
  noble points at load and **every fixture re-proven by the in-file pairing check**
  (`groth16Holds`, the import-time assert loop).
- `synthetic()`/`mint()` **throw** under the file path — no junk proofs can be minted
  accidentally; the liveness mints must come from the real prover (the BN254
  `gen-sweep-proofs` pattern — the NEXT tranche).
- The identity fixtures (A/B/C = O) are unrepresentable in this affine encoding and
  are skipped under the file path (`IDENTITY_FIXTURES = []`).
- **Unset = the toy VK, BYTE-IDENTICAL to before** — verified by the sha regression
  below (the port changes no toy byte).
- Everything downstream was already VK-parametric by construction: `VK_ENCODING`
  (the transcript tag `SIGLS-BLS-NATIVE/1 ‖ sha256(VK_ENCODING)`) → `VKC` (the δ
  trajectory + the R constants) → `Rconst'` — all recompute under the loaded VK and
  are re-asserted at import against noble.

`mkfixtures-bls.mjs` builds the fixtures file from the snarkjs ceremony artifacts
(snarkjs writes uppercase `IC`; the bench reads lowercase `ic` — normalized in the
converter). The name mapping (every bench slot ← a REAL pool proof):

| bench slot | pool fixture | public inputs (merkleRoot-class n0, actionHash-class n1) |
|---|---|---|
| `committed` | transfer | the build smoke + the red-team honest base |
| `proof1` | shield | the cross-proof/staple mixes |
| `dense` | unshield | the honest-transaction control |
| `zero` | transfer2 | |
| `max` | deposit | |

## The run (all on `apecsdev-namecheap` `/root/bls-test/`, the standing BLS work host)

1. **The 5 real proofs** under `pool4_bls_final.zkey`: `snarkjs wtns calculate` →
   `groth16 prove` → `groth16 verify` per fixture — **all 5 "OK!"** (the VPS proves
   the 247,128-constraint circuit in ~8 s per fixture). Artifacts: `proofs-bls/`.
2. **The toy-path regression**: `node build.mjs` (no env) → R 81 B
   `37fb7c1c…`, program 6,465 B `e6fcc3d9…`, **byte-identical to the pre-port
   outputs** (sha-compared) — the port is provably non-invasive.
3. **The fixtures file**: `node mkfixtures-bls.mjs verification_key_bls.json
   proofs-bls our-bls.fixtures.json`.
4. **THE BUILD GATE**: `BLS_VK_FIXTURES=our-bls.fixtures.json node build.mjs` →
   builds twice byte-identical, the REAL transfer proof accepted by every input in
   consensus + standard, a tampered state rejected.
5. **test-protocol.mjs**: 5/5 fixtures — n_q 87/87/89/87/90, every `true == computed`.
6. **check.mjs** (WIT=committed,proof1,zero,max): all VALID both modes; **min margin
   6.31% standard** (the ~6.2% class floor, matching the bench's own 6.18% sweep
   minimum).
7. **redteam.mjs**: **63/63 as expected** (the 57 bench red-team runs + controls;
   owner checks 45 ok / 0 missed) — claims tampering, canonical aliases (+p aliases,
   nibble 0x10), off-curve/negated points, B off-twist/not-in-G2, cross-proof B,
   input stapling — every class rejected; the honest controls accepted.

## The measurements under OUR VK (the real transfer proof, n_q 87)

| | |
|---|---|
| R (the identical redeem of all 4 inputs) | 81 B, sha256 `5711780edf920a50ee9d95c32b125af1e53d178a37aa6d71702b4fb7edc0a798` |
| program (shared, loaded by R from two carriers) | 6,465 B, sha256 `0cf7d5e4852142999c0b61bfaf322e0809a94459b8d4ab93cac2dd865ac2eb97` |
| program P2SH32 locking | sha256 `fc3c2d3f1e27f0ddc7b4ae9d52530e66d1e3423ef071098c70464bad09428ab2` |
| unlocking per input | 8,413 / 9,755 / 9,720 / 8,025 = 35,913 B (each ≤ 10,000; standard) |
| transaction | 36,105 B standard (well under the 100,000-B cap); score 36,245 |
| op-cost, standard | 5,290,286 / 7,323,908 / 7,291,393 / 6,019,920 = 25.92M |
| margins, standard (consensus) | 21.78% / 6.54% / 6.63% / 6.71% (22.64% / 6.77% / 6.86% / 6.97%) |
| degree bound | deg D 243, n_q ∈ [44, 116], ε ≈ 2^−247.9 |

## Files here

- `math.mjs` — the ported bench math module (full source; the bench working copy lives
  in `groth16_cashscript/chunked/bls12-381/bls-native-sound/` on the VM + the VPS).
- `mkfixtures-bls.mjs` — the snarkjs→bench fixtures converter.
- `build.json` — the full build record under our VK (deterministic; rebuild with the
  recipe below reproduces it byte-for-byte).
- `redeem.hex` / `program.hex` — the on-chain artifacts.
- `redteam-report-ourvk.json` — the 63/63 report.
- `our-bls.fixtures.json` — the `{vk, fixtures}` file (all public data: the VK + the
  5 real proofs + their public signals).

## Reproducibility (on the VPS)

```bash
cd /root/bls-test/g16cs-bench/chunked/bls12-381/bls-native-sound
node build.mjs                                            # toy path — must reproduce the pre-port shas
node mkfixtures-bls.mjs /root/bls-test/verification_key_bls.json /root/bls-test/proofs-bls /root/bls-test/our-bls.fixtures.json
BLS_VK_FIXTURES=/root/bls-test/our-bls.fixtures.json node build.mjs      # THE BUILD GATE
BLS_VK_FIXTURES=… node test-protocol.mjs
BLS_VK_FIXTURES=… WIT=committed,proof1,zero,max node check.mjs
BLS_VK_FIXTURES=… node redteam.mjs redteam.json redteam-report-ourvk.json
```

## THE LIVENESS SWEEP UNDER OUR VK — 64/64 GREEN (2026-12-07, the same day)

The gen-sweep-proofs pattern executed: under a ceremony key no trapdoor exists, so the
sweep mints REAL proofs with snarkjs from seeded-random witnesses and measures the true
distribution.

- **`gen-sweep-inputs-bls12381.mjs`** (the repo `bls12-381/` dir): 64 seeded (`sweep-bls-v1a`)
  random transfer-class witnesses — conservation-exact, randomized value splits + ownerPub +
  nk + rho/r secrets per case; the tree/actionHash machinery verbatim from the 5-fixture
  generator.
- The VPS driver minted **64 proofs** under `pool4_bls_final.zkey` (`wtns calculate` →
  `groth16 prove` → `groth16 verify` — every case snarkjs-verified "OK!", ~9 s per case).
- **`sweep-ours-bls.mjs`** (the bench-side runner, under `BLS_VK_FIXTURES`): every proof
  through the real bch-2026 VM both modes.

**RESULT: 64 cases, 0 failed** — every proof valid consensus + standard, every unlocking
≤ 10,000 B, every tx ≤ 100,000 B. **n_q range 81..101** (the toy sweep's forced extremes
[44, 116] stay unreachable under a ceremony key — the honest limitation, the BN254
REVIEW.md §6 class). The minimum margins across the 64-proof sample:

| input | min standard | min consensus | at case |
|---|---|---|---|
| 0 | 19.81% | 20.69% | sweep #42 |
| 1 | 6.32% | 6.55% | sweep #19 |
| 2 | 6.28% | 6.51% | sweep #3 |
| 3 | **6.25%** | 6.51% | sweep #16 |

The ~6.25% standard floor is stable across the toy sweep (6.18%), the 5-fixture check
(6.31%), and the 64-real-proof sweep — the class floor under any key. The op-cost spread
across random statements is wide (input 0: 1.29M..5.29M op — the GLS nibble work varies
with the statement), all inside budget. Report: `ours-sweep-report.json`.

## THE ROLE-2 HOOK PORT — THE FIRST HOOKED BLS POOL ACTION ACCEPTED (2026-12-07, the same day)

The pool rules now ride the BLS verifier — the `v3-graph-pin` pattern executed against
this bench, ported from the deployed, red-teamed BN254 v3.1 implementation
(`wip-role2-hook/pool-hook.mjs`, byte-identical logic):

- **`script.mjs` (the bench edits)**: the `COVENANT` mechanism (`setCovenant`, inert
  unless registered — stock builds stay byte-identical) + the injection in the HEAD
  right after the statement section — `n0`/`n1` are decoded, range-checked named items
  there, exactly the BN254 hook's documented precondition; the BLS head's exact-FRAME
  `arrangeAll` needs the hook's spent `k0`/`k1` copies dropped at the call site (the
  BN254's dynamic tail cleanup absorbed them) + the **pool pin in `buildR`**
  (`POOL_NULLDATA_HASHES`: TXINPUTCOUNT NIN+2 and the two walk-locking SHA256 pins;
  the same-locking loop still covers the program inputs only).
- **`pool-hook-bls.mjs`**: the hook port — `STATE_INDEX = 3` (the BLS's last program
  input carries the state NFT), the 4w walk pins at 4/5, the 3-out carrier (201 B),
  everything else 1:1 (the 11 checks, the D0 position discipline, the deposit tag,
  the actionHash REVERSEBYTES dance, the payout rules).
- **`walk-scripts.mjs`**: the parametrized port — `{state: 3, walkA: 4, walkB: 5}`
  indexes (BN254 defaults preserved unset); the SMT walk core is curve-independent.
- **THE SIX-INPUT SHAPE** (the BLS premium: 4 miller-chunk carriers vs the BN254's 3):
  `[fuel0-tagged, fuel1-tagged, plain-step@2 (tokenless, burn-by-omission),
  state-NFT@3, walkA@4, walkB@5]` → out0 = the 201-B carrier, out1 = the new state,
  out2 = the payout (unshield only).
- **THE POOL BLOB LAYOUT** (the measured fix): the stock blob split put the +624-B
  hook's part-1 growth on input 2 → **10,407 B > the 10,000-B cap** (measured). The
  pool layout (`NATIVE_PLACE`, the bench's own override — `layout.json` untouched)
  adds a THIRD carrier and pins part 1 at 2,200 B: `[4229, 2200, remainder]` on
  inputs 1/2/3 — every unlocking under the cap in both plain and hooked builds.

**THE SMOKE (fixture `committed` = the transfer, the REAL ceremony-key proof)**: the
six-input tx (54,385 B; unlockings 8,500/9,842/9,771/8,775/8,445/8,425 — all ≤ 10,000)
**ACCEPTED on every input, consensus AND standard, `verifyTx` VALID both modes**.
Margins at the fixture: input 0 21.6/22.3%, inputs 1-3 6.9/7.0/14.1% std (7.2/7.0/14.4%
cons), the walks 36-38%. **The tamper control BITES**: a flipped state-commitment byte
dies at input 0 (check 5, the OP_VERIFY) — the hook is live, not vacuous. The walk
scripts verify the REAL fixture SMT data end-to-end (the overnight metadata's
sibsA/midRoot/sibsB — 4.2M op each, ~38% margin).

| artifact | value |
|---|---|
| plain program (pool layout) | 6,475 B, `d4f476e2…` (R 93 B `d9ca2cdb…`) |
| **hooked program** | **7,089 B, `8df202bc…` (+624 hook bytes)** |
| hooked R | 168 B, `bc3f0b1a…` (the pool pins; stock 81 B) |
| program P2SH32 locking | `9964dc1a…` |
| walk scripts | A 278 B / B 291 B (P2SH32 wraps 35 B) |

## THE ACCEPTANCE SUITE — 29/29 GREEN (the same session; the v3.1-class bar cleared)

`pool-test-bls.mjs` — the port of the deployed v3.1 suite (`pool-test-v3.mjs`): **29/29 match
expectation** under the ceremony VK, every class dying at the RIGHT layer:

- **4 controls ACCEPT at input 0** (the transfer pv=0 / shield pv=250 / unshield pv=400 with
  the payout branch / DEPOSIT pv=125 onboarding): 5.35–5.40M op — the head + the hook + the
  full GT-GLS pairing work all pass on real ceremony-key proofs.
- **2 walk-script honest evals ACCEPT** (inputs 4/5's own scripts: 4.33M/4.35M op).
- **21 rejection classes REJECT**: the carrier tampers ×5 (newRoot/pv/sign/nf0/cm2 — the
  hook's SHA256-over-carrier vs n1, ~536k op), the state/out1 classes ×5 (wrong category /
  wrong stored root / out1 category / forged commitment / wrong amount, 512–543k), the payout
  rules ×2, the deposit-tag classes ×5 (tokenless fuel, wrong tags, THE THEFT replay,
  asymmetric tags), the v3 nullifier-set classes ×3 (the REPLAY + the nullSetRoot half at
  walkA 4.33M; the finalNullRoot half at walkB 4.35M — role 2 accepts by design, the
  two-script pin), the GRAPH shape pin (a 5-input tx dies at 10.6k op) + the 4w hash pins ×2
  (16.0k/16.8k).

**THE STRUCTURAL FACT the suite's first run measured (12/29 → the diagnostic)**: the BLS
hook's injection sits in the **HEAD** (role 0 = input 0, right after the statement decode),
NOT role 2 — the honest-but-hookless evaluations at input 3 ACCEPTED every mutation at the
honest op count, while the smoke's tamper control had already died at input 0. The BN254
v3.1 rode the hook in role 2's body; the BLS port enforces the SAME global-introspection
checks at input 0's evaluation — cryptographically equivalent (every input must validate for
the tx; the checks read the whole tx), a different enforcement point. `STATE_INDEX = 3`
in `pool-hook-bls.mjs` names where the state NFT RIDES (the introspection target), not
where the hook code rides. The layering is now measured end-to-end: the R pins fire first
(10–17k op), the hook's checks ~512–543k, the head's pairing work after, the walks' own
scripts at 4.33M.

## THE POOL-SHAPED GATES — ALL THREE GREEN (the same session; chipnet-readiness CLEARED)

**1. The funded-scenario sweep — 64/64, 0 failed** (`pool-sweep-bls.mjs`): the 64 seeded
snarkjs-minted transfer-class proofs, each spent as a REAL six-input pool action (the tagged
fuel pair, the tokenless step, the state NFT, the two walks — the per-case SMT walk data
derived from the empty root with the fixture generator's own 4-check discipline). All inputs
ok both modes, all unlockings ≤ 10,000 B, all tx ≤ 100,000 B; n_q 81..101; **min margins:
input 0 19.48% std (#42) · input 1 6.71% (#19) · input 2 6.35% (#3) · input 3 13.73% (#16) ·
the walks 36.26/35.71%** — the ~6.3% class floor consistent with the unhooked sweep's 6.25%.
Report: `pool-sweep-bls-report.json`.

**2. The extended red team — 68/68 as expected, owner checks 45/45** (`pool-redteam-bls.mjs`):
the stock battery VERBATIM (controls, pins, layout, program, constants, transcript, statement,
quotient, claims, canonical, points, staple), every case's tx carrying the honest pool
envelope so the adversarial proof meets the honest rest — every class REJECTS at the right
owner; PLUS the 4-class walk-tamper surface: a walkA sibling flip (the 0-walk root breaks,
input 4 rejects), a walkB sibling flip (input 5), the pinned midRoot flip (inputs 4+5 — the
emit pin), the swapped walk unlockings (the P2SH32 mismatch). Report: `pool-redteam-bls-report.json`.

**Two measured findings en route:**
- **THE PAYOUT DUST RULE (the real-ops constraint)**: the unshield's public payout must carry
  ≥ 1,000 sats — the 546-sat shape (the stock suite's per-input convention) dies at the
  TX-LEVEL token checks (`verify`), never at the scripts; the suite evaluates inputs only, so
  this red team's honest-unshield control was the FIRST full `verify` of the payout shape —
  and it caught the floor. The deployed v4h ops already paid 1,000-sat payouts; the BLS op
  tooling must do the same.
- **the `pushesFor` trap**: `transaction.mjs` embeds the ON-DISK STOCK blob in its pushes —
  the pool harnesses must build witness pushes via `prove(fx)` + `txPushes(w, hookedBlob)`
  (the first sweep run failed all 64 at the statement split until this was measured).

## What remains (the next tranches, in pipeline order)

1. **The deploy/op tooling port** — the v3.1-era chain tooling (`pool-deploy-role2-v3.mjs` /
   `pool-refill` / `pool-op-role2-v3.mjs`) adapted to the BLS six-input shape: the anchor →
   mint → deploy chain, the walk-UTXO funding at the P2SH32 wraps, the lock/action pattern,
   the electrum broadcast + the wallet funding.
2. **The chipnet dress rehearsal** — the deployment + the first REAL pool action on chain →
   THE MOMENT (the user sees the BLS prover valid on chipnet with their own eyes) → then
   mainnet on the user's GO (the EF-disclosure gate holds at the final deploy cut).
