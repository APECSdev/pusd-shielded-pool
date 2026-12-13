# bench-multi6 — the working bench for the multi-asset covenant port (the fee-from-pool generation)

**Status: THE BUILD IS GREEN (2026-12-10) — three action classes validate the FULL program on
the real BCH-2026 VM in BOTH modes (consensus + standard), and the first four tamper gates bite.**

The LIVE working copies run on the ceremony VPS at
`/root/bls-test/g16cs-bench/chunked/bls12-381/bls-native-sound/` (the compute host — `node` v22,
`@bitauth/libauth` from the bench's own node_modules). This directory is the committed MIRROR
(the record); `script.mjs` + `walk-scripts.mjs` are the FULL files as they run (the multi-asset
deltas are additive + env-gated: `POOL_TXIN_RANGE` and the `walkCore` export — stock builds stay
byte-identical).

## The measured build record (the first green run)

```
plain:  program 6,475 B  73f3bd53f4d09889fb8037addf58f09569413cd146277dbbd2582bf12ff32e4d, R 93 B
hooked: program 7,563 B  4a209b8e5fb75a2e36e57d232f032da00930b7966939d08649982f44de852ba3,
        R 170 B 093dd2532578149975119e35ff0b8a9da2f9a6f17b9c13e7be5e778abacfe448,
        locking sha256 d99614857607cbc8d1c7e8eb2333dfb4caecf81d7c2bf41cd369dda96a757b67
walks:  A 278 B (wrapped sha b56944a1c1fa…), B 291 B — the ONLY delta from the deployed: the 210-B carrier pin
H-lock: 38 B (wrapped sha d4594916cfec…) — the state-pin covenant (<3> UTXOTOKCAT <catMutable> EQUALVERIFY)
```

| smoke (the action class) | shape | consensus | standard |
|---|---|---|---|
| transfer-fee (pv=0, bch=the fee — the zero-user-IO carve) | 7 in / 8 out | **VALID** (head 5,352,917 of 6,911,200 op) | **VALID** |
| deposit-SPAWN (pv>0 in — the user's signed deposit, the introspection binding, the spawned holdings) | 8 in / 9 out | **VALID** (head 5,498,437 of 7,487,200) | **VALID** |
| unshield (pv>0 out — the tokH legs + the payout) | 8 in / 10 out | **VALID** (head 5,381,670 of 7,064,800) | **VALID** |

The tamper gates (all rejected): the state-commitment flip (check 5); **the float over-carve —
1 sat beyond the proof-declared bchAbs (the exact-equality fee carve)**; **the wrong-category
deposit (the introspection binding)**; **the payout overpay (the wrong-unshield pin)**.

## THE ACCEPTANCE SUITE (2026-12-10 — GREEN): seven positive class shapes + 21 rejection gates

`pool-test-multi6.mjs` = the one-command acceptance gate (all five action classes + the full
rejection battery of the design §6). The record of the green run:

| the positive class shape | shape | verdict |
|---|---|---|
| transfer-fee (E) | 7 in / 8 out | VALID ×2 |
| **multi2 (E, two note categories in one proof, zero-flow)** | 7 in / 8 out | VALID ×2 |
| **bch-topup (T, the BCH sentinel slot moves value in-proof)** | 8 in / 9 out | VALID ×2 |
| deposit-SPAWN (DS) | 8 in / 9 out | VALID ×2 |
| deposit-SPAWN + change (DS, the outCount upper bound) | 8 in / 10 out | VALID ×2 |
| **deposit-EXISTING (DE, the holdings grow)** | 9 in / 10 out | VALID ×2 |
| unshield (U) | 8 in / 10 out | VALID ×2 |

The 21 rejection gates (all bitten): the state flip; the float over-carve; the wrong-category
deposit; the payout overpay; **the DC completeness kill (a deposit-class carrier at count 7)**;
**the spawn-vs-existing confusion (the DE shape with the user's input at in7)**; the walk theft;
the float redirect; the dust-pair tamper; the tokH' sats skim; **the unshield-at-7 / topup-at-7 /
transfer-at-9 count confusions**; the carrier cm0/nf1 tampers; the state-NFT FT smuggle; the
walkB target flip (finalNullRoot); the payout/tokH' wrong categories; the spawned-holdings
underpay; the graph TXIN range (6 and 10). Gates 5 and 12 verified at BOTH layers — the
harness's conservation check AND the script-level pins (`probe-dc-pin.mjs`: the DC kill and
the T count pin each reject the program input independently).

Two harness discoveries en route: **libauth's verifyTx enforces sats conservation** (the
"sum of output values exceeds inputs" check — an extra safety layer beyond the scripts; the
DS+change smoke had to fund the tokH' sats from the user's input to balance), and the
token-validation rule fires BEFORE the scripts for the category/amount tampers (the rejection
is what matters; the pin-level attribution is proven by the gates that only the scripts can see).

## THE RED TEAM (2026-12-10 — GREEN): 68/68 as expected, 45/45 owner checks

`pool-redteam-multi6.mjs` = the stock scenario battery (the pool-redteam-v3/bls pattern) re-pointed
at the hooked multi-asset program under the three-slot chain's multi6 VK — the case list VERBATIM
(controls, pins, layout, program, constants, transcript, statement, quotient, claims, canonical,
points, staple, walks), every scenario riding the honest SEVEN-input pool envelope (the four
R-locked dust, the state NFT, the two walks, the H-locked float) so the adversarial PROOF is tested
against the honest rest of the pool tx. **68/68 as expected; the 45 owner checks (the input that
must specifically reject) all pass, 0 missed.** Both positive controls accepted: the transfer-fee
envelope AND the unshield with its own envelope (the U-class legs: the tokH H-input at index 7 +
the payout). The adversarial classes: the pin/layout/program/constants/transcript/statement/
quotient/claims/canonical/points/staple tampers all die in the graph/head (input 0 rejecting);
the walk tampers die in the walk scripts (inputs 4/5). Report: `pool-redteam-multi6-report.json`.

## THE LIVENESS SWEEP (2026-12-10 — GREEN): 64 cases / 0 failed, n_q 81..107

`gen-sweep-inputs-multi6.mjs` (repo `bls12-381/`) mints 64 random honest scenarios — the fee
carve (38), the two-category zero-fee multi2 (13), the BCH topup (13) — mirroring the fixture
generator's witness building exactly; the proofs mint under the FINAL ceremony chain
(`pool-multi6_bls_final.zkey` + the frozen wasm, ~3.3 s each, 64/64 rc=0). `pool-sweep-multi6.mjs`
spends each as a REAL seven-input pool action on both VMs. **64 cases, 0 failed; the quotient
spread n_q 81..107.** Min margins: input 1 **6.92% cons / 6.66% std** (the executor budget class —
the same ~6% design margin as the single-asset generation's 6.00/6.45), input 2 6.57/6.31, the
head 19.84/18.91, the walks 38.18/36.26, the H-float 98.13/97.72, the class legs 99.69.
**The sweep's measured modeling lesson: the fee-carve float is sized PER CASE** (fIn = fee +
a 2000-sat buffer) — the first run's fixed 5000-sat float minus a large fee dropped below the
standard dust floor (7 cases, all consensus-VALID, standard-only dust rejections); the production
op tooling must size the float = the measured fee + the buffer (exactly what the op port does).
Also measured: the multi2+fee combination is INEXPRESSIBLE under honest conservation (the fee
needs a BCH-sentinel slot; two in-notes can hold one token category + the sentinel) — the
generator's JS conservation pre-check caught the first draft's shape; the honest two-category
action is the zero-fee multi2 (the fixture's shape).
snarkjs CLI note: `groth16 fullprove <input> <wasm> <zkey> <proof> <public>` — the WASM comes
BEFORE the zkey; the input JSONs must carry NO extra fields (the witness calculator rejects
unknown signals: "Too many values for input signal …").

## THE ENVELOPE REVISION BENCH + THE DEPLOYED RECORD (2026-12-13 — GREEN, then LIVE)

`pool-hook-multi6-env.mjs` (the M-env hook block: presence + shape pinned on input 6's
unlocking) + `envelope-multi6.mjs` (the envelope constants) + `pool-build-multi6-env.mjs` /
`pool-deploy-multi6-env.mjs` (the env H-locking + the envelope-revised hooked program + the
BUILD-RECORD output the client generator consumes). All four tranches GREEN on the real
bch-2026 VM in BOTH modes:

- **Tranche 1/1b — the full class matrix + the envelope:** all seven positive shapes (E
  transfer-fee, E multi2 zero-flow, T, DS, DS+change, DE, U) with the envelope push ACCEPTED
  + the 21-gate original rejection battery + the 6-gate envelope battery across classes
  (presence/magic/tail/version/push-smuggling REJECTED, content swap ACCEPTED — the opacity
  window).
- **Tranche 2 — liveness + red team:** the 64-case sweep 64/64 with the packet push on every
  float (envelope op cost 0.5% of the float budget, 99.50% margin; the original margins
  byte-stable) + the red team 73/73 (the full stock battery re-verified against the revised
  program, 45 owner checks 0 missed, + the 5-case envelope section).
- **Tranche 4 — the DEPLOYED build record:** `pool-build-multi6-env-a7c68a3c.json` — the
  chipnet env pool `a7c68a3ced4e…` @ block 372,625 (deploy `a606d2be…`, 733 B): the deployed
  program blob 7,671 B sha256 `f8601793…`, R 170 B, the walks = the deployed generation's
  construction (category-pinned: walkA `aa20e0144cf3…`, walkB `aa20e7d68f83…`), the env H
  `aa20ef09ddba…`, the envelope pins (payload 605, float unlocking 653, header `4d5d02`,
  magic `NE02`, ver 1) — the provenance of nito.cash's generated program-env.js.

DEPLOYED + ACCEPTED END-TO-END (the receipts:
`hushyourmoney/docs/MULTI6-ENVELOPE-ACCEPTANCE-2026-12-15-NITO.md`): the pool is live as the
Nito wallet's chipnet default; the eight-leg wallet acceptance PASSED (DS `b7ac09c4…`
@372,651 → DE `5e37bb89…` @372,654 → T `6c678998…` @372,657 → E `1233c076…` @372,661 → U
`b01f96ef…` @372,665 → breceive → THE DESTRUCTIVE-RESTORE WIPE → bcheck); the m6Outbox is
RETIRED. Every txid + block re-verified on chain by Hush (chipnet.bch.ninja); the DS's
input-6 envelope decoded byte-for-byte (653 B, exactly the pinned wire).

## The run recipe (VPS)

```bash
cd /root/bls-test/g16cs-bench/chunked/bls12-381/bls-native-sound
BLS_VK_FIXTURES=/root/bls-test/build_multi/our-multi6.fixtures.json \
  MULTI6_FIXDIR=/root/bls-test/fixtures-multi6-bls12381 \
  POOL_CATEGORY_DISPLAY=<the pool category hex> \
  node pool-build-multi6.mjs
# bisect knobs: MULTI6_DEBUG_STOP=<stage> (1..12, 101..106, 801..803) + MULTI6_DEBUG_DUMP=1
```

The fixtures: the three-slot ceremony chain's `our-multi6.fixtures.json` (the
`{vk, fixtures}` pair — release `role2-proving-assets-multi6-bls12381-v1`) + the multi-asset
input JSONs (`fixtures-multi6-bls12381/`). The SMT witnesses derive per-fixture from the
nullifier values (`smt-nullset.mjs` — no generator change needed).

## The debugging lessons of this port (all measured — the new landmine register)

1. **THE IF-BLOCK RESIDUE TRAP (the biggest):** items pushed inside a guarded IF body exist on
   the assembler's SYMBOLIC stack but never materialize at runtime when the guard is false —
   so any depth-counted cleanup AFTER the blocks (the D0-exit drop loop) overshoots on the false
   path and eats a head item (the observed failure: the head's 48-B field-word SPLIT shifting).
   **Rule: every IF body must restore its own symbolic depth (`while (st.length > S0) drop`)
   before its ENDIF — both paths then agree.**
2. **THE SPLIT-CHAIN STACK ORDER:** with two payloads on the stack, the second sits ON TOP — a
   `take()` helper splits the TOPMOST item unless the intended one is rolled up first (the
   measured 18-B-tail failure). Rule: roll before splitting; consume each part fully.
3. **THE CATEGORY INTROSPECTION BYTE ORDER:** UTXOTOKCAT/OUTTOKCAT push the ON-CHAIN
   (reversed-display) category — a display-form compare rejects honest deposits. The on-chain
   form needs no reversal op: it is the two RAW LE carrier slices concatenated SWAPPED
   (`dcLo ‖ dcHi`).
4. **THE 223-B DATA LIMIT IS TRANSACTION-TOTAL** (not per-output): a 242-B carrier cannot ride
   one or two OP_RETURNs (163+87 = 250 counted). The wire drops newRoot (read from the state
   output's commitment first half; the actionHash preimage binds it — TIGHTER than the old
   carrier compare). The wire carrier = 210 B; the preimage stays 242 B (frozen).
5. **THE MISSED-INDEX CLASS:** shifting an output map (the two-part detour and back) missed
   one `outVal` index — the failure signature (a value pin comparing a WALK's sats against the
   float delta) localized it instantly via the stage-bisect. Rule: after ANY index-map change,
   grep-audit every pinned index against the class table.
6. **The VM-number zero is the EMPTY push** (the probe's push-0 must be the OP_0 opcode, not a
   1-byte data push — non-minimal numbers fail); libauth's `vm.debug()` returns the full
   per-instruction TRACE ARRAY (the last entry = the failure state, `ip` = the byte offset in
   the executing function; EQUALVERIFY failures report as "OP_VERIFY" — the fused EQUAL+VERIFY).
