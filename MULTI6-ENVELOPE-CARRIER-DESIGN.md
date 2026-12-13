# MULTI6-ENVELOPE-CARRIER-DESIGN.md — the in-action note-delivery + seed-only-recovery envelope

**Status: the FEASIBILITY CONFIRMATION + DESIGN OF RECORD (2026-12-14, read from source BEFORE
any build; REVISED same day — v2, the float-scriptSig carrier — after two measured facts killed
the first-draft bare-leg placement). The owner's ruling: the covenant-revision in-action envelope
is THE ONLY PATH ("YES! THIS IS THE ONLY PATH WE WILL PURSUE — FORGET ABOUT EVERYTHING ELSE").
This document confirms it is buildable exactly as ruled, with the circuit, the ceremony, and the
proving assets all untouched.**

**UPDATE — DEPLOYED + ACCEPTED END-TO-END (all on-chain facts 2026-12-13; the receipts:
`hushyourmoney/docs/MULTI6-ENVELOPE-ACCEPTANCE-2026-12-15-NITO.md`): the chipnet env pool
`a7c68a3ced4e…` (deploy `a606d2be…` @ block 372,625; program 7,671 B sha256 `f8601793…`; the
build record `bench-multi6/pool-build-multi6-env-a7c68a3c.json`) is LIVE as the Nito wallet's
chipnet default, the eight-leg acceptance PASSED (DS/DE/T/E/U @ blocks 372,651–372,665 +
breceive + THE DESTRUCTIVE-RESTORE WIPE + bcheck — the scan returned every note seed-only),
the m6Outbox is RETIRED (delivery atomic), and every §8 tranche step is done. Every txid +
block re-verified on chain by Hush; the DS's input-6 envelope decoded byte-for-byte — 653 B,
exactly this design's wire.**

## 0. THE VERDICT

**CONFIRMED — POSSIBLE.** The envelope rides INSIDE the action transaction as an extra push in
the BCH-float input's unlocking bytecode: `scriptSig(float, input 6) = pushData(pk) ‖
pushData(H-redeem)`. The push's payload carries the action's three encrypted note packets;
the hook pins its presence + shape (the push header, the envelope magic + version, the exact
total unlocking size, and the redeem-push tail); the packet CONTENT is never hashed by anything
(hook, covenant, or proof) — opaque. The packets are in the SAME tx (atomic delivery, zero
reveal lag), and there are NO new outputs, NO new inputs, NO count changes, NO genesis changes,
and NO standardness questions (every output stays exactly the deployed standard set; all logic
runs inside P2SH32 redeems, the proven context).

## 1. THE ONE MECHANISM (delivery + recovery in a single move)

Every action's three out-notes (cm0/cm1/cm2) have their OPENINGS — (catHi, catLo, value,
ownerPub, rho, r, nk) — encrypted to their owner's delivery point (recipient notes to the
recipient's dp; self notes to the actor's own dp) and carried in the float's unlocking push:

- **DELIVERY is ATOMIC**: the payment confirming IS the delivery — the packets are bytes of the
  action tx itself; no second transaction, no failure window, nothing observably "a delivery"
  on chain (one more push in an input that already carries witness data).
- **RECOVERY is SEED-ONLY**: seed → dp key → scan → read each action's float push →
  trial-decrypt → every note the wallet ever created or received, back. The role-2 NP01
  mechanism (client `lib/pool/carrier.js`, the trial-decrypt replay at `scan.js:450`) ported
  to the multi6 scan. No manual backups, no dedicated infrastructure — recovery rides the same
  Fulcrum history scan the wallet already trusts. **Zero reveal lag**: unlike a redeem-script
  carrier, the packets are not hidden behind a script hash waiting for the next spend — the
  LAST action ever mined remains fully recoverable forever (no quiescent-pool assumption).

## 2. THE PLACEMENT (why the float's scriptSig — the alternatives, dead with measured reasons)

| placement | verdict | the reason (source) |
|---|---|---|
| a second OP_RETURN output | **DEAD** | the 223-B standard data-carrier limit is TRANSACTION-TOTAL; out0's carrier already uses 210 B, leaving 13 B — the design doc MEASURED a two-part split at 250 B still refusing to relay (MULTI6-COVENANT-PORT-DESIGN.md §3; pool-hook-multi6.mjs:47-49) |
| extending the out0 carrier | **DEAD** | same 223-B total (the reason newRoot left the wire for the state commitment) |
| the state NFT commitment | **DEAD** | pinned exactly: 64 B = newRoot ‖ finalNullRoot, bound by the proof (check 6) + walkB (§5 check 9) |
| a P2SH32 envelope LEG (packets in the redeem script of a new UTXO) | **REJECTED** | the redeem is revealed only in the NEXT spend's scriptSig — a one-action lag; a QUIESCENT pool would leave the last action's notes unrecoverable from chain. The recovery guarantee must be unconditional |
| a BARE-covenant envelope leg (packets in the locking) | **REJECTED (v1 draft)** | requires a NEW output template (bare covenant scripts are outside the standard-template set the mempool relays) + new count pins + a genesis leg + a fake-leg griefing surface — strictly dominated by the scriptSig carrier on every axis |
| the walkA/walkB scriptSig (an extra push) | **DEAD (measured)** | the walk unlockings already carry the 254-sibling SMT blob (NULL_D=254, smt-nullset.mjs:15) — ~8.2 KB + the redeem push ≈ 9.7 KB of the 10,000-B unlocking cap (the reason the raw-locking design existed — walk-scripts.mjs:9-11). No headroom for ~0.6 KB |
| the program-dust/state scriptSigs | **DEAD** | those pushes ARE the proof witness — the program R's fold reads them positionally; an extra item means surgery on the 7,563-B statement/fold/pairing program |
| the user P2PKH input | **DEAD** | only the deposit classes have one (E/U do not) — not a uniform carrier |
| **THE FLOAT scriptSig (input 6 — ALWAYS present, every class)** | **THE DESIGN (v2)** | today it is just `pushData(H-redeem)` ≈ 42 B — MILES under the cap. The float is per-action (every action re-spends + re-emits it), communal, and its unlocking is already hook-adjacent (M4 pins input 6's locking + value). The H-redeem gains a 6-B prefix (`OP_INPUTINDEX <6> NUMEQUAL IF DROP ENDIF`) so the float's redeem drops the packet push before its checks, while the tokH input 7 (same redeem, no push) is untouched. All logic stays inside P2SH32 redeems — the proven, standard, live context. NO output changes, NO count changes, NO new UTXOs |

## 3. THE WIRE (the envelope push)

```
input 6 (the BCH float, ALWAYS present — every action class):
    unlocking = pushData(pk ‖ H-redeem)          [the P2SH32 redeem = the LAST push, unchanged convention]
    pk   = 0x4d ‖ u16LE(605) ‖ payload           [608 B pushdata2]
    payload = ENV_MAGIC(4) ‖ ENV_VER(1) ‖ packets(3 × 200 B)
    packet  = epk(32) ‖ ct(168)                  [the NP01 construction: babyjub ECDH epk + AES-CTR
                                                  over the 168-B note opening (catHi 16 ‖ catLo 16 ‖
                                                  value 8 ‖ ownerPub 32 ‖ rho 32 ‖ r 32 ‖ nk 32);
                                                  NO MAC — the trial-decrypt recomputes cm and accepts
                                                  only known pool leaves (carrier.js:36-41)]

H-redeem (the env variant — one 6-B prefix before the deployed tail):
    OP_INPUTINDEX OP_6 NUMEQUAL IF DROP ENDIF ‖ <3> UTXOTOKCAT <catMutable 33B> EQUALVERIFY TRUE
    [at input 6: the stack starts [pk] → the IF pops it → the checks → clean [TRUE];
     at input 7 (tokH, U/DE): the stack starts [] → the IF skips → identical to the deployed redeem]
```

- The float's unlocking total size is a FIXED constant (~651 B: the 608-B push + the ~43-B redeem
  push) — the hook pins it EXACTLY.
- The 10,000-B unlocking cap: 651 B ≪ 10,000 ✓. The op-cost budget scales with the bytes ✓.
- The fee: the tx grows ~608 B → at 1 sat/B the fee grows ~608 sats → `bchAbs` (a per-action
  witness INPUT with RangeCheck(64)) simply carries the bigger number. NO circuit change.

## 4. THE HOOK REVISION (presence + shape enforced, content opaque — pool-hook-multi6.mjs)

**NO class count pins move. NO POOL_TXIN_RANGE change.** The class dispatch table, the DC kill,
the M3 dust pairs, the M4 float value carve, the payout, the deposit bindings — ALL byte-stable
semantics. The revision is ONE new check block (M-env, placed after M4 — it pins input 6's
UNLOCKING, as M4 pins its locking + value) + the H-locking hash constant (the redeem grew 6 B):

- `INPUTBYTECODE(6)` — `SIZE == ENV_FLOAT_UNLOCK_LEN` (the exact constant: 608 + the redeem
  push length).
- `SPLIT(3)` → the push header `0x4d ‖ lenLE(605)` == the constant.
- `SPLIT(4)` → `ENV_MAGIC` == the constant; `SPLIT(1)` → `ENV_VER` == the constant.
- bytes [8..608) = the packet content — **never hashed, never compared** (the opacity
  guarantee).
- `SPLIT(608-8)` → the remainder == the constant `pushData(H-redeem)` (byte compare, EQUALVERIFY).

The M-env block uses only ops the hook already uses (SIZE/SPLIT/EQUALVERIFY/INPUTBYTECODE —
INPUTBYTECODE is the same introspection family walkB already exercises cross-input,
walk-scripts-multi6.mjs:78-80). The hook function's `v3m` gains the envelope constants
(`envMagic`, `envHeader`, `floatUnlockLen`, `hUnlockPush`); the build script constructs them.

**Presence + shape are enforced on EVERY note-creating action** (the check is unconditional —
before the class dispatch), and **tampering dies at decryption** (a within-shape content swap
yields a cm that matches no leaf — the Zcash-style note detection, carrier.js:36-41).

## 5. WHAT DOES NOT CHANGE (the entire cost of the envelope is covenant-side)

- **THE CIRCUIT**: FROZEN (`e37d1f66…`, 216,868 constraints) — untouched.
- **THE WITNESS**: envelope-blind, verified field-by-field — the complete witness input list
  (gen-our-fixtures-multi6.mjs:196-217, mirrored by the client's multi6-witness.js:251-278) is
  pure note algebra: merkleRoot, actionHash, nf, cm, the category/value/ownerPub/rho/r fields,
  paths, appendIndex/appendSiblings, assignOut/tokenSlot/bchSlot. NO field references wire
  indices, locking bytecodes, unlocking bytecodes, sat pins, or input/output counts. The
  envelope push enters no witness field — the same witness, the same proof, per action.
- **THE CEREMONY + PROVING ASSETS**: the zkey/wasm/VK (`f58b336d…` chain,
  `role2-proving-assets-multi6-bls12381-v1`) — byte-identical, reused as-is. The prover
  Worker mirror — untouched.
- **THE WALKS** — untouched (their scriptSigs are full; the design leaves them alone).
- **THE OUTPUTS** — every output locking byte-identical to the deployed shapes (carrier, state,
  dust, walks, float, holdings, payout, change — all standard templates, all p2sh32/P2PKH/
  OP_RETURN).
- **THE CLASS SHAPES** — TXINPUTCOUNT/TXOUTPUTCOUNT pins unchanged on every class.
- **The fee model**: still the exact-equality float carve; only the per-action `bchAbs` number
  grows with the tx size.

## 6. THE THREAT MODEL (the honest corners)

- **Envelope tampering** (on-chain bytes altered): the hook's shape pins hold (header/magic/
  ver/total-size/redeem-tail); a within-window content swap dies at trial-decryption
  (cm ∉ leaves). The packets are AEAD-equivalent by construction — the same integrity model
  as the deployed role-2 carriers. (The action tx is unsigned on its covenant legs, so a
  third party could always CONSTRUCT a different valid action with different packet content —
  but the notes themselves are proof-bound; only the delivery bytes would differ, and a
  forged delivery decrypts to nothing. Same class as the OP_RETURN carrier today.)
- **No new griefing surface**: unlike a dedicated envelope UTXO (the v1 draft), there is
  NOTHING new on chain to fake or pollute — the envelope is a push inside an input the action
  must already spend.
- **The redeem tolerance**: the `INPUTINDEX-6 IF DROP` prefix is self-certifying — at input 7
  (tokH) the IF is false and the redeem executes identically to the deployed form.
- **A quiescent pool**: the packets are in the SAME tx's input — the last-ever action's notes
  remain recoverable from chain forever. No heartbeat, no liveness assumption.

## 7. THE CLIENT SURFACE (all machinery exists)

- **Encrypt/decrypt**: `lib/pool/carrier.js` (the NP01 construction: ECDH(babyjub) epk + a
  fixed-size ciphertext; trial-decrypt → recompute cm → known-leaves acceptance) — the multi6
  packet widens the plaintext to the 168-B 7-field opening; format-versioned, nothing shipped
  depends on the old size.
- **The dp addressing**: the E-class recipient seam already derives ownerPub from the
  recipient's delivery point (store `recipientDeliveryPoint` → `ownerPubFromDeliveryPoint`) —
  the same dp materials key the envelope encryption; self-notes use the actor's own dp.
- **The scan**: `multi6-scan.js` gains the float-push read (each action tx's input-6
  unlocking, the fixed offsets) + the trial-decrypt pass → recorded notes on BOTH sides —
  the runtime-only `m6Outbox`/`recordNote` out-of-band path RETIRES (delivery is chain-native).
- **The builder**: the multi6 tx builder adds the pk push to the float's unlocking.

## 8. THE BUILD + DEPLOYMENT ORDER (the tranche plan — nothing here waits on anyone)

1. **Bench verification first** (the pinned bench tree,
   `g16cs-bench/chunked/bls12-381/bls-native-sound` on apecsdev-namecheap): the env H-redeem
   variant + the M-env hook block + the envelope constants module; the smoke trio
   (transfer-fee/deposit-spawn/unshield) with the float push, every input evaluated on the
   real bch-2026 VM in both modes; then the full class matrix (the test-suite env variant) +
   the sweep/red-team harnesses extended with the envelope rejection classes (missing push,
   wrong magic, wrong version, wrong total size, tampered redeem tail).
2. **Chipnet deploy** (a NEW pool category — the pool's own covenant category; the deposit
   categories PUSD etc. are carrier fields, unchanged and independent).
3. **The full five-class matrix** live through the wallet UI (DS → DE → T → E → U), every txid
   recorded.
4. **The destructive-restore acceptance**: fund → shield → transfer cross-wallet → wipe ALL
   storage → seed-only restore → scan → EVERY note back (sent AND received) → spend — the
   on-chain proof of the recovery guarantee.
5. **Notify Hush AFTER, with the receipts** (the owner's ruling — a deployment, not a
   negotiation).

## 9. THE OPEN RESIDUES (none blocking; all are tranche-1 bench steps, not unknowns)

- The exact float-unlocking length constant is derived from the env H-redeem bytes at build
  time (the build script computes it — no hand-maintained number).
- The multi6 packet's exact byte layout (the 7-field packing + the dp-nonce conventions) is
  client-owned format work — versioned, nothing shipped depends on it.
- The vm.mjs/protocol.mjs tooling now lives in the repo mirror (bench completeness, this
  commit) AND on the pinned VPS bench tree; the build runs there per the standing compute
  discipline; the local build records (`build-chipnet-7593befd.json`,
  `build-mainnet-4849888b.json`) remain the reproduction pins for the DEPLOYED generation.
