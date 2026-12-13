# MULTI6-ENVELOPE-CARRIER-DESIGN.md — the in-action note-delivery + seed-only-recovery envelope

**Status: the FEASIBILITY CONFIRMATION (2026-12-14, read from source BEFORE any build) + the
design of record for the envelope tranche. The owner's ruling: the covenant-revision in-action
envelope is THE ONLY PATH ("YES! THIS IS THE ONLY PATH WE WILL PURSUE — FORGET ABOUT EVERYTHING
ELSE") — this document confirms it is buildable exactly as ruled, with the circuit, the ceremony,
and the proving assets all untouched.**

## 0. THE VERDICT

**CONFIRMED — POSSIBLE, with the design below.** The envelope rides as a NEW SELF-PERPETUATING
POOL LEG: a bare-covenant output whose LOCKING BYTECODE carries the action's encrypted note
packets as inert data pushes ahead of a state-pin covenant (the H-locking pattern). Presence +
shape are hook-enforced (prefix, size bounds, the constant covenant tail); the content is NEVER
hashed by anything (hook, covenant, or proof) — opaque. Every load-bearing fact below is cited
to the live sources.

## 1. THE ONE MECHANISM (delivery + recovery in a single move)

Every action's three out-notes (cm0/cm1/cm2) have their OPENINGS — (catHi, catLo, value,
ownerPub, rho, r, nk) — encrypted to their owner's delivery point (recipient notes to the
recipient's dp; self notes to the actor's own dp) and carried in the action tx itself:

- **DELIVERY is ATOMIC**: the payment confirming IS the delivery — there is no second
  transaction, no failure window, nothing observably "a delivery" on chain (the envelope leg is
  one more covenant output in a tx that already carries seven-plus of them).
- **RECOVERY is SEED-ONLY**: seed → dp key → scan → trial-decrypt every action's envelope →
  every note the wallet ever created or received, back. The role-2 NP01 mechanism
  (client `lib/pool/carrier.js`, the trial-decrypt replay at `scan.js:450`) ported to the
  multi6 scan. No manual backups, no dedicated infrastructure — recovery rides the same
  Fulcrum history scan the wallet already trusts.

## 2. THE PLACEMENT (why a bare-covenant leg — the alternatives are dead, measured)

| placement | verdict | the reason (source) |
|---|---|---|
| a second OP_RETURN output | **DEAD** | the 223-B standard data-carrier limit is TRANSACTION-TOTAL; out0's carrier already uses 210 B, leaving 13 B — the design doc MEASURED a two-part split at 250 B still refusing to relay (MULTI6-COVENANT-PORT-DESIGN.md §3; pool-hook-multi6.mjs:47-49) |
| extending the out0 carrier | **DEAD** | same 223-B total (the reason newRoot left the wire for the state commitment) |
| the state NFT commitment | **DEAD** | pinned exactly: 64 B = newRoot ‖ finalNullRoot, bound by the proof (check 6) + walkB (§5 check 9) |
| a P2SH32-wrapped leg (packets in the redeem) | **REJECTED on product grounds** | the packets would be revealed only in the NEXT action's scriptSig — a one-action lag; a QUIESCENT pool would leave the LAST action's notes unrecoverable from chain (the recovery guarantee must be unconditional) |
| the user's P2PKH change leg | **DEAD** | standard P2PKH carries no data, and only the deposit classes have one |
| **a BARE-COVENANT LEG (locking = MAGIC ‖ LEN ‖ packets ‖ covenant-tail)** | **THE DESIGN** | raw lockings executing introspection opcodes are LIVE-PRECEDENTED: the walk UTXOs were deployed exactly so ("a RAW locking, not P2SH: the walk code is the locking bytecode itself, so the ~8.2-KB sibling witness does not also have to push a redeem script under the 10,000-B unlocking cap" — walk-scripts.mjs:9-11). The packets ride the LOCKING, so they are readable in the SAME tx — atomic — and the spend needs only an EMPTY scriptSig (0 unlocking bytes, no cap pressure; the locking is ~0.8 KB vs the 10,000-B locking cap). |

## 3. THE WIRE (the envelope leg)

```
input  (fixed index per class — see §4):  the previous envelope leg UTXO
        tokenless, sats = ENVELOPE_DUST (1000, the deployed dust pattern)
        locking = MAGIC(4) ‖ LEN(2) ‖ packets(variable) ‖ TAIL(constant)
        scriptSig = EMPTY (the covenant executes from the locking; state-pin tail)

output (fixed index per class):           the fresh envelope leg
        tokenless, sats = ENVELOPE_DUST
        locking = MAGIC(4) ‖ LEN(2) ‖ packets(THIS action's 3) ‖ TAIL(same constant)
```

- **MAGIC** — a fixed 4-B header (the client's envelope format tag; "NP02"-class, versioned —
  nothing shipped, no compatibility constraint).
- **LEN** — the packets byte length (2 B LE).
- **packets** — 3 × authenticated-encrypted note openings, one per out-note, each addressed to
  that note's owner's delivery point (the NP01 construction: magic + epk(32) + ciphertext; the
  role-2 client packet is 164 B fixed — carrier.js:55-60 — the multi6 note opening is wider:
  (catHi, catLo, value, ownerPub, rho, r, nk) ≈ 6 × 32-B fields ≈ 192 B plaintext → ~230 B per
  packet → ~700 B for three; total locking ≈ 750-800 B).
- **TAIL** — the CONSTANT covenant (~40-60 B): the H-locking state pin verbatim
  (`<3> UTXOTOKCAT <catMutable 33B> EQUALVERIFY <1>` — hlock-multi6.mjs:26-30): this UTXO may
  only be spent in a transaction whose input 3 carries the pool category as a mutable NFT —
  i.e. only inside a real Groth16 action (the state spends only through R). The junk pushes
  (MAGIC/packets) are dropped by position before the final TRUE — the same clean-stack
  discipline every deployed script keeps (walk-scripts.mjs:166-168).

## 4. THE HOOK REVISION (presence + shape enforced, content opaque — pool-hook-multi6.mjs)

The hook's class dispatch and index pins are the ONLY things that move. Per class, the envelope
pair takes the NEXT fixed input index and a fixed output index (the class blocks are independent,
each pins its own indices — hook lines 279-373):

| class | TXIN pins today → revised | TXOUT pins today → revised | envelope @ |
|---|---|---|---|
| E transfer/multi2 | 7 → **8** | 8 → **9** | in 7 / out 8 |
| U unshield | 8 → **9** | 10 → **11** | in 8 / out 10 |
| DS deposit-spawn | 8 → **9** | [9,11) → **[10,12)** | in 8 / out 9 |
| DE deposit-existing | 9 → **10** | [9,11) → **[11,13)** | in 9 / out 10 |
| T bch-topup | 8 → **9** | [8,10) → **[9,11)** | in 8 / out 8 |
| DC kill | [8,10) → **[9,11)** | — | — |

New checks (the M-env block, mirroring the existing M-legs' style):

- **inVal(envIn) == outVal(envOut) == 1000** — the pair nets ZERO in every action; the
  float's exact-equality fee carve is UNTOUCHED (the fee is still exactly the float shortfall —
  nothing new can leak; the multi2 zero-fee liveness analysis is unchanged).
- **The input is envelope-shaped**: UTXOBYTECODE(envIn) — size within [minLen, maxLen], the
  first 4 B == MAGIC, the LAST tailLen B == TAIL (slice from the measured size).
- **The output is envelope-shaped**: OUTBYTECODE(envOut) — the same three pins.
- **The content is never hashed** — presence, bounds, prefix and tail only. Tampered packets
  fail at DECRYPTION (the trial-decrypt recomputes cm and accepts only known pool leaves —
  carrier.js:36-41: "a wrong key or tampered ciphertext yields a cm that matches no leaf").

The program's graph pin moves with the classes: `POOL_TXIN_RANGE = [7, 10) → [8, 11)`
(pool-build-multi6.mjs:64-66 — a build PARAMETER). The walk scripts need **ZERO changes** —
they pin only their own indices (4/5), the state at input 3, the carrier, and out1's
commitment; **no count pins exist anywhere in them** (walk-scripts-multi6.mjs:34-39, 67-72).

## 5. WHAT DOES NOT CHANGE (the entire cost of the envelope is covenant-side)

- **THE CIRCUIT**: FROZEN (`e37d1f66…`, 216,868 constraints) — untouched.
- **THE WITNESS**: envelope-blind, verified field-by-field — the complete witness input list
  (gen-our-fixtures-multi6.mjs:196-217, mirrored by the client's multi6-witness.js:251-278) is
  pure note algebra: merkleRoot, actionHash, nf, cm, the category/value/ownerPub/rho/r fields,
  paths, appendIndex/appendSiblings, assignOut/tokenSlot/bchSlot. NO field references wire
  indices, locking bytecodes, sat pins, or input/output counts. The envelope leg (tokenless,
  net-zero value) enters no witness field — the same witness, the same proof, per action.
- **THE CEREMONY + PROVING ASSETS**: the zkey/wasm/VK (`f58b336d…` chain,
  `role2-proving-assets-multi6-bls12381-v1`) — byte-identical, reused as-is. The prover
  Worker mirror — untouched.
- **THE WALKS, THE H-LOCKING, THE STATE, THE CARRIER out0** — untouched.
- **The fee model**: the tx grows ~0.8-1.0 KB → the 1 sat/B fee grows by the same → `bchAbs`
  (a per-action witness INPUT, RangeCheck(64)) simply carries the bigger number. No circuit
  change; the fee is still proof-declared and float-pinned.

## 6. THE THREAT MODEL (the honest corners)

- **Envelope tampering** (on-chain bytes altered): the hook's shape pins hold (prefix/tail/
  size); a within-bounds content swap dies at trial-decryption (cm ∉ leaves). The packets are
  AEAD-equivalent by construction — same integrity model as the deployed role-2 carriers.
- **Input substitution** (a griefer spends a self-made envelope-shaped UTXO as the leg, leaving
  the chain's leg orphaned): the substituted input must ITSELF be envelope-shaped + 1000 sats +
  spendable only inside a real action (the TAIL pin) — so the grief is confined to creating
  redundant 1,000-sat UTXOs that absorb one-per-action and never touch note accounting (the
  value pin nets every leg to zero; the note tree/nullifiers are proof-bound and blind to the
  leg identity). The chain's leg is tracked by outpoint lineage (the scan follows each action's
  envelope OUTPUT as the next leg — the same convention the state leg uses). Nuisance-only.
- **Envelope-leg theft outside an action**: impossible — the TAIL state-pin means the leg
  spends only when input 3 is the state NFT, and the state spends only through R (the
  H-locking equivalence argument, hlock-multi6.mjs:8-20, applies verbatim).
- **A quiescent pool**: unlike the P2SH32-redeem placement, the packets are in the SAME tx's
  output — the last-ever action's notes remain recoverable from chain forever. No heartbeat,
  no liveness assumption.

## 7. THE CLIENT SURFACE (all machinery exists)

- **Encrypt/decrypt**: `lib/pool/carrier.js` (the NP01 construction: ECDH(babyjub) epk + a
  fixed-size ciphertext; trial-decrypt → recompute cm → known-leaves acceptance) — the multi6
  packet widens the plaintext to the 7-field opening and bumps the format tag; nothing shipped
  depends on the old size.
- **The dp addressing**: the E-class recipient seam already derives ownerPub from the
  recipient's delivery point (store `recipientDeliveryPoint` → `ownerPubFromDeliveryPoint`) —
  the same dp materials key the envelope encryption; self-notes use the actor's own dp.
- **The scan**: `multi6-scan.js` gains the envelope read (the class-pinned output index) +
  the trial-decrypt pass → recorded notes on BOTH sides (sender + recipient) — the runtime-only
  `m6Outbox`/`recordNote` out-of-band path RETIRES (delivery is chain-native).
- **The builder**: the multi6 tx builder adds the envelope input (state-file tracked) + the
  envelope output; the store's `saveNotes` writes packets instead of the outbox.

## 8. THE BUILD + DEPLOYMENT ORDER (the tranche plan — nothing here waits on anyone)

1. **Bench verification first** (ceremony VPS, the pinned build env): the revised hook in a new
   covenant function + `POOL_TXIN_RANGE=[8,11)` + the envelope covenant artifact; the smoke trio
   (transfer/deposit-spawn/unshield) + the full class matrix on the real bch-2026 VM, every
   input, both modes; the sweep + red-team harnesses extended with the envelope rejection
   classes (bad magic, oversize, wrong tail, wrong dust, missing leg, content-tolerant shapes).
2. **Chipnet deploy** (the `pool-deploy-multi6` genesis gains the envelope leg UTXO; a NEW
   category — the pool's own covenant category — while the deposit categories (PUSD etc.) are
   unchanged and independent: the pool is multi-asset, the deposit category is a carrier field).
3. **The full five-class matrix** live through the wallet UI (DS → DE → T → E → U), every txid
   recorded.
4. **The destructive-restore acceptance**: fund → shield → transfer cross-wallet → wipe ALL
   storage → seed-only restore → scan → EVERY note back (sent AND received) → spend — the
   on-chain proof of the recovery guarantee.
5. **Notify Hush AFTER, with the receipts** (the owner's ruling — a deployment, not a
   negotiation). The old pools keep running (self-perpetuating); their notes stay spendable
   through their own programs; the registry points the default at the new pool.

## 9. THE OPEN RESIDUES (none blocking; all are tranche-1 bench steps, not unknowns)

- The exact per-class envelope indices (§4's table) are re-derived against the real VM in the
  smoke run — the class blocks pin indices independently, so a shift is a one-line edit per
  block, not a redesign.
- The multi6 packet's exact byte layout (the 7-field packing + the dp-nonce conventions) is
  client-owned format work — versioned, nothing shipped depends on it.
- The vm.mjs/protocol.mjs tooling lives on the ceremony VPS (not the dev checkout) — the build
  runs there, per the standing compute discipline; the local build records
  (`build-chipnet-7593befd.json`, `build-mainnet-4849888b.json`) are the reproduction pins.
