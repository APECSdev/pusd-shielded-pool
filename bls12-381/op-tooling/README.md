# The BLS12-381 chipnet op tooling — the dress-rehearsal chain tools

The v3.1-era tooling (`wip-role2-hook/pool-{deploy,refill,op,tagbatch}-role2-v3.mjs` +
`role2-op-witness-v3.mjs`) ported to the BLS **six-input** shape — the exact program the
29/29 acceptance, the 64/64 funded sweep and the 68/68 red team gated. All run from the
bench dir on the VPS (`/root/bls-test/g16cs-bench/chunked/bls12-381/bls-native-sound/`)
with `BLS_VK_FIXTURES=/root/bls-test/our-bls.fixtures.json`:

- **`keygen-bls.mjs`** — a fresh OS-CSPRNG chipnet wallet key (`{address, privateKeyHex,
  publicKeyHex}`, mode 600).
- **`faucet-claim-bls.mjs`** — the chipnet.bch.ninja PoW faucet (live-probed: the `sats`
  field must be a STRING; the proof = `{payload, signature, nonce}`; the PoW =
  `sha256(payload:nonce) ≤ target`).
- **`pool-deploy-role2-bls.mjs`** — anchor (the category = its txid) → mint (minting NFT +
  100M FT) → deploy (the state NFT at the program locking with the BLS genesis commitment
  `LE32(zh_bls[20]) ‖ EMPTY_NULL_ROOT`, born INSIDE the minting guard). Writes the state
  file (`/root/bls-test/bls-pool-state.json`).
- **`pool-tagbatch-role2-bls.mjs`** — K=64 blanks minted THROUGH the guard (the only
  possible minting-NFT spend: the passthrough + NFT-only empty-commitment blanks).
- **`role2-op-witness-bls.mjs`** — the REAL op witness + proof under the ceremony zkey
  (`pool4_bls_final.zkey`): deposit/transfer/unshield, the append witness, the R2/R3
  fixes, the SHA256 nullifier-SMT walk data with 4/4 mirror checks. **No BabyJubJub** —
  ownerPub is a plain BLS Fr element; the secrets are uniform in the BLS scalar field.
- **`pool-refill-role2-bls.mjs`** — the LOCK: the tagged fuel pair (30,000 ×2 — the
  ~54.4-KB actions need more than the v3's 23,000) + the **tokenless STEP** (the BLS's
  4th program input, burn-by-omission) + the two P2SH32-wrapped walk UTXOs (2,000 ×2).
- **`pool-op-role2-bls.mjs`** — the ACTION: the six-input signature-free spend, every
  input VM-evaluated in BOTH modes before broadcast, the fee ≥ 1 sat/B assert, the state
  advance (the nullSet + the tree + the state outpoint).

## The measured deltas from the v3 tooling

1. **The STEP input** — the BLS program has FOUR miller-chunk carriers: the lock funds a
   tokenless step UTXO at the program locking (input 2; its sats burn with the fee).
2. **The fuel sizing** — the six-input action is ~54.4 KB (vs the v3's ~44.7): fuel
   30,000 ×2 + step 1,000 + walks 2,000 ×2 leaves ≥ 10.6k for the payout after the fee.
3. **The payout dust floor** — the unshield's public payout carries 1,000 sats (the
   token dust rule the red team's honest-unshield control measured; 546 dies at the
   tx-level token checks).
4. **The witness path** — `prove(fromSnarkjs(...))` + `txPushes(w, hookedBlob)` (the
   `pushesFor` trap: transaction.mjs embeds the on-disk STOCK blob).
5. **The program layout** — `NATIVE_PLACE` (the pool blob layout: parts
   [4,229, 2,200, remainder] on inputs 1/2/3) must be set before the bench imports.

## The op flow per action

```
role2-op-witness-bls.mjs --action deposit --amount 1000     # ~9 s prove under the ceremony zkey
pool-refill-role2-bls.mjs --no-wait                         # the tagged lock + step + walks
pool-op-role2-bls.mjs                                        # VM-eval ×6, broadcast, confirm, state advance
```

The deposit is the natural FIRST test: the onboarding class at the genesis empty tree
(`isDeposit=1`, phantom in-notes, membership gated off) — the same class the v3.1 and
v4h dress rehearsals ran first.

## The multi6 op tools (2026-12-10 — the fee-from-pool generation)

- `pool-deploy-multi6.mjs` — the ONE-TIME genesis deploy: anchor → mint (the minting NFT
  ONLY, no FT supply — the multi6 pool category carries no token) → the deploy tx creates
  the ENTIRE initial UTXO set (the mutable state NFT with the zh[20]‖EMPTY_NULL commitment
  at the program locking, 3 program dust, walkA/walkB dust, the H-locked BCH float). The
  minting capability DIES in the minting→mutable conversion — no blanks, no guard, no
  vending is CONSENSUS-STRUCTURAL, not a covenant. No holdings at genesis (every category
  spawns on its first deposit).
- `pool-op-multi6.mjs` — the ONE-COMMAND op runner: the class dispatch (E transfer-fee /
  DS deposit-spawn / DE deposit-existing / U unshield / T topup), the LIVE-tree witness
  (the append at the current leaf count with the dense-shape assertion, the live nullifier
  SMT via nullSetWitnessFor), prove-first under the final ceremony chain, the TWO-PASS FEE
  (pass 1 estimates → measures the exact size → the fee = the size at the BARE 1-sat/B
  floor; the deposit class is fee-proof-INDEPENDENT — no re-prove), every input VM-eval'd
  BOTH modes, broadcast → the confirmation poll → the state advance. The state file tracks
  the leaves, the note registry (per-note nk/rho/r secrets), the nullifier keys, the
  float, the per-category holdings, all outpoints.
- `chipnet-prep-multi6.mjs` — consolidate the wallet's token UTXOs into EXACT-FT deposit
  inputs (the deposit class requires the user UTXO to carry EXACTLY pv FT — the count pin
  allows at most one change output).
- `chipnet-mint-asset.mjs` — mint a fresh chipnet FT category (the second-asset rehearsal).
- `cpfp-booster.mjs` — the chipnet confirmation-war remedy (the 2026-11-11 class): a
  high-fee child spending a stuck parent's change; the fee burns only on confirmation.

**The chipnet confirmation war (2026-12-10, live):** the deploy chain (anchor 7593befd… →
mint aac655c9… → deploy d5e33ce2…) + the prep tx broadcast clean but a spam-mining regime
(219-B/99k-sat txs ≈ 452 sat/B) excluded ALL public-relay txs for hours (even 1425-sat/B
boosters and fresh faucet claims) — the miner's mempool is partitioned from the
ninja/imaginary relay view (the 2026-11-11 precedent; it resolves when a peered miner
rotates in). CPFP boosters were attached to both chains (the fees burn only on
confirmation). The op runner was validated end-to-end meanwhile via --no-broadcast: the DS
deposit = 1 proof, 8/8 inputs valid both modes, 55,517 B, 0.998 sat/B, the float
300,000 → 305,000, the tree 0 → 3 leaves.

**The poseidon t7 note:** the single-asset `sweep-ws/poseidon-bls12381.mjs` tabulates t=3/5
only; the multi6 notes need t=7 — the gen-dir copy (t3/t5/t7) was copied over it (a pure
addition; the single-asset tools use t3/t5 only).
