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
