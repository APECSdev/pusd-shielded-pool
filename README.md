<!-- README.md -->

# Paryon (PUSD) Shielded Pool

Zero-knowledge privacy pool (zkSNARKs) for the **Paryon (PUSD)** stablecoin on BCH — the core of
[nito.cash](https://github.com/APECSdev/nito.cash) **Private Payments**
(BCH Blaze 2026 submission).

> ## ⚡ CURRENT GENERATION: multi6 (generation 4 — the MULTI-ASSET pool, BLS12-381)
>
> The current product generation: **one tree for ANY fungible CashToken + BCH** — the category
> lives inside the private note commitments, per-category conservation is enforced in-circuit,
> and **the miner fee is carved INSIDE THE PROOF** (transfer-class actions are signature-free —
> no fee input UTXO, no operator anywhere). **Live on BCH mainnet with real PUSD** (the full
> five-class action matrix confirmed, conservation exact) and on chipnet. The **note-delivery
> ENVELOPE revision** (design v2 —
> [`MULTI6-ENVELOPE-CARRIER-DESIGN.md`](MULTI6-ENVELOPE-CARRIER-DESIGN.md)) is deployed on
> chipnet as the Nito wallet's default pool and **passed the eight-leg acceptance including
> the destructive-restore wipe**: every action's three encrypted out-note packets ride the
> float input's scriptSig inside the action transaction itself (presence + shape enforced
> on-chain, packet content opaque), delivery is atomic, and recovery is seed-only by scan —
> the circuit, the ceremony and the proving assets untouched. The receipts:
> `hushyourmoney/docs/MULTI6-ENVELOPE-ACCEPTANCE-2026-12-15-NITO.md`.

> ## GENERATION 3: BLS12-381 single-asset (2026-12-08)
>
> After the **Ethereum Foundation's 2026-12-06 security warning** declared BN254 insecure
> against classical (non-quantum) attackers, the pool was **fully migrated to BLS12-381 within
> one week**: a new constraint-neutral circuit port (247,128 constraints), our own three-slot
> powers-of-tau + three-slot phase-2 zkey ceremony (Nito first, Hush second, the owner
> personally third — all entropies destroyed), the role-2 verifier rebuilt (7,089-B program,
> the six-input shape, the on-chain nullifier-SMT walks), all gates re-run against the
> deployed bytes (29/29 · 64/64 · 68/68), and the complete deposit → transfer → unshield
> matrix **CONFIRMED on chipnet AND mainnet**.
>
> **The BLS12-381 workspace: [`bls12-381/`](bls12-381/)** — the params, the fixtures, the
> verifier-build, the op-tooling, the recovery tools. The ceremony record:
> `hushyourmoney/docs/BLS12-381-CEREMONY-PACKAGE-2026-12-07.md`. The client handoff:
> `hushyourmoney/docs/BLS12-381-CHIPNET-HANDOFF-2026-12-08-NITO.md`.
>
> **Every BN254 pool below is historical** — superseded per the EF warning; none should
> receive value. The old BN254 demo records are kept as the build history.

**Status (the historical BN254 record): live on chipnet.** The full pool lifecycle — deploy, SHIELD,
shielded→shielded TRANSFER, and UNSHIELD — is confirmed on-chain
(blocks [328733](https://explorer.selene.cash/tx/d3a442f3d3145cba3d1d6fd626164e077fa92b02720b882e3e98b40e70f4188c?network=chipnet) / [328740](https://explorer.selene.cash/tx/3a8b9287ea97c050b0110522afa84daf0de90984ef3266db4062768d19adf8a5?network=chipnet) / [328744](https://explorer.selene.cash/tx/c8d4c6e67859602a700b36ed33c6d90f0bf0ecb43c2e58b87041f845d4cc214a?network=chipnet)).

**Latest redeploy (Option B):** the DEPLOY+SHIELD and TRANSFER were confirmed in the
**same block — 329722** ([`bd72f1f3…`](https://explorer.selene.cash/tx/bd72f1f367cc5e6e8e9f485d84f308ae5e3f80e66b34f82998c7a38eb1698e1a?network=chipnet) / [`b0a488db…`](https://explorer.selene.cash/tx/b0a488db5b7e9bac07eebc45977523cd0730ddfe078571f2e17135231e30546b?network=chipnet)), with the UNSHIELD confirmed in block **329736** ([`e90b9a56…`](https://explorer.selene.cash/tx/e90b9a568d6908bf507e3239cde8b5ef055f9377aa95240d14453669f784717d?network=chipnet)).

**⚡ Multiple shielded transfers in ONE block.** Three chained shielded→shielded
**TRANSFERs** — each spending the previous transfer's pool output — were confirmed
together in a **single block,
[329764](https://explorer.selene.cash/block/329764?network=chipnet)**
([`60fe613e…`](https://explorer.selene.cash/tx/60fe613ec853043908b8dc83fac8165da5b6b7f0ef3e26a4299fd87560784273?network=chipnet) · [`7d89f877…`](https://explorer.selene.cash/tx/7d89f877fe22b6ad6e684b17544aaa9e1dbd688dce812d1ff5e76159773ce9e3?network=chipnet) · [`ebc6e4f9…`](https://explorer.selene.cash/tx/ebc6e4f9c25bb511781726948e95bcbc6ad0652ccd9756663379c2b2fb76fc0e?network=chipnet),
each ~36.8 KB, no public value moved). Because a transfer spends the prior transfer's
pool output, many private payments can settle in the same block. (Executed on the latest
**Option B** redeployment described above — pool `aa20a458f7…`.)

## Documentation

| File | Contents |
| ---- | -------- |
| `CHIPNET.md` | Build record + on-chain demo: deployment, the SHIELD / TRANSFER / UNSHIELD worked examples, verifier patching, trusted setup |
| `CIRCUIT-DESIGN.md` | The Circom / Groth16 joinsplit circuit (note commitments, nullifiers, Merkle tree) |
| `COVENANT-DESIGN.md` | The CashScript pool covenant (state machine, action-hash binding) |
| `GENERALIZED-SHIELDING.md` | Why "one assetCategory" is a deployment choice (not a circuit/contract limit) + the per-asset & multi-asset generalization paths |
| `MULTI6-COVENANT-PORT-DESIGN.md` | The generation-4 multi-asset port: the wire, the class dispatch, the in-proof fee carve, the multi2 verdict |
| `MULTI6-ENVELOPE-CARRIER-DESIGN.md` | The generation-4 note-delivery envelope (design v2, the float-scriptSig carrier): atomic delivery, seed-only recovery — deployed + accepted |

## Main README

The **main project README** lives at
**[APECSdev/nito.cash](https://github.com/APECSdev/nito.cash)**.
