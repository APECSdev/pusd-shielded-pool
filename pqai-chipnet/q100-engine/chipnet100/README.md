# chipnet100 — the Q100 (generation 2) chipnet dress rehearsal: LIVE AND CONFIRMED

`chipnet-pqai100.mjs` — the t-8 chipnet-pqai.mjs port to the Q100 build (the ×2 domain-separated pair
withdrawal + the d100 d-lane at digest 40). The FULL lifecycle ran on PUBLIC CHIPNET, every tx merkle-verified:

| step | txid | block | bytes |
|---|---|---|---|
| thread anchor (= THREAD_CAT `c7381afee07a34e370b47e11cad27b1dddc7c42b9a4118f963c677bafa3af145`) | – | – | 219 B |
| pool anchor (= POOL_CAT `81aadbb36140d61f7543e5c7dd2b8e7ce9a04bc97cdafb67964cda1f0fed6bb6`) | – | – | 219 B |
| thread mint (the baton) | `30ebcd5825086287e40f9aa5aa2302077d1b250070718e828181bdc390d11a85` | – | 253 B |
| **genesis (D + W born EMPTY — the honest bootstrap, no pre-seeded notes)** | `251f3c4a0b0a0aee28a38984b3e84a665bb84b6434b3674bd1f9845af43c0921` | **370382** | 477 B |
| 32 deposits (2 rounds of 16, chained) | (each 763 B) | – | – |
| **flush 0** (root into ring slot 0) | `f9259716278783102aa8c2858fa57d700348285796d58cdf1fe35da00ee8bb32` | **370393** | 66,377 B |
| **flush 1** (root into ring slot 1) | `afb7ec2f81e52f3129bed343a921c26f49f7ff81a6dc4fafca2f6999543a3d65` | **370401** | 66,377 B |
| **withdrawal tx0 (A-opener)** | `410d2a6475c06865fd32a34b0aeb58b7ec1ce1f7dbacdeee5b134db9b55feca0` | 370408 | 65,983 B |
| **withdrawal tx1 (A-tail)** | `99baa08c0b4a682a59273fe93becf35aff966b70da7f135476d4ab10712d0637` | 370408 | 65,738 B |
| **withdrawal tx2 (B-opener, + the baton pad)** | `7926f7222db043d4677c8d53a29fae0fda86c40257d745b5e0ee0bfd5db10260` | 370409 | 76,323 B |
| **withdrawal tx3 (B-tail + W)** | `df7d5914681ab7c0318898aeb2e7e30865ab8399d6a6e108b8f1f02986bfd70d` | **370409** | 65,298 B |

The withdrawal = **note 3 against root 0** (the first flush's root, ring slot 0 — a REAL 40-B root sibling,
exercising the ring-walk fix live): a fresh **m1q100 PAIR** (ds=0/ds=1, 85,456/85,776 B, proved in 57.3 s)
against the real chipnet note/root/ctx, the 4-tx receipt-chain plan (273,342 B total), the payout
**65,000 sats publicly executed** at the ops wallet, the W advanced (3,200,000 sats, the NF key in the set,
epoch 2). Both DS proofs verified by consensus on chain — the first ×2 domain-separated withdrawal ever run
on a real network.

R (177 B, sha256 `594514d4…`) pins the three CODE parts + the thread/pool categories + `WCAT‖0x01` — R is
pool-specific BY DESIGN (gena100.mjs:331: "WCAT is the pool's genesis outpoint txid … no hash cycle").
Dlocking `aa205a0f…`, Wlocking `aa203c67…`.

## The self-funding fee model (the owner's order 2026-12-12)

Every fee is prepaid by the users; **no operator subsidy exists anywhere in the design**:

- **Deposit**: the depositor pays D + f (f = 10,000, the per-deposit flush share).
- **Flush**: the covenant releases BATCH×f per flush — it pays the flush's own miner fee
  (KEEPER_FEE = 70,000) and the surplus goes to a KEEPER OUTPUT at an address the
  flush-runner chooses (flush tx output 2): a permissionless, PAID public duty, funded
  entirely by the prepaid f's. At k=3: 80,000 released, 10,000 keeper surplus.
- **Withdrawal**: PHI = 210,000 flat per note (the measured chain cost: the N=1 chain ≈ 203k
  sats, the m1n2 chain ≈ 400k = 200k/note), at D = 1,000,000 (the covenant default — PHI must
  fit beneath D; the old demo D = 100,000 could never self-fund, disclosed). The withdrawer's
  own fund tx fronts tx0-2's fees and **tx3 returns the PHI release as a CHANGE OUTPUT proven
  via the CTX** (the CTX binds outputs[1..] injectively — the change is part of the proven
  statement). Net withdrawer cost = the chain's miner fees ≈ PHI×N. The first run sizes the
  change from the estimate table; the state records the measured {n3, tx3} (S.sfEst) and the
  next withdrawal self-corrects. Verified in the k=3 dry: tx3 fee 1.106 sat/B, the change
  379,299 returned, the payouts 790,000×2 — all four pre-passes green.

The parameters (D 1,000,000 / f 10,000 / PHI 210,000 / KEEPER_FEE 70,000 / POOL_ANCHOR
2,150,000 / DEPOSIT_FUND 1,013,500) + the k (PQAI_K_LOG=3) are per-pool deployment parameters
set at setup/genesis.

## THE LIVE k=3 SELF-FUNDING CHIPNET REHEARSAL — COMPLETE (2026-12-12, all confirmed, merkle-verified)

The owner's GO; the full lifecycle at the production parameter set (D 1,000,000 / PHI 210,000 /
k=3 / N=2 m1n2), funded by 100 faucet claims (20M sats). **EVERY size, fee, and output byte-exact
the dry prediction** — the self-funding model is LIVE-PROVEN:

- thread mint (baton) `eaf6302cbe31defb53424c57b81606817fa6ffe446d032c9edeb37bf39034128` (253 B) ·
  genesis (D + W) `be8ead18abc10d9c2033e2f76e3adb2e6c41eddd116a5c5aaef42450e7844b16` (477 B, block
  **371674**) — D born 1,000 sats at `aa20faa04c1808152b67a09a568c73fb821ca8fb320c1714f3a59dff1df8eba975c387`,
  W born 2,000,000 = N×D at `aa202d4e4892d8b90a8f9cd4e5f881c66a0be77210feecb7adaf38ae4f683a33f59e87`
- 16 chained deposits (763 B each, 8+8) via the fund txs `55c861c5…` / `20f752ef…` (8 × 1,013,500)
- **flush 0 `cc0b7df3c99a4821a010580a7ed4709d90b93160743b7673e09cf6c64bfc3884` and flush 1
  `3b2386aba4a81e175792cc21219510bd30244f92ac4560cf76edfd58751b80a5` — both 66,391 B** (blocks
  **371676** / **371679**), both flush roots byte-equal the offline tree; the pool VM pre-pass:
  D 20.06%, the workers 89.48% (the k=3 measured class)
- **the m1n2 pair withdrawal (notes 0,1 @ root 0)**: the fund tx `3874745c…` (4,988 B) fronts the
  chain's fees; tx0 (A-opener) `fdc72f4c289eeb1f78f1b32f802fa403c64419fbf6631fed8820de590e6d2ca3`
  (87,445 B) @ **371687** · tx1 (A-tail) `a28eb9516d18756b189d457b163a96e90d78040b39fe0c08bace68637414ef96`
  (87,200 B) @ **371688** · tx2 (B-opener) `24935460e58eae2b57fb04a7bb70410fe5b665937658609752c703ef5289febb`
  (97,599 B) @ **371688** · tx3 (B-tail + W) `195755b07560bc1d0993f1f73c75dd99f1cf712e79da395a0bd4130933afb88a`
  (86,514 B) @ **371689**
- **fees 96,190 + 95,921 + 107,359 + 95,701 = 395,171 = 1.106 sat/B** (the exact dry figures);
  **tx3's outputs LIVE-verified: the W 160,000 · two 790,000 payouts at the ops wallet ·
  THE PROVEN CHANGE OUTPUT 379,299 sats returned** — byte-exact the dry
- the pool: category `e909932963d147d54783…`, thread `e4db0753e6e631306e14…`; final state 16 notes,
  2 roots, count 16, queue 0; the public queue-scan reproduces it from the chain alone
- the net withdrawer cost = the miner fees (~400k sats all-in incl. the fund tx = the m1n2 measured
  class); the prepaid PHI 2 × 210,000 covered it with margin — **NO operator subsidy anywhere in the run**

State file `pqai100-sfk3-chipnet-state.json` (mode 600); log `/tmp/sfk3-live.log` on the VM.

## THE WALLET INTEGRATION — PHASE 1 SHIPPED (2026-12-13; the owner's directive: "let's implement this in the Nito Cash wallet, which is still on Chipnet")

**THE FIRST AUTHORIZED nito.cash COMMIT PER THE OWNER'S EXPLICIT INSTRUCTION** (the repo-scope
rule's exception clause exercised: the owner named the action). Phase 1 = the wallet-side
foundation, committed at nito.cash `4c23929` (`apps/web/src/lib/pool/pqai/`):

- `registry.js` — the seven chipnet tier pools (D/W lockings read VERBATIM off each genesis tx,
  the authority) + the staged mainnet ladder + the self-funding params (f 10k / PHI 210k /
  BATCH 8 / N 2) + the `tierCanWithdraw` / `depositCost` helpers.
- `queue.js` — the public flush-queue indicator over the wallet's existing FulcrumCluster: per
  tier the queue depth, until-flush, the flush count, and the withdrawable flag — public chain
  only, no server, no operator.
- `hash.js` — the note crypto family (the width-12 Poseidon2-Goldilocks mirror, the constants
  inlined for the browser, the genesis-parity oracle noted) + the OS-CSPRNG note-secret
  convention (the demo tag generator NEVER ships in the wallet).
- `README.md` — the phased plan: **Phase 2 = deposits (NO prover needed — the deposit is a
  plain 763-B covenant spend; the wallet's FIFO queue position becomes the note's leaf index
  at flush)**; **Phase 3 = withdrawals = THE S6 BROWSER PROVER (the named not-yet-built item —
  the Q100 Rust prover -> WASM; until S6 ships the wallet must not offer a withdrawal button)**.

**THE $83k CLARIFICATION (the owner's question, recorded):** the figure was the PROJECTED
permanent lock of the OLD M1-N anchor design AT MAINNET SCALE (2·D per pool × the seven real
tiers = 33.32B sats = 333.2 BCH ≈ $83k at $250/BCH) — never spent, never incurred; the
covenant-source audit found no genesis floor exists, the float-anchor ruling (live on all seven
chipnet pools) removed it, and the whole fleet's genesis capital is now ~2.5M sats (~$0.56).
**THE FUND-RAISE = ANOTHER TEAM'S LANE (not built, not ours — corrected per the owner
2026-12-13):** our deliverable to that team is the honest cost picture only — the genesis capital
(~$0.56, no fund-raise dollar needed for anchors), the recoverable deposit/liquidity capital
(net cost = the fees), and the operational runway.

## THE TIER FLEET — LIVE ON CHIPNET (2026-12-12, the owner's GO; seven pools, all confirmed)

The per-tier parameterization (one driver, `PQAI_D`/`PQAI_PHI`/`PQAI_TAG` env) + **THE W-ANCHOR
RULING**: the W covenant has NO genesis value floor (only the per-tx deltas are enforced), so the
fleet runs the FLOAT anchor (W born at 100k — the library's own default) — W = the live backing
exactly at all times, the fail-closed property holds (no roots before a flush), and the mainnet
ladder's anchor cost drops from ~333 BCH to ~$0.56. A `D ≤ PHI` guard refuses withdrawals the tier
cannot self-fund (every mainnet tier ≥ 10M ≫ PHI 210k; the chipnet small tiers simply don't prove
withdrawals — their D is below the real chain cost).

The seven tiers at the 1/1000th ladder (the denominations on chipnet are arbitrary — the wallet
cannot carry real-tier deposit proofs; the MECHANICS are what's proven; mainnet gets the real
ladder {10M·50M·100M·500M·1B·5B·10B} on its own GO):

| tier | D (sats) | genesis | flush | W after (the dispatch, live) |
|---|---|---|---|---|
| 1 | 10,000 | `636538feef663a44ff84b691aeeac34bf34a4bf95e56923c9b666e09b7aa19c7` | `c2c9efa5…` 66,389 B @371826 | 180,000 = 100k + 8×10k |
| 2 | 50,000 | `892b248d802d94a6889be76dd1e3f44bde25a3af343bfc51ccb97596662dd794` | `d1e76c4f…` 66,391 B @371828 | 500,000 = 100k + 8×50k |
| 3 | 100,000 | `1971f8d612e7b33b2e74f974c2db77601406bec6486b9ff27ab6286b2a4747c2` | `31430597…` 66,391 B @371831 | 900,000 = 100k + 8×100k |
| 4 | 500,000 | `ecb1c82319e93a4753912bbe5c22ea75fd9161cccb276d86b1caa4df3561f409` | — (awaiting depositors) | 100,000 (the float) |
| 5 | 1,000,000 | `ac413b3782b8f6ef01a6c3f32684bafc13e98f7bb77d5a98a4d9603a36a5d681` | `44abeb3a…` 66,391 B @371844 | 6,100,000 = 100k+8M−2M (post-withdrawal) |
| 6 | 5,000,000 | `8ff689cde95f4f497068d56f9be9bad4228b9750d2536031b84d144d729a7143` | — (awaiting depositors) | 100,000 (the float) |
| 7 | 10,000,000 | `8ca7a6443fa1e331d4321d49fdad00571df92632c0e0aca2b6a742a1158302d0` | — (awaiting depositors) | 100,000 (the float) |

**The tier-5 (1M) full self-funding lifecycle under the FLOAT anchor** — the exact mainnet shape:
flush `44abeb3a2edba323131b797a0c60a428f2293eb9ceed9cd2a1192531061f8303` @371844, then the m1n2
pair withdrawal (notes 0,1 @ root 0): the fund tx + the 4-tx chain `a0213276…` (A-opener, 87,445
B) / `bcdc76d0…` (A-tail, 87,200 B) / `cd1f76fa…` (B-opener, 97,599 B) / `ac97dbe6…` (B-tail + W,
86,514 B) — **CONFIRMED @ block 371866**. Fees 96,190+95,921+107,359+95,701 = **395,171 = 1.106
sat/B** (byte-identical the sfk3 class); tx3's outputs chain-verified: the W **6,100,000** =
100k+8M−2M (the float arithmetic exact) · two 790,000 payouts · the proven change 379,299
returned. Net withdrawer cost = the miner fees, exactly — no operator subsidy anywhere.

**`fleet-scan.mjs` — THE PUBLIC FLEET TABLE** (the queue/flush count per tier from the chain
alone): the lockings are READ OFF EACH POOL'S GENESIS TX on chain (the authority — derived
lockings hit the covenant-successor landmine and read empty histories). Verified output: tiers
1/2/3/5 each 1 flush, tiers 4/6/7 zero deposits (the real mainnet state), all queues 0,
8-until-flush at every tier. State files `fleet-t{1..7}-state.json` (600, untracked); the run
logs `/tmp/fleet-live.log` + `/tmp/fleet-t5.log` (VM).

Funding note (the honest ledger): the fleet-era wallet delta = **−2,953,301 sats** (verified
tx-by-tx); the wallet's larger drop during the day was the SFK3 pool's own 16.16M of locked note
backing (by design — the note secrets sit in the sfk3 state, withdrawable anytime). The 60 extra
faucet claims (+12M) funded tier 5's round.

## The public flush-queue probe (the owner's ask 2026-12-12: "is there any way to know what the current flush queue is?")

**YES — the queue is fully public on chain, by design.** Every deposit is a plain transaction
at the pool's PUBLISHED D-covenant locking, and every flush spends BOTH the D and the W UTXOs —
so anyone counts the queued deposits since the last flush with nothing but the registry's
lockings + a public electrum. `queue-scan.mjs` is that scan (usage in its header; run from this
dir): verified against the live m1n2 pool — 16 deposits counted from the chain alone, queue 0,
matching the operator state exactly. Deposits until the next flush = 2^k − queued. The covenant
keeps the same books: the D covenant's NFT commitment binds SHA-256(len ‖ chain) of the whole
queue and every flush re-derives it on chain (the flushBlob's SHA-256(0x10 ‖ chain) check), so
the public count and the covenant's accounting can never disagree. The wallet UX = a queue-depth
indicator over the same scan.

## The measured chipnet economics (D = 100,000 sats, the t-8 demo denomination)

- deposit 763 B; flush 66,377 B over 8 covenant inputs (keeper fee 70,000 = 1.05 sat/B); the pair withdrawal
  273,342 B over 4 txs (~$0.68 at $250/BCH), each tx fee-engineered to ceil(size × 1.1):
  tx0's fee rides the baton input; tx1's its 2 fresh carriers; tx2's its 7 funded middles; tx3's falls out of
  the W's D − PHI delta (40,000 + PHI = 75,000 ≥ 65,298).
- The ops wallet (the t-8's, `bchtest:qz8fagkvqmqzhl5u4l6m4hjxhrjrmjfvsgrtrzpjz9`) funded by 20 PoW faucet
  claims (200,000 sats each) + the existing balance.

## The three driver lessons (the debugging ladder kept: dbg-*)

1. **THE WALLET TX REDUCE BUG** (a one-character-class port error): `outputs.reduce((s, o) => o.valueSatoshis, 0n)`
   — the missing `s +` made outSum = the LAST output's value; the single-output phases passed by accident and
   the first multi-output wallet tx (the deposit fund) built a 11.7M-sat output array from a 10M input.
2. **THE wCategory LANDMINE (the real find)**: the plan MUST pass `wCategory: CAT_BYTES()` — the head PINS the
   W input's token category (`WCAT‖0x01`, gena100.mjs:62/307/332); without it the plan bakes the bench's
   `W_TEST_CATEGORY` and every REAL-pool withdrawal dies at the tx3 HEAD's UTXOTOKENCATEGORY check (~25% op,
   "OP_VERIFY"). The row-8 harness never caught it because its synthetic W carried the bench category. Found
   by the H1/H2 differential (poolOf100 vs makePoolD) after the A–G differentials ruled out the vector, the
   payout, the categories and the ring. The t-8's driver passed `wCategory: CAT_BYTES()` — the port dropped it.
3. **The pair-plan input map** (measured, not assumed): tx0 = 8 in (the baton + 7 funded) / 8 out;
   tx1 = 8 in (NFT_1A + 5 chained from tx0 + **2 fresh funded**); tx2 = 9 in (NFT_2B + 7 funded + the baton
   from tx0:0); tx3 = 9 in (NFT_3B + 7 chained from tx2 + the W). The record's "+baton/+W" counts are the
   WIRED forms; the byte sizes match the row-8 record exactly (65,983/65,738/66,329+9,994/65,292).

## The dry-run discipline (the driver's own gates ARE the dry)

`--dry 1` runs the ENTIRE driver against synthetic funding (a replenishing 10M UTXO per call, broadcast =
the computed txid, confirmations immediate) — the full lifecycle dry (setup → genesis → 32 deposits → 2
flushes → the real 57–95 s pair prove → the 4-tx chain) passed BEFORE any chipnet tx was broadcast. The
pre-pass libR gate (all four txs on both VMs with the built sources) runs before the fund tx; the final
libR re-verifies every wired tx before its broadcast. The wallet bug and the wCategory bug were both caught
by the dry — zero chipnet sats were spent on debugging.

State: `pqai100-chipnet-state.json` (mode 600 — it carries the 32 notes' nk/r lanes, chipnet demo grade).
Prover: `prover/target/release/pq-pool-prover pair --case m1q100@LEAF@0@CTX@WIT --set Q128 --seed K --out F`
(the 158-lane witness: nk[4] r[4] + 30 siblings × 5 lanes).

**M1-N STATUS (2026-12-11/12: BUILT, GATED, DRY-GREEN, AND LIVE ON CHIPNET — the real m1n2
rehearsal CONFIRMED end-to-end; pusd `ebd69b0` + this record)**: the prover cases `m1n<N>@LEAF0,LEAF1,…@0@CTX@WIT`
(m1n2 106,746 B / m1n4 107,938 B, the mutation sweeps 100% caught, the λ re-check ≥ 100-bit holding),
the engine fit (the m1n2/m1n4 grades + pair gates green: 344,203 / 358,692 / 360,147 / 366,246 B, the
N=1 shapes byte-identical), the W N-insert covenant (the chained absence walks, the battery green), and
THE DRIVER `--notes i,j,…` FLOW are ALL BUILT AND GATED — the full dry lifecycle GREEN end-to-end (16
DISTINCT deposits → flush → the m1n2 pair → the pis check → all four pre-passes incl. the W at 49.15% →
the 4-tx chain → 2×65,000-sat payouts → the state advance). **NOTE: the m1n rehearsal needs a FRESH pool
born at N=2** — the W covenant is N-baked at genesis (the deployed row-10 pool's W is the N=1 build, and
its 32 notes are the degenerate all-identical set per the deposits-index bug below): `setup → genesis
--n 2 → deposits → flush → withdraw --notes 0,1 --root 0` on a fresh `--state` file. Blocked at the
last session's end on a chipnet-wide electrum outage (ninja + imaginary both accept TCP, answer nothing;
the watcher at /tmp/el-watch.sh probes every 3 min). Dry-run first per the standing discipline. **THE REAL REHEARSAL (all CONFIRMED, merkle-verified)**:
a FRESH N=2 pool — thread `cfe4c6b2e41351dd17beed11d21ca8d2502b79a11d7c3ca6e477f1ca7d2c7346`, pool
`c99e08096817a7733223861564871eb9beca67050bfd5367171f8e794499a480`; genesis (D + the N=2 W born at
2×D) `04f508869d5f7625c17dcf2b2ab8242adb0593374dd305f4585664204c8ec47f` @370869; 16 DISTINCT
deposits @370872 (the deposits-index bug fixed — every leaf distinct this time); the flush
`41113e8a9c4676b4bea7e15c8d11f5241cf53fc8dd9a8dcc41b0e008b567d1ce` (66,577 B) @370874, root
`a356e03a…` == the offline tree ✓; **THE 2-NOTE WITHDRAWAL — the first N=2 domain-separated
post-quantum STARK withdrawal on a live network**: the m1n2 pair proved in 231 s, the 4-tx chain
tx0 `e8003246700e3119dc883d36b58c41baff7774fd3f2d422adf7e7aceff6a3afd` (87,445 B) → tx1
`40c899228338c4e3ef3c4bdb8303d5e942e17adc6a440f01be5f5314f30a7665` (87,200) → tx2
`0e991696de83002a753a40026f2763611fc7b4b90d4edd97c431b67bf17ed9c4` (97,599) → tx3
`d08892ab0666ffb60319cc449d7fe5be5a47175c4840f0dcb0c71f3014fb93b5` (86,480, the B-tail + the
W N-insert) — 358,724 B over 4 txs + the 5,270-B fund `d331444c…`, CONFIRMED @370886/370887;
**2 payouts of 65,000 sats executed publicly**; the W advanced to `d08892ab…:0` with BOTH
nullifier keys recorded; the receipt chain NFT_1A → NFT_2B → NFT_3B — both proofs verified on
chain. The state file: `pqai100-m1n2-chipnet-state.json` (mode 600, the 16 notes' nk/r lanes —
NEVER committed). The m1n4 shape remains bench-proven (the engine + covenant gates green); a
4-note rehearsal would take the same driver with `--n 4`.

**THE DEPOSITS-INDEX BUG (found by this tranche's M1-N dry run, fixed in the same session)**: the
deposits loop read `S.notes.length` for each note's derivation index, but the batch is pushed only
AFTER the loop — every note of a round was built as `note(0)`. **The row-10 rehearsal's 32 on-chain
notes are all IDENTICAL** (the same nk/r/leaf — the pool accepted the duplicate commitments, every
root matched on chain, and the single-note withdrawal proved membership of the shared leaf; the
mechanics all stand, but the rehearsal's anonymity set was degenerate, and an N=2 withdrawal of two
such notes carries the SAME nullifier twice — which the W's pairwise-distinctness correctly rejects:
the M1-N dry caught the bug exactly there). The fix: the per-deposit index = `S.notes.length + j`.
The next rehearsal (the m1n2 pool) carries DISTINCT notes — the honest correction of record.
