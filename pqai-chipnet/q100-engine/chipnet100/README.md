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

**M1-N STATUS (the driver DONE — pusd `ebd69b0`; the FULL DRY LIFECYCLE GREEN; the real rehearsal pending the chipnet electrum recovery)**: the prover cases `m1n<N>@LEAF0,LEAF1,…@0@CTX@WIT`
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
the watcher at /tmp/el-watch.sh probes every 3 min). Dry-run first per the standing discipline.

**THE DEPOSITS-INDEX BUG (found by this tranche's M1-N dry run, fixed in the same session)**: the
deposits loop read `S.notes.length` for each note's derivation index, but the batch is pushed only
AFTER the loop — every note of a round was built as `note(0)`. **The row-10 rehearsal's 32 on-chain
notes are all IDENTICAL** (the same nk/r/leaf — the pool accepted the duplicate commitments, every
root matched on chain, and the single-note withdrawal proved membership of the shared leaf; the
mechanics all stand, but the rehearsal's anonymity set was degenerate, and an N=2 withdrawal of two
such notes carries the SAME nullifier twice — which the W's pairwise-distinctness correctly rejects:
the M1-N dry caught the bug exactly there). The fix: the per-deposit index = `S.notes.length + j`.
The next rehearsal (the m1n2 pool) carries DISTINCT notes — the honest correction of record.
