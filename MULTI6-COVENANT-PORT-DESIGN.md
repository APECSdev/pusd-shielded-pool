# MULTI6-COVENANT-PORT-DESIGN.md — the multi-asset fee-from-pool generation's on-chain rules

**Status: the design of record for the hook/program port (ruling `112b4b5` item 5, made
concrete). The circuit is the spec: `circuits/pool-multi6_bls12381.circom` (FROZEN at
`e37d1f66…`, 216,868 constraints, the three-slot ceremony chain
`role2-proving-assets-multi6-bls12381-v1`). The covenant mirrors the proof's public legs
exactly; anything the proof does not constrain, the hook pins by introspection.**

## 1. What dies (ruling item 3 — removal, not permissionless-izing)

The fuel pair and its 4c/4g tag checks, the lock/refill cycle, blanks, the vending
machine, the guard, the minting NFT's ongoing role. **The only mint in the pool's life =
genesis (the one-time state NFT; the category never mints again).** Nothing is consumed
per action: the program dust, the walks, the state, the BCH float, and the token
holdings all self-perpetuate inside the action tx. There is no operator key in any
supply or liveness path and nothing to re-supply — nothing to cut off.

## 2. The transaction shapes (single tx per action; the class dispatch)

Program inputs are FIXED: 0, 1, 2 = three tokenless program-dust UTXOs (locked to R,
self-perpetuating), 3 = the state NFT (locked to R). The BLS program is the four-input
shape — unchanged. Walk inputs FIXED: 4 = walkA, 5 = walkB (locked to the walk scripts,
self-perpetuating). The communal BCH float: input 6, ALWAYS present, locked to the
H-locking (§4). Token holdings of the action's public category: input 7 when it exists
(locked to the H-locking). The user's deposit: the last input, P2PKH, signed by the
user (entry is public by definition).

| action class (from the VERIFIED carrier) | TXINPUTCOUNT | index 7 | index 8 |
|---|---|---|---|
| transfer / multi2 (pvAbs=0) — incl. the zero-user-IO fee carve | **7** | — | — |

**THE multi2 LIVENESS VERDICT (measured against the hook, 2026-12-11): the two-token
zero-fee class is BENCH-ONLY BY WIRE NECESSITY — a standalone multi2 CANNOT BROADCAST.**
The M4 check pins the float to `fOut === fIn + bch − 2·bch·bchSign` EXACTLY
(pool-hook-multi6.mjs M4, `OP_NUMEQUALVERIFY`), and every other sat flow is pinned the same
way: the dust pair (M3), the walks, the state leg, the 0-sat carrier — and the E-class count
pin (8 outputs exactly) forecloses a change leg. With the multi2's `bch=0` the action's
total input value equals its total pinned output value: **zero sats remain for a miner fee**,
and the 1-sat/B relay floor (~55k sats at this action size) is unreachable. This is not a
tooling gap: the multi2+fee combination is INEXPRESSIBLE under honest conservation (a fee
needs a BCH-sentinel slot; two token in-notes leave none — the recorded design conclusion
the sweep generator already encoded), and the hook's exact-value pins close every external
escape. The class exists to prove the circuit's two-category property — which the acceptance
suite's `multi2` positive and the sweep's 12 multi scenarios DO prove, in-VM — and any
live two-token action would need a wire redesign (a fee-input variant would trip the class
dispatch/count pins — a v0.2 wire change, not an extension). The live five-class matrix
(2026-12-11, chipnet) is therefore the COMPLETE live set.
| unshield (pvAbs>0, pvSign=1) | **8** | tokH (H-locking) | — (payout @9) |
| deposit-SPAWN (pvAbs>0, pvSign=0, category's first shield) | **8** | user P2PKH (depCat FT = pvAbs) | — |
| bch-topup (pvAbs=0, bchSign=0) | **8** | user P2PKH (plain sats) | — |
| deposit-EXISTING (pvAbs>0, pvSign=0) | **9** | tokH (H-locking) | user P2PKH (depCat FT = pvAbs) |

(The first six inputs are ALWAYS [prog0, prog1, prog2, state, walkA, walkB] — the BCH float
rides index 6 as the SEVENTH input; the classes add zero, one, or two inputs beyond it.)

The program's graph pin becomes a RANGE: TXINPUTCOUNT ∈ [7, 10) (the generator-edit class
proven at v3's GRAPH 3→5 edit). The HOOK pins the exact count per class — the dispatch
runs on the carrier fields AFTER check 6 verifies them against the proof, so the class
is proof-bound before any shape check consumes it. **The coverage kill (the DC check):**
a deposit-class carrier REQUIRES count 8 or 9 — at count 7 neither deposit block fires,
and without the explicit kill the notes would gain value with NOTHING on chain providing
it (the nothing-from-nothing theft class). Every other (carrier, count) pair already dies
at its own block's count pin: unshield at ≠8, topup at ≠8, transfer at ≠7.

Outputs: 0 = the 210-B carrier OP_RETURN (§3 — the 12-field packed layout MINUS newRoot);
1 = the new state (locked to R, pool-cat
mutable NFT, 0 FT, commitment = newRoot ‖ finalNullRoot — first half hook-pinned, second
half walkB-pinned; the commitment's FIRST HALF carries newRoot ON-CHAIN, which is how the
off-wire newRoot stays proof-bound); 2, 3, 4 = the fresh program dust; 5, 6 = walkA′/walkB′; 7 = the BCH
float′ (H-locking); 8 = the token holdings′ (H-locking, category depCat — present on
deposit and unshield); the unshield payout at the pinned index (P2PKH, depCat, pvAbs,
sats = PINNED_DUST 1000); deposit classes may carry the user's change as ONE final
output (TXOUTPUTCOUNT = class-count or class-count + 1; the change can only come from
the user's own input sats — every pool leg is pinned exact, so nothing of the pool's can
leak into it).

## 3. The carrier (the WIRE = 210 B, the actionHash PREIMAGE = 242 B — FROZEN with the
circuit; LE limbs, the deployed convention)

```
THE WIRE (out0's OP_RETURN push, 210 B — the 223-B standard data-carrier limit is
TRANSACTION-TOTAL, so a 242-B push would not relay; newRoot therefore leaves the wire):
[0..32)   nf0        LE   — the nullifier set SMT walks + the R2 nf0≠nf1 (in-circuit)
[32..64)  nf1        LE
[64..96)  cm0        LE   — pinned into the out-note NFTs' commitments… (see §5)
[96..128) cm1        LE
[128..160) cm2        LE
[160..176) depCatHi   LE16 — the deposit category, bits 255..128
[176..192) depCatLo   LE16 — bits 127..0
[192..200) pvAbs      LE8  — |public TOKEN flow|
[200..201) pvSign          — 0 = in (deposit), 1 = out (unshield)
[201..209) bchAbs     LE8  — |public BCH flow| (topup / the fee carve)
[209..210) bchSign          — 0 = in (topup), 1 = out (fee carve)

OFF-WIRE: newRoot — the 12th packed field. On-chain it rides out1's commitment FIRST
HALF (check 9 pins the match), which is a TIGHTER binding than the old carrier compare:
the proof itself pins the state's root. The wire prefix: 6a 4c d2 (OP_RETURN PUSHDATA1 210).
```

The actionHash (public input n1) = SHA256 over the SAME twelve fields in BIG-ENDIAN order
(the frozen packed layout — INCLUDING the off-wire newRoot as the 12th field) with the top
3 bits cleared — the hook REVERSEBYTES's each multi-byte limb (the deployed check-6
pattern; the 1-byte signs need no reversal) and concats in the frozen order. The preimage
is 242 B; the WIRE size pin moved 201 → 210.

The LE-limb convention is kept so the walk scripts' key extraction (BIN2NUM + RSHIFT
on the carrier's nf slices) and the nullifier SMT tooling are BYTE-UNCHANGED.

## 4. The H-locking (the STATE-PIN covenant — one script, every holdings UTXO)

**Revised (the cycle break):** the first draft pinned the program R's locking inside the
H-locking — but that is CIRCULAR (R's hook pins the H-locking's hash; an H-locking that
embeds R's locking changes R's bytes with every iteration — no fixed point exists). The
correct break comes from the new generation's own structure: **the state NFT is the ONLY
pool-category mutable NFT that can ever exist** — no blanks, no fuel tags, no minting NFT
("the only mint in the pool's life = genesis; the category never mints again") — and any
transaction that spends it must execute R successfully, i.e. it IS a real Groth16 action.

So the H-locking is ONE minimal covenant pinning the state's SHAPE:
`<3> UTXOTOKCAT <catMutable 33B> EQUALVERIFY <1>` — a holdings UTXO can only be spent
in a transaction whose input 3 carries the pool category as a mutable NFT (= the state
UTXO, the only one in existence), whose spend requires a valid action, whose hook enforces
the holdings' continuity rules for that same tx (§5). The holdings cannot move outside a
real action; the program R IS the holdings covenant's enforcement engine. THE WALKS need
NO new leg at all — the deployed walk scripts already pin the same state shape ("the STATE
input is the pool's state NFT", the same pin as the hook's check 2), and the new generation's
no-other-NFTs property makes that pin absolute. The walks' only delta is the carrier length
(201 → 242).

## 5. The hook checks (pool-hook-multi6.mjs — the port of pool-hook-bls.mjs)

| # | check | vs the deployed BLS hook |
|---|---|---|
| 1 | tx.version == 2 | unchanged |
| 2 | state input (3) carries the pool category as a mutable NFT | unchanged |
| 3 | out0 is exactly OP_RETURN <210 B> | 201 → 210 (newRoot off-wire — §3) |
| 4 | split the payload at the frozen offsets (11 wire fields, mixed sizes) | new split chain |
| 4w | walkA/walkB lockings pinned by SHA256 (indexes 4/5) | unchanged |
| 5 | n0 == the state commitment's first half (the stored note root) | unchanged |
| 6 | n1 == SHA256(242-B packed preimage, BE limbs — the 12th field newRoot read from out1's commitment first half), top-3-bits cleared | the packed layout; the preimage stays 242 B |
| 8m | THE CLASS DISPATCH + THE MULTI LEGS (below) | replaces the balance check |
| 9 | out1 = the new state, locked to R, NFT-only, commitment first half = newRoot (read FROM it into the check-6 preimage — the off-wire binding, §3) | amount pin 0-FT (the balance no longer rides the state) |
| 11 | drop-to-D0 exit discipline | unchanged |

**8m — the multi legs** (every field consumed here is already proof-bound by check 6):

a. **The shape dispatch**: TXINPUTCOUNT per the class table above; TXOUTPUTCOUNT per
   class (deposit classes allow the +1 user-change output).

b. **The BCH float** (always): input 6's locking hash == the H-locking; the float
   output's locking == the same; `out_sats == in_sats + bchAbs·(1−bchSign) − bchAbs·bchSign`.
   With every other pool pair pinned exact (c) and no public BCH output, **the float's
   shortfall IS the fee — nothing beyond the proof-declared bchAbs can vanish.** On a
   fee action the fee == bchAbs exactly (transfer) or bchAbs − 1000 (unshield, the
   payout dust); on a deposit/topup the fee and the user's change come out of the
   user's own input sats (user-authorized — the float still moves by exactly +bchAbs).

c. **The dust pairs**: inputs 0,1,2 ↔ outputs 2,3,4 and input 3 ↔ output 1 and inputs
   4,5 ↔ outputs 5,6 — bytecode equality (same lockings) and value equality (exact).

d. **The token legs** (pvAbs > 0):
   - deposit: the user input's category == depCat (introspected, composed from the
     carrier's two 16-B limbs, reversed to on-chain order) AND its FT amount == pvAbs.
     Spawn: the new holdings output's FT == pvAbs, category depCat, H-locking. Existing:
     `holdings_out == holdings_in + pvAbs`.
   - unshield: input 7 = the depCat holdings (H-locking);
     `holdings_out == holdings_in − pvAbs`; the payout output's category == depCat,
     FT == pvAbs, sats == 1000. **You cannot unshield X without spending X notes** —
     the circuit's tokenSlot binding + this introspection jointly.

e. **The sentinel**: depCat == 0 means the public flow is BCH — a pvAbs>0 with the
   sentinel is only expressible as the BCH legs (b) (the circuit's one-hot slots make
   a token flow on the sentinel category inexpressible in the proof; on-chain the deposit
   binding dies naturally — no real category is the all-zero txid, so no token input can
   match a zero depCat).
f. **The deposit-class completeness kill (DC)**: a deposit-class carrier REQUIRES count
   8 or 9 — at count 7 neither deposit block fires and, without the explicit kill, the
   notes would gain value with NOTHING on chain providing it. Every other (carrier,
   count) pair dies at its own block's count pin.

## 6. The new rejection classes for the gates (ruling item 6)

Fee over-carve (a BCH delta beyond the declared bchAbs — the float pin breaks);
cross-category converter (circuit + the deposit binding); unknown-category out (the
payout/holdings category introspection); wrong-unshield (payout category ≠ depCat or
amount ≠ pvAbs); spawn-vs-existing confusion; walk theft (a walk or holdings spend with
no R input — the H-locking/walk R-pin legs); dust-pair tamper; shape confusion (every
class's count/position table); carrier tamper at every offset; the full legacy battery
(root/nullset/state/commitment/actionHash tamper classes).

## 7. The deploy + op tooling (no lock, no refill, no blanks)

`pool-deploy-multi6`: anchor → the one-time genesis mint (the state NFT only — no
blanks, no guard, no vending) → the deploy tx creates the initial UTXO set: the state
NFT (commitment = the empty-tree root ‖ the empty-null-set root), three program-dust
UTXOs, walkA/walkB dust, and the BCH float (H-locking, seeded with the initial BCH
backing — the rehearsal float). No token holdings exist at genesis (every category
spawns on its first deposit).

`pool-op-multi6`: prove-first — build the action tx for the class, compute the fee
F ≥ 1 sat/B, set bchAbs = F (fee actions) or the topup amount, generate the witness
against the final chain zkey, VM-evaluate EVERY input consensus + standard, broadcast
the single tx. The state file tracks: the note tree, the nullifier SMT, the per-category
holdings outpoints, the BCH float outpoint, the program-dust/walk outpoints.

## 8. Carries (unchanged from the deployed BLS generation)

The walk scripts' SMT mechanics (the nullifier set stays the hook-level SHA256 SMT —
the LE carrier nfs keep the key extraction byte-identical); the zh ladder (the tree
layer is Poseidon(2) nodes — `zh_bls12381.json`); the R2/R3 fixes (nf0≠nf1 + the
append ladder, in-circuit); nPublic 2 (the on-chain 2-scalar verifier carries over);
the VK-parametric bench build (`BLS_VK_FIXTURES` = `our-multi6.fixtures.json`).
