# bls12-381/ — the BN254 → BLS12-381 migration workspace

The EF's BN254 classical-security warning (blog.ethereum.org/2026/12/06/bn254-security-warning,
2026-12-06 — no technical detail published) forced the curve migration. This directory is
the complete, oracle-validated migration of the production pool circuit off BN254:
**the OFFICIAL BLS12-381 Poseidon parameters through the circomlib optimized form, the
circuit port, the JS client-side hash, and the regenerated fixtures — all cross-checked
against circomlib's published BN254 arrays as ground truth.**

Everything here ran on `apecsdev-namecheap` (`/root/bls-test/`, the work VPS per user
order — the local VM is OUT for this work). The continuous evidence run:
`migration-log-2026-12-07.txt`. The ceremony package (the 3-slot PoT + zkey plan):
`hushyourmoney/docs/BLS12-381-CEREMONY-PACKAGE-2026-12-07.md`.

## What shipped (2026-12-07, the overnight session)

| piece | result |
|---|---|
| the grain generator, pure-Python port (`grain_port.py`) | reproduces the official BLS12-381 params **byte-for-byte** (195/340 constants + both MDS) — validated against the sagemath-docker official run; then generates the official BN254 constants for the regression |
| the S/P sparse-constants derivation (`derive_sp.py`) | **DUAL ORACLE PASSED**: (1) derivation from the OFFICIAL BN254 grain constants reproduces circomlib's published `POSEIDON_C/S/P(t)` **byte-for-byte, t=3 AND t=5** — which also proves circomlib's BN254 permutation ≡ the official sage reference; (2) derived-optimized ≡ official-plain on random inputs — 0/200 mismatches, both curves, both t |
| the circuit port (`circuits/*_bls12381.circom`) | compiles `-p bls12381` at **247,128 constraints** (194,649 nonlinear + 52,479 linear; 2 pub, 174 priv, 245,609 wires) — **pot18 stands** (247,131 with I/O < 262,144; margin 15,013) |
| the JS client hash (`poseidon-bls12381.mjs`) | circuit oracle 10/10 witness accepts on BOTH curves; negative controls rejected; JS vs Python 0/100 mismatches; the zh ladder JS ≡ Python (21/21) |
| the fixtures (`fixtures-bls12381/`) | all 5 regenerated under BLS Poseidon (transfer/shield/unshield/transfer2/deposit); **witness oracle 5/5** against the compiled wasm |

## The t=7 extension (2026-12-10) — the multi-asset note arity

The multi-asset pool generation (owner order 2026-12-09: PUSD + any fungible
CashToken + BCH, fees carved from in-pool BCH) needs the six-field note
`Poseidon(6)(catHi, catLo, value, ownerPub, rho, r)` — circomlib's `Poseidon(n)`
convention is t = n+1, so the note arity is **t=7**. Everything below is the same
oracle discipline, extended to the new arity:

- **R_P=63 from the OFFICIAL calculator** (`calc_round_numbers.py`, committed here
  as fetched from `extgit.isec.tugraz.at/krypto/hadeshash` code/): n=255, t=7, alpha=5,
  M=128, security_margin=True → raw R_P=57 → rounded up to the closest multiple of t
  = **63 = 7×9**. The rule was validated by reproducing the two DOCUMENTED
  invocations exactly (t=3: raw 56 → 57 ✓; t=5: raw 56 → 60 ✓), and 63 coincides
  with circomlib's own hardcoded `N_ROUNDS_P[t-2]` for t=7 — so the verbatim-template
  discipline (circomlib's poseidon.circom, constants include swapped ONLY) holds.
- **The official t=7 reference run**: `generate_parameters_grain.sage 1 0 255 7 8 63
  <BLS prime>` — sagemath docker. LANDMINE: the VPS QEMU vCPU (2.5+) lacks SSE4.2/POPCNT
  so the official sage tool CANNOT run there (numpy X86_V2 baseline check); the t=7
  official run executed on the `apecsdev` VM, the same image that produced the
  committed t=3/t=5 references. Output: `params/poseidon_t7_bls12381.txt`
  (497 constants + the 7×7 MDS; sha256 `cde1ee88…f3a290`).
- **`grain_port.py` extended** (the `bls_t7` case): reproduces the official t=7 file
  **byte-exact** (497 constants + MDS) — the third official oracle point.
- **`derive_sp.py` extended to t=7** — and the byte-regression got STRONGER:
  circomlib publishes constants for EVERY arity t=3..17, so the BN254 t=7 grain
  constants (`params/poseidon_t7_bn254.txt`, the official sage run — port output
  value-identical) derive to circomlib's published t=7 arrays **byte-exact**
  (C/S/P) — the derivation is now proven AT the target arity, not only at t=3/5.
  Functional equality on the BLS field: 0/200 mismatches at t=7.
- **The emitters**: `make_bls_circuits.py` emits the t=7 C/M/P/S branches
  (`circuits/poseidon_bls12381_constants.circom`, new sha256
  `ce73df8c…085e025fa` — the only regenerated output that changed; all other
  outputs byte-identical to the committed versions, the regeneration self-check);
  `poseidon-bls12381.mjs` tables t=7 (the JS client hash now covers Poseidon(6)).
- **The oracle suite extended** (`build_oracles.sh` now compiles SIX check circuits
  — t=3/5/7 × both curves; `oracle_bls_poseidon.py` runs all of them):
  circuit oracle **t=7 10/10 on BOTH curves** (BLS with our constants; BN254 with
  circomlib's own published t=7 arrays through the same verbatim template),
  negative controls (out+1) REJECTED at t=7 on both curves, JS vs Python
  **0/150 mismatches** (50 per arity), zh ladder unchanged (21/21).
  Fresh evidence: `oracle_bls_poseidon.log`.

## The derivation (the closed forms — validated, not guessed)

Given the official grain parameters (round constants `c[0..R_F+R_P-1]` as t-vectors, MDS
`M` in math orientation, R_F=8), the circomlib optimized layout is:

- `M` (stored) = transpose of the grain MDS — the math matrix is the grain matrix as printed.
- `P`: row 0 = `M[0][:]`; rows 1.. = `M_sub^R_P · M[1:][:]` where `M_sub = M[1:][1:]`.
- `S_j = [M[0][0]] ‖ (M[0][1:]·M_sub^(j−R_P)) ‖ (M_sub^(R_P−1−j)·μ)` where `μ = M[1:][0]`
  (the row part uses NEGATIVE powers of M_sub; the column part counts down from R_P−1).
- `C'` layout (length `t·R_F + R_P`): slot 0 = `c_0`; first-half slots r=1..R_F/2−1 =
  `M⁻¹·c_r`; the middle slot + the R_P partial scalars solved from the square
  `(t+R_P)` constant-part linear system (K0 + K1_j + K2_i); second-half slots =
  `M⁻¹·c_{R_F/2+R_P+1+r}`.
- Structural recon (`hypotheses.py`): every closed form confirmed against circomlib's
  published arrays BEFORE the solve — M orientation, P, S row0/rows/columns, all C slots.

The one-step bug found on the way (recorded for the next derivation): the K1/K2 constant
targets must include the ENTRY constant's sub-part propagated as `M_sub^j·c'_0[1:]`
(the `carried_const` helper in `derive_sp.py`).

## The port discipline (minimum diff, 1:1 parity)

The deployed BN254 sources are UNTOUCHED. The BLS copies are generated from them by
`make_bls_circuits.py` (regeneration script, never hand-edited copies):

- `poseidon_bls12381.circom` — circomlib's `poseidon.circom` VERBATIM except the include.
- `note_bls12381.circom` — `note.circom` with the include swap (+ curve-accurate comments).
- `noteappend_bls12381.circom` — include swap + **the regenerated depth-20 zero ladder**
  (the BLS tree's zero-hashes change; values in `zh_bls12381.json`).
- `pool4_bls12381.circom` — the note/noteappend include swaps + **THE ONLY LOGIC CHANGE
  in the whole port**: `FieldToBE256`'s `Num2Bits(254)` is a BN254-ism (every BN254
  element < 2^254); BLS12-381 elements reach bit 254, so the decomposition widens to
  `Num2Bits(255)` and pads only the single top bit. The 32-byte BE preimage semantics
  are UNCHANGED (top bits zero; byte 0 < 0x80 on BLS vs < 0x40 on BN254). The 253-bit
  actionHash truncation holds a fortiori (2^253 < p). Cost: +1 constraint per
  FieldToBE256 instance × 8 = the +8 over BN254's 247,120. The witness oracle caught
  this — the first compile (247,120) failed all 5 fixtures exactly at `Num2Bits`.

## Run recipes (the VPS workspace `/root/bls-test/`)

```bash
cd /root/bls-test/bls12-381    # this directory, synced there
python3 grain_port.py          # oracle vs the official BLS params → byte-exact (t=3/5/7)
python3 parse_circomlib.py     # needs ../node_modules/circomlib (circomlib 2.0.5)
python3 hypotheses.py          # the structural recon
python3 derive_sp.py           # THE DERIVATION — dual oracle (t=3/5/7)
python3 make_bls_circuits.py   # emits ../circuits/*_bls12381.circom + constants
cd /root/bls-test
./circom circuits/pool4_bls12381.circom --r1cs --wasm -p bls12381 -o build_bls/
bash bls12-381/build_oracles.sh        # the six circuit-oracle check circuits (t=3/5/7 x both curves)
python3 bls12-381/oracle_bls_poseidon.py   # circuit + cross-language + zh oracles
node bls12-381/gen-our-fixtures-bls12381.mjs   # the 5 fixtures → fixtures-bls12381/
for f in fixtures-bls12381/input-*.json; do
  node_modules/.bin/snarkjs wtns calculate build_bls/pool4_bls12381_js/pool4_bls12381.wasm $f /tmp/w.wtns
done   # the witness oracle — 5/5
```

## Artifact hashes (2026-12-07)

```
3d8bad9a432b548b6104a4d09cbff4e1295f84aba8b0ccea1f18f872e3fa2c81  build_bls/pool4_bls12381.r1cs   (47,815,700 B)
369ae1989830d032a63c960fac054aacb1449a1082a675373faeff3c564462b4  build_bls/pool4_bls12381_js/pool4_bls12381.wasm (2,310,864 B)
c19b23644819d876211bf847c385c0e6e61f70f5425d566f2f8b1248fb77fa73  circuits/pool4_bls12381.circom
ab020b30c8d919f9ec23fbe2fa007c8b5cd594bdfdc5538bd5e68d2d22730271  circuits/poseidon_bls12381.circom
5efee3620e8f8269dce2d40f042419288862f89e7da33cdb71e724c7eca32f25  circuits/poseidon_bls12381_constants.circom
d4ff3a0741b58a765da40aa413e5caac6fe991c470c6024483d43d59cc80a04b  circuits/note_bls12381.circom
f9371cf1c51424dad4797d66e43f5c2708f86ef10775cf3f452ee58b1b3f7011  circuits/noteappend_bls12381.circom
b70fcfbbbad64832a46c1f5c38c0fff4d65b4c4a58d9a5fd2cee806458837f62  pot18_bls_0000.ptau (150,995,200 B — the ceremony START)
```

## File map

- `grain_port.py` — the pure-Python port of the official grain generator (the ORACLE:
  byte-exact vs `params/poseidon_t{3,5,7}_bls12381.txt`, then generates the BN254 set
  — t=3/5/7 for the multi-asset note arity; see the t=7 extension section above).
- `calc_round_numbers.py` — the OFFICIAL round-number calculator, committed as fetched
  from the hadeshash repo (the R_P source of record: the t=7 → 63 invocation).
- `parse_circomlib.py` — parses circomlib's `poseidon_constants.circom` (the regression
  ground truth; regenerable — the 1.9 MB JSON is not committed).
- `hypotheses.py` — the K-system structural recon against circomlib's published arrays.
- `derive_sp.py` — THE derivation + both oracles; writes `derived_constants_bls12381.json`.
- `make_bls_circuits.py` — emits the constants file (circomlib's exact format), the
  template copy, the note/noteappend/pool4 ports + the regenerated zh ladder.
- `poseidon-bls12381.mjs` — the JS client hash (ffjavascript F1Field over the BLS prime);
  reads `poseidon_bls12381_constants.json`; exports `poseidonBls(inputs)` + `zeroLadder(20)`.
- `js_oracle.mjs`, `oracle_bls_poseidon.py`, `build_oracles.sh` — the oracle suite.
- `gen-our-fixtures-bls12381.mjs` — the 5-fixture regeneration (the `gen-our-proofs-v3.mjs`
  shape, BLS Poseidon, no proving — the phase-2 zkey does not exist yet).
- `fixtures-bls12381/` — the 5 witness inputs + metadata (the phase-2 proving inputs).
- `params/` — the official grain outputs: BLS12-381 t=3/5/7 (the sagemath-docker runs,
  2026-12-07 + the t=7 addendum run 2026-12-10) + BN254 t=3/5/7 (the grain-port-generated
  regression set; the t=7 one byte-checked against the official sage run).
- `zh_bls12381.json` — the regenerated depth-20 zero ladder.
- `migration-log-2026-12-07.txt` — the continuous evidence run (steps 1–8).

## What is deliberately NOT here

- The proving assets: no zkey exists until the 3-slot phase-2 ceremony completes
  (see the ceremony package). The r1cs/wasm are build artifacts (hashed above), not committed.
- The on-chain verifier port (the `chunked/bls12-381` grouped-residue generator) — the
  next build phase after the ceremony, per the migration pipeline.
- The MPC entropies — NEVER published (the standing rule).
