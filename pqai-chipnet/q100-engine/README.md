# r100 — the Q100 engine workbench (PQAI-Q100-BUILD-SPEC step 7, IN PROGRESS)

The Q100 port of Track 8's pool verifier stack: the model layer (the JS reference +
witness encoder) parameterized by the digest width, with the t-8 path kept byte-identical
(the regression oracle). Working tree on the VM: `pq-pool/r100/`; this is the mirror.

## Files

- `h40.mjs` — the 320-bit composite `H40(x) = SHA256(0x00‖x)[0..20] ‖ SHA256(0x01‖x)[0..20]`
  (cfg.rs H40 — the Merkle leaf/node hash AND the Fiat-Shamir transcript digest at width 40),
  `digestFn(h)` (32 → plain SHA-256, 40 → H40), and the digest-parameterized record-tree
  builders (`canonicalTree`/`lifoPrograms`/`lifoRun` — copies of the Track 4 scheme with the
  node hash as the digest function at h; the upstream copies bake `sha(a,b)[0..h]`, which at
  h=40 would be a 32-byte digest labeled 40 — exactly the weakened-digest class Q100 forbids).
- `modeln100.mjs` — `modeln.mjs` parameterized: the digest width from `set.digest` (32/40),
  the `[u64;5]`-lane caps/siblings at 40, the Pop/sampling at 40 (5 samples per digest,
  tail-first, rehash = H40(digest)), the DS repetition seed (`transcriptN(..., ds)` — the
  challenger's initial 8-byte LE buffer, absorbed before the shape bindings), and every
  Merkle/leaf hash through `digestFn(vk.h)`.
- `modela100.mjs` — `modela.mjs` (the layout-a model) at the same parameterization: 12 or 14
  public values, the path bytes at vk.h, the DS threading through `encodeA`/`verifyModelA`.
- `test-model.mjs` — the model gates.
- `dbg-*.mjs` — the debug harnesses of the verification campaign (kept for the record).

## The gates

- **GATE 1 (the digest-32 regression): GREEN.** modeln100/modela100 at digest 32 reproduce the
  ORIGINAL Track 8 model byte-for-byte on the t-9 S2 vector: the transcript hashes (×14),
  every encoded witness item (L/PTH/ACC/TBL/PT/G), both verdicts.
- **GATE 1b (the transcript oracle): GREEN.** The Q100 pair proof A's transcript — the model's
  12 hash inputs are BYTE-IDENTICAL with the Rust verifier's own TapH40 log
  (`transcript_hash_inputs` of the regenerated vector; the DS seed leads the first absorb:
  8 zero bytes then the batch separator — matching the recorded qcfg tap's first-buffer head).
- **GATE 2 (the Q100 acceptance): BLOCKED — one unresolved numerical divergence.** The full
  `verifyModelA` on the Q100 pair rejects at the AIR-at-OOD identity (`OOD constraint
  mismatch`), which starves the query path (the final-polynomial reject fires first in
  `encodeA`). Both JS AIR paths (`modeln.airCheckN` and `modela.airPartsN`) agree with each
  other; the same code passes the t-8.

## The verification ledger (everything upstream of the divergence, all byte/tap-verified)

- The transcript: all 12 hash inputs byte-identical to the Rust verify tap (the challenges
  follow deterministically — the Pop semantics: tail-first u64s, LE-of-reversed ≡ BE-of-original,
  verified against the p3 `HashChallenger`/`SerializingChallenger64` sources).
- The grinding semantics pinned from the p3 source: each grind site = squeeze(flush + one
  discarded byte) on a clone, then `check_witness`'s identical re-flush (the tap shows each
  grind-adjacent absorb twice, identical bytes), then absorb(witness) + flush — the model's
  collapsed single-hash form is provably equivalent (d1 == d2).
- The wire parse: every section byte-count matches `sections`; the OOD buffer's claim-order
  interleaving verified against the wire offsets; the input trees' canonical roots MATCH the
  committed caps for all three input rounds (the leaf hash H40(row‖salt), the walk, the query
  indices all correct).
- The PVs: byte-verified inside the first transcript absorb (the tap).
- The periodic columns: the content is EXACTLY the crate's RC_12 constants in the layout
  `[0, init_k(12-stride), internal(lane 0 only, rows 5-26), final_k, 0]` + the F/Pt/C lanes;
  the conversion + the zeta^32 evaluation double-verified in JS (the coefficient form vs the
  direct 1,024-point Lagrange domain sum — identical on both the t-8 and the Q100).
- The DAG structure: the op histogram, the public reads (cols 0-9 = ROOT[5]‖NF[5]), the
  selector uses (is_first_row/is_last_row/is_transition — all three exercised by the t-8's
  DAG too), the scale convention (the t-8 passes ONLY with the Dd-multiplied form — confirmed).
- The vk derivation: a full field-by-field diff t-8 vs Q100 — only width/numPublic/h/numVals
  differ; the quotient-side constants (shifts/kc/zpConst) identical (same geometry).
- The vector export: the Rust `dag_row_check` (the exported DAG evaluated on trace rows 0-2)
  passes — the export is correct; the p3 verify accepts the wire-decoded proof.

## The next oracle (the scoped continuation)

A Rust-side OOD evaluation of the exported DAG (`dag-ood` in the prover): zeta/alpha passed in
as the tap-verified hex, the OOD from the in-process wire decode (NO JSON serialization in
between — a JSON.parse of the dumped tree f64-rounds integers > 2^53, a trap recorded below),
the periodic conversion mirrored exactly, the DAG eval + the quotient side (the zpConst/kc
formulas and the EF-basis `recomp` ported term-for-term from the JS). The first divergent
number between the two implementations of "the same" math pinpoints the semantic gap.

## The landmines recorded (all measured)

1. **`JSON.parse` f64-rounds integers > 2^53** — comparing the decoded-proof dump against the
   model showed ±~2048 diffs on ~1.2e19 values: the JS JSON.parse, not the decode. Any
   big-integer comparison must go through bytes or strings.
2. The tap log: `s2 qcfg`'s tap wraps the PROVE (a different statement than the pair vectors —
   the caps differ); the vector's own `transcript_hash_inputs` (the VERIFY tap, written inside
   `run_case`) is the right oracle — and `cmd_prove`'s PQTAP env dump is consumed by
   `run_case`'s internal tap (the patch's tap comes back empty; use the vector field).
3. The tap is thread-local: the rayon grinding workers' hashes never record (the find_witness
   clones flush on their own threads) — the tap only shows the main thread's ~15 buffers.
4. The p3 `HashChallenger` is a sponge: `observe` clears the output buffer; `flush` sets
   input_buffer = the digest (chaining); samples pop the output tail-first.
5. The periodic lanes: the Q100's 15 columns = 12 RC lanes (lane 0 carries the internal
   constants at rows 5-26, lanes 1-11 zero there) + F + Pt + C; the row layout within the
   period-32 column = `[load(0), init rows 1-4, internal rows 5-26, final rows 27-30, pad(31)]`.
6. `dag_row_check` only evaluates rows 0-2 — right there ⟹ right everywhere (the node
   semantics are row-independent), but it is NOT a full-row oracle.

## Debug aids currently on the VM prover (NOT in the mirror; env/arg-gated, harmless)

- `s2.rs`: the qcfg tap dump to `/tmp/tap-ds0.json` (the prove-side tap).
- `main.rs`: `decode-dump --vector V` (the decoded-proof JSON tree — f64-trap warning above),
  the `PQTAP` env dump on `prove` (superseded by the vector's own field), and a `dag-ood`
  stub in progress.
