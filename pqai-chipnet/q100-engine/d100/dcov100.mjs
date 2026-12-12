// PQAI Q100 ROW 8 (the d-lane): the D-state covenant, its flush coordinator and the flush worker at digest 40 —
// the t-9 d/dcov.mjs port to the Q100 hash family (p2/p2gl12.mjs, the 5-lane digests). Design per d/README.md
// (DESIGN-T9 sec. 2, sec. 6 S4), with the measured width-12 deltas:
//   D-state commitment (73 B): 0x44 || queue (40) || depHash (40)
//     queue   = SHA-256(len (1 B) || chain), chain' = SHA-256(chain || C) per deposit, from chain = Z40 (40 zero
//               bytes) after each flush; len < 2^k before a deposit (k = 4)
//     depHash = SHA-256(count (4 B LE) || F), count = leaves in the tree (a multiple of 16), F = the frontier at
//               levels 4..29 (26 x 40 B): F[l] = the left node at level l if bit l of count is 1, else Z40
//   Node and leaf bytes are 5 lanes u64 LE (the HEAD ROOT push format). The deposit tree is Poseidon2-Gl-12
//   (r100/p12gl.mjs; the zero-hash ladder r100/genesis100.mjs), depth 30, leaf i at index i.
//   The flush: 41 compressions over 6 WORKER inputs. The S0-shape measurement said nMax = 8 at 983,633
//   op/compression (q100-engine/p2/results/q100-flush-fit.json), but the t-9 byte-program interpreter adds
//   ~16K op/compression over the S0 loop (measured live: 8 compressions = 8.05M = 100.18% of the 8.03M budget
//   — OVER), so the split is BALANCED AT 7 (7+7+7+7+7+6 = 41, every worker <= 87%):
//     w1 (7):  the tree of leaves 0-7 (A8), exporting A8
//     w2 (7):  the trees of leaves 8-11 (B4) and 12-15 (C4); (B4,C4) -> B8, exporting B8
//     w3 (7):  L:A8 L:B8 C -> X16; path levels 4-9, exporting H10
//     w4 (7):  L:H10; path levels 10-16, exporting H17
//     w5 (7):  L:H17; path levels 17-23, exporting H24
//     w6 (6):  L:H24; path levels 24-29, exporting ROOT
//   MID = A8 || B8 || H10 || H17 || H24 || ROOT || X (7 x 40 = 280 B). X is the node entering level l0 (the
//   lowest zero bit of count at or above 4), asserted by whichever worker holds level l0 and written to F'[l0].
//   THE RING at Q100: the slots hold 40-B epoch roots, the empty value is Z40 (40 zero bytes — uniform 40-B
//   leaves; the t-8's Z32 empty slots would make the leaf-level sibling size-ambiguous), the ring node hashes
//   stay SHA-256. RING = old slot (40) || sib0 (40) || sib1..3 (3 x 32) = 176 B. The W/D ring walks split the
//   leaf sibling at 40 and the hash siblings at 32 (the wcov.mjs fix, regression-checked against the pair gates).
// One pool category CAT: the genesis transaction makes exactly two mutable NFTs of CAT, D (prefix 0x44) and W
// (prefix 0x57), and no minting NFT (the L1 trust anchor, checked off chain). Each covenant pins its successor.
// buildD (P2SH32 redeem), D at input 0, its successor at output 0:
//   deposit (unlocking C len chain; 3 items): SHA-256(len || chain) = queue, 0 <= len < 16, C is 40 B with every
//     lane < p; output 0 commitment 0x44 || SHA-256(len+1 || SHA-256(chain || C)) || depHash, value = in + D + f
//   flush (unlocking LV FR count MID RING BLOB; 6 items): BLOB is checked against its HASH256 and run as function 2
//     (flushBlob below); it returns the output 0 commitment and value. The flush tx: D + W + 6 workers (8 inputs).
// flushBlob (pool independent; reads CAT from D's own input):
//   - queue: the 16 leaves LV re-derive chain from Z40, SHA-256(0x10 || chain) = queue (so len = 16: premature
//     flushes fail)
//   - depHash: SHA-256(count || FR) = depHash, count % 16 = 0, count <= 2^30 - 16
//   - W at input 1: category = D's category, commitment prefix 0x57; ring: RING = OLD || 4 siblings, slot =
//     epoch mod 16; OLD with the siblings hashes to histRoot; ROOT with the same siblings gives histRoot'
//   - workers at inputs 2..7: locking = WORKER and the first push of each unlocking = the IO program the blob
//     builds from LV, count, FR, the zero hashes and the boundary nodes MID
//   - output 1 (W'): W's locking and category, no fungible amount, commitment 0x57 || nfRoot || histRoot' ||
//     epoch + 1, value = W's value + 16 D
//   - returns: commitment 0x44 || SHA-256(0x00 || Z40) || SHA-256(count + 16 || F') and value = in - 16 (D + f)
// The worker (P2S, 43 B): DEPTH 3 NUMEQUALVERIFY DUP HASH256 <H(WBLOB)> EQUALVERIFY 1 DEFINE 1 INVOKE; unlocking
//   IO PAD WBLOB. WBLOB defines the compression T5(P12(a || b)) (p2gl12's compressCode, 7,034 B) and interprets
//   IO, a byte program over a stack of 5-lane nodes: 0x01 lit (push the 40 B literal, every lane < p), 0x02
//   (compress: [a b] -> T5(P12(a || b))), 0x03 (swap the top two nodes), 0x04 lit (pop the top node, it must
//   equal the literal); the node stack must be empty at the end.
import {hash256} from '@bitauth/libauth';
import {asm, Stk} from '../p2/lib/asm.mjs';
import {compressCode, P} from '../p2/p2gl12.mjs';
import {ZH} from '../r100/genesis100.mjs';
import {sha256} from '../w/smt.mjs';
import {lanes5} from '../r100/p12gl.mjs';

// K parameterization (the tier fleet's k=2 — the gen-2 design §3): the flush chunk = 2^k deposits.
// k=4 (BATCH 16) is the deployed default — byte-identical when PQAI_K_LOG is unset.
const K_ENV = +(process.env.PQAI_K_LOG ?? 4);
if (![2, 3, 4].includes(K_ENV)) throw new Error('PQAI_K_LOG must be 2, 3 or 4');
export const K_LOG = K_ENV, BATCH = 2 ** K_ENV, TREE_DEPTH = 30;
export const PATH_LO = K_LOG, NLEVEL = TREE_DEPTH - K_LOG;            // path levels k..29 (30-k)
export const D_DEFAULT = 1_000_000n, FEE_DEFAULT = 10_000n;            // D = 0.01 BCH (maintainer decision 7); f: regtest
export const MAX_COUNT = 2 ** 30 - BATCH;
// the first path level of workers 4, 5 and 6 — measured per k: k=4 = [10,17,24] (6/7/7/6 split).
// k=2 needs 28 levels over the same six workers: the measured re-cut [8,15,22] = w3 6 (its k=4 shape —
// the [9,16,23] 7/7/7/7 blew w3's budget at 89.3%+1level), w4 7, w5 7, w6 8 (76.4% at k=4, the lightest
// — the [8,15,23] variant put the 8-level segment on w5 and blew it instead).
const CUTS_TABLE = { 4: [10, 17, 24], 3: [9, 16, 23], 2: [8, 15, 22] };
export const CUTS = CUTS_TABLE[K_LOG];
export const WORKER_INPUT0 = 2, NWORKER = 6;
export const OP_L = 1, OP_C = 2, OP_S = 3, OP_E = 4;
const B0 = Uint8Array.of(0);
const ZERO32 = [0, 32, 'NUM2BIN'];   // the queue chain's zero (a SHA-256 digest)
const ZERO40 = [0, 40, 'NUM2BIN'];   // the frontier's empty value (a Poseidon2-sized zero)
const SEL = ['IF', 'DROP', 'ELSE', 'NIP', 'ENDIF'];                   // [x y cond] -> cond ? x : y
export const ZHB = ZH.map((z) => lanes5(z));                          // zero hashes as node bytes, level 0..30
export const Q0 = sha256(Uint8Array.from([0, ...new Uint8Array(32)]));  // the empty queue (the chain is a SHA-256 digest: Z32)

// [lit] -> [l0 l1 l2 l3 l4]: every lane < p
const decode5 = [8, 'SPLIT', 'SWAP', B0, 'CAT', 'BIN2NUM', 'DUP', P, 'LESSTHAN', 'VERIFY', 'SWAP',
  8, 'SPLIT', 'SWAP', B0, 'CAT', 'BIN2NUM', 'DUP', P, 'LESSTHAN', 'VERIFY', 'SWAP',
  8, 'SPLIT', 'SWAP', B0, 'CAT', 'BIN2NUM', 'DUP', P, 'LESSTHAN', 'VERIFY', 'SWAP',
  8, 'SPLIT', 'SWAP', B0, 'CAT', 'BIN2NUM', 'DUP', P, 'LESSTHAN', 'VERIFY', 'SWAP',
  B0, 'CAT', 'BIN2NUM', 'DUP', P, 'LESSTHAN', 'VERIFY'];
// [lit] -> []: 40 B, every lane < p
const laneCheck = ['SIZE', 40, 'NUMEQUALVERIFY', ...decode5, '2DROP', '2DROP', 'DROP'];

// ---------------------------------------------------------------- worker
// WBLOB = compressCode (function 0) + the IO interpreter; the interpreter's ops per the header
export function workerBlob() {
  return asm(compressCode(), 0, 'DEFINE',
    'DROP', 'TOALTSTACK',                                              // PAD dropped, IO to the alt stack
    'BEGIN',
    'FROMALTSTACK', 1, 'SPLIT', 'SWAP',                                // .. IO' op
    'DUP', OP_C, 'NUMEQUAL', 'IF', 'DROP', 'TOALTSTACK', 0, 'INVOKE',
    'ELSE', 'DUP', OP_S, 'NUMEQUAL', 'IF', 'DROP', 'TOALTSTACK', 9, 'ROLL', 9, 'ROLL', 9, 'ROLL', 9, 'ROLL', 9, 'ROLL',
    'ELSE', 'SWAP', 40, 'SPLIT', 'TOALTSTACK', ...decode5,              // .. op l0 l1 l2 l3 l4
    5, 'ROLL', 'DUP', OP_L, 'NUMEQUAL', 'IF', 'DROP',
    'ELSE', OP_E, 'NUMEQUALVERIFY', 5, 'ROLL', 'NUMEQUALVERIFY', 4, 'ROLL', 'NUMEQUALVERIFY', 3, 'ROLL', 'NUMEQUALVERIFY', 2, 'ROLL', 'NUMEQUALVERIFY', 'NUMEQUALVERIFY',
    'ENDIF', 'ENDIF', 'ENDIF',
    'FROMALTSTACK', 'DUP', 'SIZE', 'NIP', 'NOT', 'SWAP', 'TOALTSTACK',
    'UNTIL',
    'FROMALTSTACK', 'DROP', 'DEPTH', 0, 'NUMEQUALVERIFY', 1);
}
export const workerLocking = (blob) => asm('DEPTH', 3, 'NUMEQUALVERIFY', 'DUP', 'HASH256', hash256(blob), 'EQUALVERIFY', 1, 'DEFINE', 1, 'INVOKE');

// ---------------------------------------------------------------- flush coordinator
// one path level: [.. io Fp X found c FRr ZHr] -> same names, updated
const REGION = ['io', 'Fp', 'X', 'found', 'c', 'FRr', 'ZHr'];
export function levelFnBytes() { return levelFn(); }
function levelFn() {
  const s = new Stk(REGION);
  s.roll('ZHr'); s.raw([40, 'SPLIT', 'SWAP'], 1, ['ZHr', 'zh']);
  s.roll('FRr'); s.raw([40, 'SPLIT', 'SWAP'], 1, ['FRr', 'fl']);
  s.pick('c'); s.raw([2, 'MOD'], 1, ['b']);
  s.roll('c'); s.raw([2, 'DIV'], 1, ['c']);
  s.pick('b'); s.pick('found'); s.raw(['BOOLOR', 'NOT'], 2, ['isl0']);              // the lowest zero bit
  // F'[l] = found ? F[l] : (b ? Z40 : X)
  s.raw(ZERO40, 0, ['z']); s.pick('X'); s.pick('b'); s.raw(SEL, 3, ['inner']);
  s.pick('fl'); s.roll('inner'); s.pick('found'); s.raw(SEL, 3, ['piece']);
  s.roll('Fp'); s.roll('piece'); s.raw(['CAT'], 2, ['Fp']);
  // found' = found or not b
  s.pick('b'); s.raw(['NOT'], 1, ['nb']); s.roll('found'); s.roll('nb'); s.raw(['BOOLOR'], 2, ['found']);
  // io += (l0 ? 04 X 01 X : '') || (b ? 01 F[l] 03 02 : 01 ZH[l] 02)
  s.raw([Uint8Array.of(OP_E)], 0, ['t']); s.pick('X'); s.raw(['CAT', Uint8Array.of(OP_L), 'CAT'], 2, ['t']); s.pick('X'); s.raw(['CAT'], 2, ['t']);
  s.raw([0], 0, ['e']); s.roll('isl0'); s.raw(SEL, 3, ['pre']);
  s.roll('io'); s.roll('pre'); s.raw(['CAT'], 2, ['io']);
  s.raw([Uint8Array.of(OP_L)], 0, ['m1']); s.roll('fl'); s.raw(['CAT', Uint8Array.of(OP_S, OP_C), 'CAT'], 2, ['m1']);
  s.raw([Uint8Array.of(OP_L)], 0, ['m0']); s.roll('zh'); s.raw(['CAT', Uint8Array.of(OP_C), 'CAT'], 2, ['m0']);
  s.roll('b'); s.raw(SEL, 3, ['main']);
  s.roll('io'); s.roll('main'); s.raw(['CAT'], 2, ['io']);
  s.arrange(REGION);
  return s.bytes();
}

// the expected IO templates of the subtree workers (L i = leaf i, 'A8'/'B8' = MID items)
// the batch-subtree templates, BUILT per k (the k=4 forms were the recorded constants):
//   k=4: W1 = the 8-leaf tree -> A8; W2 = the 8-leaf tree -> B8; W3 = compress(A8, B8) -> X16
//   k=2: W1 = the 2-leaf tree -> A2; W2 = the 2-leaf tree -> B2; W3 = compress(A2, B2) -> X4
// the mid names are level/batch-derived so every layer (covenant, builder, tests) agrees:
export const A_NAME = 'A' + BATCH / 2, B_NAME = 'B' + BATCH / 2, X_NAME = 'X' + BATCH;
export const H0_NAME = 'H' + CUTS[0], H1_NAME = 'H' + CUTS[1], H2_NAME = 'H' + CUTS[2];
export const MID_NAMES = [A_NAME, B_NAME, H0_NAME, H1_NAME, H2_NAME, 'ROOT', 'X'];
const subTree = (lo, hi) => hi - lo === 2 ? ['L' + lo, 'L' + (lo + 1), 'C'] : [...subTree(lo, (lo + hi) / 2), ...subTree((lo + hi) / 2, hi), 'C'];
export const W1_TEMPLATE = [...subTree(0, BATCH / 2), 'E:' + A_NAME];
export const W2_TEMPLATE = [...subTree(BATCH / 2, BATCH), 'E:' + B_NAME];
export const W3_TEMPLATE = ['L:' + A_NAME, 'L:' + B_NAME, 'C'];   // X = compress(A, B), then the path walk

export function flushBlob({D = D_DEFAULT, FEE = FEE_DEFAULT, WORKER}) {
  const s = new Stk(['LV', 'FR', 'count', 'MID', 'RING', 'queue', 'dep']);
  const fns = asm(levelFn(), 3, 'DEFINE');
  s.emit({raw: fns});
  s.emit('DEPTH', 7, 'NUMEQUALVERIFY');
  // queue: 16 leaves from chain = Z40
  s.pick('LV'); s.raw(['SIZE', 40 * BATCH, 'NUMEQUALVERIFY', ...ZERO32, 'BEGIN', 'SWAP', 40, 'SPLIT', 'ROT', 'ROT', 'CAT', 'SHA256', 'OVER', 'SIZE', 'NIP', 'NOT', 'UNTIL', 'NIP',
    Uint8Array.of(BATCH), 'SWAP', 'CAT', 'SHA256'], 1, ['qc']);
  s.roll('queue'); s.raw(['EQUALVERIFY'], 2);
  // depHash
  s.pick('count'); s.raw(['DUP', BATCH, 'MOD', 0, 'NUMEQUALVERIFY', 0, MAX_COUNT + 1, 'WITHIN', 'VERIFY'], 1);
  s.pick('count'); s.raw([4, 'NUM2BIN'], 1, ['c4']); s.pick('FR'); s.raw(['SIZE', 40 * NLEVEL, 'NUMEQUALVERIFY', 'CAT', 'SHA256'], 2, ['dh']);
  s.roll('dep'); s.raw(['EQUALVERIFY'], 2);
  // MID
  s.roll('MID'); s.raw(['SIZE', 280, 'NUMEQUALVERIFY', 40, 'SPLIT', 40, 'SPLIT', 40, 'SPLIT', 40, 'SPLIT', 40, 'SPLIT', 40, 'SPLIT'], 1, MID_NAMES);
  // W at input 1 (the real W: D's category, prefix 0x57)
  s.emit(1, 'UTXOTOKENCATEGORY', 'INPUTINDEX', 'UTXOTOKENCATEGORY', 'EQUALVERIFY');
  s.raw([1, 'UTXOTOKENCOMMITMENT', 'SIZE', 69, 'NUMEQUALVERIFY', 1, 'SPLIT', 'SWAP', Uint8Array.of(0x57), 'EQUALVERIFY', 32, 'SPLIT', 32, 'SPLIT', 'BIN2NUM'], 0, ['nfRoot', 'hist', 'epoch']);
  // ring: OLD -> histRoot, ROOT -> histRoot' with the same 4 siblings (sib0 = a 40-B slot, sib1..3 = 32-B hashes)
  s.roll('RING'); s.raw(['SIZE', 176, 'NUMEQUALVERIFY', 40, 'SPLIT'], 1, ['o', 'HS']);
  s.pick('ROOT', 'n');
  s.pick('epoch'); s.raw([16, 'MOD'], 1, ['slot']);
  for (let l = 0; l < 4; l++) {
    s.roll('HS'); s.raw([l === 0 ? 40 : 32, 'SPLIT', 'SWAP'], 1, ['HS', 'sib']);
    s.roll('slot'); s.raw(['DUP', 2, 'DIV', 'SWAP', 2, 'MOD'], 1, ['slot', 'bit']);
    s.roll('o'); s.pick('sib'); s.pick('bit'); s.raw(['IF', 'SWAP', 'ENDIF', 'CAT', 'SHA256'], 3, ['o']);
    s.roll('n'); s.roll('sib'); s.roll('bit'); s.raw(['IF', 'SWAP', 'ENDIF', 'CAT', 'SHA256'], 3, ['n']);
  }
  s.drop('HS'); s.drop('slot');
  s.roll('o'); s.roll('hist'); s.raw(['EQUALVERIFY'], 2);
  // output 1 = W'
  s.emit(1, 'OUTPUTBYTECODE', 1, 'UTXOBYTECODE', 'EQUALVERIFY', 1, 'OUTPUTTOKENCATEGORY', 1, 'UTXOTOKENCATEGORY', 'EQUALVERIFY',
    1, 'OUTPUTTOKENAMOUNT', 0, 'NUMEQUALVERIFY');
  s.raw([Uint8Array.of(0x57)], 0, ['wc']); s.roll('nfRoot'); s.raw(['CAT'], 2, ['wc']); s.roll('n'); s.raw(['CAT'], 2, ['wc']);
  s.roll('epoch'); s.raw(['1ADD', 4, 'NUM2BIN', 'CAT', 1, 'OUTPUTTOKENCOMMITMENT', 'EQUALVERIFY'], 2);
  s.emit(1, 'OUTPUTVALUE', 1, 'UTXOVALUE', BigInt(BATCH) * D, 'ADD', 'NUMEQUALVERIFY');
  // the leaves
  s.roll('LV');
  for (let i = 0; i < BATCH - 1; i++) s.raw([40, 'SPLIT'], 1, [`c${i}`, 'LV']);
  s.rename('LV', `c${BATCH - 1}`);
  // IO emission: pending constant bytes are merged into one push
  let pend = [];
  const flushPend = () => { if (pend.length) { s.roll('io'); s.raw([Uint8Array.from(pend), 'CAT'], 1, ['io']); pend = []; } };
  const item = (name, keep) => { flushPend(); s.roll('io'); s.get(name, keep); s.raw(['CAT'], 2, ['io']); };
  const tmpl = (tokens, keepSet) => {
    for (const t of tokens) {
      if (t === 'C') pend.push(OP_C);
      else if (t.startsWith('E:') || t.startsWith('L:')) { pend.push(t[0] === 'E' ? OP_E : OP_L); item(t.slice(2), keepSet.has(t.slice(2))); }
      else if (t.startsWith('L')) { pend.push(OP_L); item(`c${+t.slice(1)}`, false); }
      else throw new Error('template ' + t);
    }
  };
  const finish = (input) => {
    flushPend();
    s.roll('io');
    // the io's push header, MINIMAL like the worker's unlocking (the standardness rule): < 256 B ->
    // [0x4c, len1]; else [0x4d, lo, hi]. At k=4 every io > 255 B so the runtime takes the 0x4d path
    // (the previously hardcoded form); at k=2 the W1/W2 IOs are 124 B and take the 0x4c path.
    s.raw(['SIZE', 'DUP', 256, 'LESSTHAN', 'IF',
      2, 'NUM2BIN', 1, 'SPLIT', 'DROP', Uint8Array.of(0x4c), 'SWAP', 'CAT', 'SWAP', 'CAT',
      'ELSE', 2, 'NUM2BIN', Uint8Array.of(0x4d), 'SWAP', 'CAT', 'SWAP', 'CAT', 'ENDIF',
      'DUP', 'SIZE', 'NIP', input, 'INPUTBYTECODE', 'SWAP', 'SPLIT', 'DROP', 'EQUALVERIFY'], 1);
    s.emit(input, 'UTXOBYTECODE', Uint8Array.from(WORKER), 'EQUALVERIFY');
  };
  // worker 1: the first half of the batch tree, exporting A
  s.raw([0], 0, ['io']); tmpl(W1_TEMPLATE, new Set([A_NAME])); finish(WORKER_INPUT0);
  // worker 2: the second half of the batch tree, exporting B
  s.raw([0], 0, ['io']); tmpl(W2_TEMPLATE, new Set([B_NAME])); finish(WORKER_INPUT0 + 1);
  // the path walk: workers 3-6 over levels 4..29
  s.raw([0], 0, ['Fp']); s.raw([0], 0, ['found']);
  s.pick('count'); s.raw([K_LOG, 'RSHIFTNUM'], 1, ['c']);
  s.roll('FR'); s.rename('FR', 'FRr');
  s.raw([Uint8Array.from(Buffer.concat(ZHB.slice(PATH_LO, TREE_DEPTH)))], 0, ['ZHr']);
  const levels = (n) => { for (let i = 0; i < n; i++) { for (const x of REGION) s.roll(x); s.raw([3, 'INVOKE'], REGION.length, REGION); } };
  // worker 3: L:A8 L:B8 C -> X16; levels 4-9, exporting H10. The template's trailing 'C' rides `pend` — it
  // MUST be flushed into io BEFORE the levels (the levels emit no items, so an unflushed pend would float past
  // them and the built IO would disagree with the honest IO's op order).
  s.raw([0], 0, ['io']); tmpl(W3_TEMPLATE, new Set()); flushPend();
  levels(CUTS[0] - PATH_LO);
  pend.push(OP_E); item(H0_NAME, true); finish(WORKER_INPUT0 + 2);
  // worker 4: L:H0; the first mid path segment, exporting H1
  s.raw([0], 0, ['io']); pend.push(OP_L); item(H0_NAME, false);
  levels(CUTS[1] - CUTS[0]);
  pend.push(OP_E); item(H1_NAME, true); finish(WORKER_INPUT0 + 3);
  // worker 5: L:H1; the second mid path segment, exporting H2
  s.raw([0], 0, ['io']); pend.push(OP_L); item(H1_NAME, false);
  levels(CUTS[2] - CUTS[1]);
  pend.push(OP_E); item(H2_NAME, true); finish(WORKER_INPUT0 + 4);
  // worker 6: L:H2; the last path levels, exporting ROOT
  s.raw([0], 0, ['io']); pend.push(OP_L); item(H2_NAME, false);
  levels(TREE_DEPTH - CUTS[2]);
  pend.push(OP_E); item('ROOT', false); finish(WORKER_INPUT0 + 5);
  // D' commitment and value
  for (const x of ['ZHr', 'FRr', 'c', 'found', 'X']) s.drop(x);
  s.roll('count'); s.raw([BATCH, 'ADD', 4, 'NUM2BIN'], 1, ['c4']); s.roll('Fp'); s.raw(['CAT', 'SHA256'], 2, ['dh']);
  s.raw([Uint8Array.from([0x44, ...Q0])], 0, ['com']); s.roll('dh'); s.raw(['CAT'], 2, ['com']);
  s.emit('INPUTINDEX', 'UTXOVALUE', BigInt(BATCH) * (D + FEE), 'SUB'); s.st.push('val');
  if (s.st.join() !== 'com,val') throw new Error('flush blob: final stack ' + s.st.join());
  return s.bytes();
}

// ---------------------------------------------------------------- D redeem
function depositCode(D, FEE) {
  const s = new Stk(['C', 'len', 'chain', 'queue', 'dep']);
  s.pick('len'); s.raw([0, BATCH, 'WITHIN', 'VERIFY'], 1);
  s.pick('len'); s.raw([1, 'NUM2BIN'], 1, ['l1']); s.pick('chain'); s.raw(['SIZE', 32, 'NUMEQUALVERIFY', 'CAT', 'SHA256'], 2, ['qh']);
  s.roll('queue'); s.raw(['EQUALVERIFY'], 2);
  s.pick('C'); s.raw(laneCheck, 1);
  s.roll('chain'); s.roll('C'); s.raw(['CAT', 'SHA256'], 2, ['chain']);
  s.roll('len'); s.raw(['1ADD', 1, 'NUM2BIN'], 1, ['l1']); s.roll('chain'); s.raw(['CAT', 'SHA256'], 2, ['q2']);
  s.raw([Uint8Array.of(0x44)], 0, ['com']); s.roll('q2'); s.raw(['CAT'], 2, ['com']); s.roll('dep'); s.raw(['CAT'], 2, ['com']);
  s.emit('INPUTINDEX', 'UTXOVALUE', D + FEE, 'ADD'); s.st.push('val');
  if (s.st.join() !== 'com,val') throw new Error('deposit: final stack ' + s.st.join());
  return s.bytes();
}
export function buildD({CAT, D = D_DEFAULT, FEE = FEE_DEFAULT, HF}) {
  if (CAT.length !== 32 || HF.length !== 32) throw new Error('CAT and HF are 32 B');
  const CAT01 = Uint8Array.from([...CAT, 1]);
  return asm(
    'INPUTINDEX', 0, 'NUMEQUALVERIFY',
    'INPUTINDEX', 'UTXOTOKENCATEGORY', CAT01, 'EQUALVERIFY',
    0, 'OUTPUTBYTECODE', 'INPUTINDEX', 'UTXOBYTECODE', 'EQUALVERIFY',
    0, 'OUTPUTTOKENCATEGORY', CAT01, 'EQUALVERIFY',
    0, 'OUTPUTTOKENAMOUNT', 0, 'NUMEQUALVERIFY',
    'INPUTINDEX', 'UTXOTOKENCOMMITMENT', 'SIZE', 65, 'NUMEQUALVERIFY', 1, 'SPLIT', 'SWAP', Uint8Array.of(0x44), 'EQUALVERIFY', 32, 'SPLIT',
    'DEPTH', 5, 'NUMEQUAL', 'IF', {raw: depositCode(D, FEE)},
    'ELSE', 'DEPTH', 8, 'NUMEQUALVERIFY', 2, 'ROLL', 'DUP', 'HASH256', Uint8Array.from(HF), 'EQUALVERIFY', 2, 'DEFINE', 2, 'INVOKE', 'ENDIF',
    0, 'OUTPUTVALUE', 'NUMEQUALVERIFY', 0, 'OUTPUTTOKENCOMMITMENT', 'EQUAL');
}

// all pool-independent code: the worker blob and locking, the flush blob and its hash
export function codeSet({D = D_DEFAULT, FEE = FEE_DEFAULT} = {}) {
  const wblob = workerBlob(), WORKER = workerLocking(wblob);
  const fblob = flushBlob({D, FEE, WORKER});
  // BCHN charges OP_DEFINE body bytes: the worker defines WBLOB and the compression; D's flush defines the flush
  // blob and the level function
  return {wblob, WORKER, fblob, HF: hash256(fblob), D, FEE, compressLen: compressCode().length, fblobLevelFn: levelFn().length};
}
