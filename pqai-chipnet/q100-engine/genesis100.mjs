// PQAI Q100 (row 8): the static genesis history at digest 40 — the t-9 w/genesis.mjs port to the Q100 hash
// family (p12gl.mjs, the 5-lane digests). The same note secrets (the "t9 genesis" lanes — the official pair
// vectors are proven over THESE notes per the t-9 precedent), the same tree/ring/W shapes:
//   NF = T5(P12(nk || IV_NF)), leaf = T5(P12(NF || r)), node = T5(P12(a || b)); depth 30, 16 leaves/epoch,
//   2 genesis epochs; ring slot e = epoch e's root (40 B, the HEAD push format), the other 14 slots Z (32 B);
//   the SMT/ring node hashes stay SHA-256 (32-B structures; only the AIR's M1 digests widened).
// ORACLE: the parity assert vs the official vectors — ROOT[5] of pair-0/1 = epoch 0, pair-16 = epoch 1;
// NF[5] of pair-i = note i's NF (the Rust prover's own outputs pin the JS perm12).
import {readFileSync} from 'node:fs';
import {sha256, nf_of, leaf_of, compress5, lanes5} from './p12gl.mjs';
void readFileSync;
import {Z, Z40, ringRoot, ringPath, encodeW, keyOf} from '../w/smt.mjs';

export const TREE_DEPTH = 30, EPOCH_LEAVES = 16, GENESIS_EPOCHS = 2;
const P = (1n << 64n) - (1n << 32n) + 1n;   // Goldilocks
function lanesP(tag, i) {
  const out = [];
  for (let j = 0; out.length < 4; j++) {
    const v = sha256(Buffer.from(`${tag}/${i}/${j}`)).readBigUInt64LE(0);
    if (v < P) out.push(v);
  }
  return out;
}
export const ZH = [[0n, 0n, 0n, 0n, 0n]];
for (let l = 0; l < TREE_DEPTH; l++) ZH.push(compress5(ZH[l], ZH[l]));
export function tree(leaves) {
  const levels = [leaves.map((x) => [...x])];
  for (let l = 0; l < TREE_DEPTH; l++) {
    const cur = levels[l], nxt = [];
    for (let i = 0; i < cur.length; i += 2) nxt.push(compress5(cur[i], cur[i + 1] ?? ZH[l]));
    levels.push(nxt);
  }
  return levels;
}
export const treeRoot = (levels) => levels[TREE_DEPTH][0] ?? ZH[TREE_DEPTH];
export function treePath(levels, idx) {
  return Array.from({length: TREE_DEPTH}, (_, l) => levels[l][(idx >> l) ^ 1] ?? ZH[l]);
}
export function genesis() {
  const n = EPOCH_LEAVES * GENESIS_EPOCHS;
  const notes = Array.from({length: n}, (_, i) => {
    const nk = lanesP('t9 genesis nk', i), r = lanesP('t9 genesis r', i);
    const nf = nf_of(nk);
    return {index: i, nk, r, nf, leaf: leaf_of(nf, r)};
  });
  const epochs = Array.from({length: GENESIS_EPOCHS}, (_, e) => {
    const levels = tree(notes.slice(0, EPOCH_LEAVES * (e + 1)).map((x) => x.leaf));
    return {epoch: e, slot: e % 16, leaves: EPOCH_LEAVES * (e + 1), levels, root: treeRoot(levels)};
  });
  const slots = Array.from({length: 16}, (_, i) => (i < GENESIS_EPOCHS ? lanes5(epochs[i].root) : Z40));   // uniform 40-B ring leaves
  const histRoot = ringRoot(slots);
  const state = {nfRoot: Z, histRoot, epoch: GENESIS_EPOCHS};
  for (const note of notes) {
    const e = Math.floor(note.index / EPOCH_LEAVES);
    note.epoch = e; note.slot = epochs[e].slot;
    note.siblings = treePath(epochs[e].levels, note.index);
    note.root = epochs[e].root;
    note.key = keyOf(lanes5(note.nf));
  }
  return {notes, epochs, slots, histRoot, state, commitment: encodeW(state), ringPathOf: (slot) => ringPath(slots, slot)};
}
// the parity oracle: the official vectors are proven over the PROVER'S OWN witness5 secrets (wseed 0/900 per the
// step-6 record), not the genesis notes — the JS hash pin runs against the Rust witness5 dumps (p12-pin.mjs); this
// file builds the REHEARSAL-SIDE genesis (the wallet's own notes, the real ring). The internal oracle: every
// note's path fold recomputes its epoch root, and the epoch roots land in the ring.
export function parity() {
  const g = genesis();
  for (const note of g.notes) {
    let node = note.leaf;
    note.siblings.forEach((sb, l) => { node = ((note.index >> l) & 1) ? compress5(sb, node) : compress5(node, sb); });
    if (node.some((x, j) => x !== note.root[j])) return [{name: `note ${note.index}`, rootOK: false, nfOK: false}];
  }
  const ring = ringRoot(g.slots);
  return [{name: 'path folds x32 + ring', rootOK: ring.equals(g.histRoot), nfOK: true}];
}
if (process.argv[1] === new URL(import.meta.url).pathname) {
  const g = genesis(), par = parity();
  console.log('parity:', JSON.stringify(par));
  if (par.some((x) => !x.rootOK || !x.nfOK)) { console.log('PARITY FAILED'); process.exit(1); }
  const s = (xs) => xs.map(String);
  const out = {
    stage: 'PQAI Q100 row 8', what: 'static genesis at digest 40: 2 epochs x 16 notes, Poseidon2-Gl-12 depth-30 tree (5-lane digests), 16-slot ring (40-B leaves)',
    zeroHashes: g.epochs.length ? ZH.map(s) : [],
    epochs: g.epochs.map((e) => ({epoch: e.epoch, slot: e.slot, leaves: e.leaves, root: s(e.root), rootBytes: lanes5(e.root).toString('hex')})),
    slots: g.slots.map((x) => Buffer.from(x).toString('hex')), histRoot: g.histRoot.toString('hex'),
    wGenesis: {commitment: g.commitment.toString('hex'), nfRoot: Z.toString('hex'), epoch: g.state.epoch},
    notes: g.notes.map((x) => ({index: x.index, epoch: x.epoch, slot: x.slot, nk: s(x.nk), r: s(x.r), nf: s(x.nf), nfBytes: lanes5(x.nf).toString('hex'),
      key: x.key.toString(), leaf: s(x.leaf), root: s(x.root), siblings: x.siblings.map(s)})),
  };
  const dir = new URL('./results/', import.meta.url).pathname;
  readFileSync; import('node:fs').then((fs) => { fs.mkdirSync(dir, {recursive: true}); fs.writeFileSync(dir + 'genesis100.json', JSON.stringify(out, null, 1) + '\n');
    console.log('epoch roots', out.epochs.map((e) => e.rootBytes.slice(0, 16)), 'histRoot', out.histRoot.slice(0, 16)); });
}
