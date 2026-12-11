// Q100 step 7 (PQAI-Q100-BUILD-SPEC §2): the 320-bit SHA-256 composite digest H40 and the
// digest-parameterized record-tree builders.
//
//   H40(x) = SHA256(0x00 ‖ x)[0..20] ‖ SHA256(0x01 ‖ x)[0..20]
//
// Two domain-separated SHA-256 images, truncated 20+20 (cfg.rs H40). The same construction
// serves the Merkle leaf hash, the Merkle node hash (left ‖ right = the 80-B preimage) and
// the Fiat-Shamir transcript digest (TapH40). At digest 32 everything reduces to plain
// SHA-256 — the t-8 behavior, byte-identical (the regression oracle).
//
// The record-tree builders (canonicalTree / lifoPrograms / lifoRun) are the Track 4 scheme
// copies from ../../pq-stark/verifier/model.mjs with ONE change: the node hash is the
// digest function at vk.h (h = 32: sha(a, b)[0..32]; h = 40: H40(a ‖ b)) — the upstream
// copies bake sha(a, b).subarray(0, h), which at h = 40 would be a 32-byte digest labeled
// 40, exactly the weakened-digest class the Q100 build forbids.
import {createHash} from 'node:crypto';

export const sha = (...parts) => { const h = createHash('sha256'); for (const p of parts) h.update(Buffer.isBuffer(p) ? p : Buffer.from(p)); return h.digest(); };

// H40(x) over the concatenation of the parts; h40fn is the drop-in for sha at digest 40.
export const h40fn = (...parts) => {
  const x = Buffer.concat(parts.map((p) => (Buffer.isBuffer(p) ? p : Buffer.from(p))));
  const a = createHash('sha256').update(Buffer.concat([Buffer.from([0]), x])).digest();
  const b = createHash('sha256').update(Buffer.concat([Buffer.from([1]), x])).digest();
  return Buffer.concat([a.subarray(0, 20), b.subarray(0, 20)]);
};

// the digest function at width h (32: the t-8 SHA-256; 40: the H40 composite)
export const digestFn = (h) => {
  if (h === 32) return sha;
  if (h === 40) return h40fn;
  throw new Error('digest width ' + h);
};

export const OPS = {F1: 1, F2: 2, F4: 3, F8: 4, F16: 5, MERGE: 6, DUPM: 7, PARK: 8, ROOT: 9};
const FRESH_RUNS = [[16, OPS.F16], [8, OPS.F8], [4, OPS.F4], [2, OPS.F2], [1, OPS.F1]];
const nodeOf = (h) => { const Hf = digestFn(h); return (a, b) => Hf(Buffer.concat([Buffer.from(a), Buffer.from(b)])); };

// canonicalTree / lifoPrograms / lifoRun: verbatim copies of the upstream scheme with the node hash from nodeOf(h)
export function canonicalTree(h, depth, leaves, sibs) {
  const H = nodeOf(h); const map = new Map(); let ok = true;
  const byIdx = new Map();
  for (const [k, lh] of leaves) { if (byIdx.has(k)) { if (!byIdx.get(k).equals(lh)) ok = false; } else byIdx.set(k, lh); }
  let nodes = [...byIdx.keys()].sort((a, b) => a - b).map((k) => ({k, d: byIdx.get(k)}));
  let cur = 0;
  for (let level = 0; level < depth; level++) {
    const next = [];
    for (const nd of nodes) map.set(`${level}:${nd.k}`, nd.d);   // every known node (full paths for layout a)
    for (let i = 0; i < nodes.length;) {
      const parent = Math.floor(nodes[i].k / 2), start = 2 * parent, inp = []; let m = i;
      for (let p = 0; p < 2; p++) {
        if (m < nodes.length && nodes[m].k === start + p) inp.push(nodes[m++].d);
        else { let s = sibs[cur++]; if (!s) { ok = false; s = Buffer.alloc(h); } map.set(`${level}:${start + p}`, s); inp.push(s); }
      }
      next.push({k: parent, d: H(inp[0], inp[1])}); i = m;
    }
    nodes = next;
  }
  return {map, root: nodes[0]?.d, used: cur, leftover: sibs.slice(cur), ok};
}
export function lifoPrograms(h, depth, recs, map) {
  const H = nodeOf(h);
  const sorted = [...recs].sort((x, y) => x.leaf - y.leaf || x.q - y.q);
  const parked = []; const programs = []; let siblings = 0;
  for (let i = 0; i < sorted.length; i++) {
    const rc = sorted[i], next = sorted[i + 1];
    let k = (1 << depth) + rc.leaf, cur = rc.digest, level = 0;
    const prog = [Uint8Array.of(rc.q)]; let run = [];
    const flush = () => { let m = run.length, at = 0; for (const [len, id] of FRESH_RUNS) while (m >= len) { prog.push(Uint8Array.of(id), ...run.slice(at, at + len)); at += len; m -= len; } run = []; };
    if (i > 0 && sorted[i - 1].leaf === rc.leaf) { flush(); prog.push(Uint8Array.of(OPS.DUPM)); parked.pop(); }
    for (;;) {
      const nk = next ? ((1 << depth) + next.leaf) >> level : -1;
      const top = parked[parked.length - 1];
      if (k === 1) { flush(); prog.push(Uint8Array.of(OPS.ROOT)); break; }
      if (next && (nk === k || nk === (k ^ 1))) { flush(); prog.push(Uint8Array.of(OPS.PARK)); parked.push([k, cur]); break; }
      if (top && top[0] === (k ^ 1)) { flush(); prog.push(Uint8Array.of(OPS.MERGE)); parked.pop(); cur = k & 1 ? H(top[1], cur) : H(cur, top[1]); }
      else {
        const sib = map.get(`${level}:${(k ^ 1) - (1 << (depth - level))}`) ?? Buffer.alloc(h);
        run.push(sib); siblings++; cur = k & 1 ? H(sib, cur) : H(cur, sib);
      }
      k >>= 1; level++;
    }
    programs.push({q: rc.q, bytes: Buffer.concat(prog)});
  }
  return {programs, siblings};
}
// execute record programs exactly as the script does
export function lifoRun(h, depth, Q, digestOf, leafOf, programs, root) {
  const H = nodeOf(h); const parked = []; let acc = 0n; let rootOk = 0;
  for (const bytes of programs) {
    let o = 0; const q = bytes[o++]; if (q === undefined || q >= Q) return 'bad sigma';
    acc += 1n << BigInt(q);
    let k = (1 << depth) + leafOf(q), cur = digestOf(q), done = false;
    while (!done) {
      if (o >= bytes.length) return 'program ends early';
      const op = bytes[o++]; const fresh = {1: 1, 2: 2, 3: 4, 4: 8, 5: 16}[op];
      if (fresh) { for (let i = 0; i < fresh; i++) { const sib = bytes.subarray(o, o + h); o += h; if (sib.length < h) return 'short sibling'; cur = k & 1 ? H(sib, cur) : H(cur, sib); k >>= 1; } }
      else if (op === OPS.MERGE) { const [pk, pd] = parked.pop() ?? []; if (pk === undefined || pk + k !== 4 * (k >> 1) + 1) return 'bad merge'; cur = k & 1 ? H(pd, cur) : H(cur, pd); k >>= 1; }
      else if (op === OPS.DUPM) { const [pk, pd] = parked.pop() ?? []; if (pk !== k || !Buffer.from(pd).equals(Buffer.from(cur))) return 'duplicate leaf mismatch'; }
      else if (op === OPS.PARK) { parked.push([k, cur]); done = true; }
      else if (op === OPS.ROOT) { if (k !== 1 || !Buffer.from(cur).equals(root)) return 'root mismatch'; rootOk++; done = true; }
      else return 'bad op';
    }
    if (o !== bytes.length) return 'trailing program bytes';
  }
  if (parked.length) return 'parked left';
  if (acc !== (1n << BigInt(Q)) - 1n) return 'sigma not a permutation';
  return null;
}
