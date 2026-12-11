// the p12gl differential pin: the Rust witness5 dump vs the JS mirror (nf_of / leaf_of / the path fold)
import {readFileSync} from 'node:fs';
import {nf_of, leaf_of, compress5} from './p12gl.mjs';
for (const [f, name] of [['/tmp/w5-0.json', 'leaf0-wseed0'], ['/tmp/w5-16.json', 'leaf16-wseed900']]) {
  const w = JSON.parse(readFileSync(f));
  const B = (xs) => xs.map(BigInt);
  const nf = nf_of(B(w.nk));
  const leaf = leaf_of(nf, B(w.r));
  let node = leaf;
  w.siblings.forEach((s, l) => { node = (w.bits[l] === 1) ? compress5(B(s), node) : compress5(node, B(s)); });
  const okNF = nf.every((x, i) => x === BigInt(w.nf[i]));
  const okRoot = node.every((x, i) => x === BigInt(w.root[i]));
  console.log(`${name}: NF ${okNF ? 'OK' : 'FAIL'} root ${okRoot ? 'OK' : 'FAIL'}`);
  if (!okNF || !okRoot) { console.log('js nf', nf.map(String), '\nrs nf', w.nf); process.exit(1); }
}
console.log('p12gl PINNED (2 witnesses: nf_of, leaf_of, compress5, the path fold)');
