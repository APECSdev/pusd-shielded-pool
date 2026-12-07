#!/usr/bin/env node
// mkfixtures-bls.mjs — build the {vk, fixtures} file for the VK-parametric bench (BLS_VK_FIXTURES) from the
// snarkjs ceremony artifacts: the exported verification key + the 5 pool proofs minted under
// pool4_bls_final.zkey (the three-slot ceremony chain — no trapdoor exists, so every fixture is a REAL proof).
// The bench name mapping (the toy slots -> our real pool fixtures):
//   committed <- transfer  (the build smoke; the primary action class)
//   proof1    <- shield
//   dense     <- unshield
//   zero      <- transfer2
//   max       <- deposit
// The vk is normalized to the bench shape: nPublic + the four VK groups + lowercase ic (snarkjs writes IC).
// Usage: node mkfixtures-bls.mjs <verification_key_bls.json> <proofs-dir> <out.json>
//   with <proofs-dir>/proof-<tag>.json + public-<tag>.json for the five tags.
import {readFileSync, writeFileSync} from 'node:fs';
const [vkPath, dir, out] = process.argv.slice(2);
if (!vkPath || !dir || !out) { console.error('usage: node mkfixtures-bls.mjs <vk.json> <proofs-dir> <out.json>'); process.exit(2); }
const raw = JSON.parse(readFileSync(vkPath, 'utf8'));
const vk = {nPublic: raw.nPublic, vk_alpha_1: raw.vk_alpha_1, vk_beta_2: raw.vk_beta_2, vk_gamma_2: raw.vk_gamma_2, vk_delta_2: raw.vk_delta_2, ic: raw.IC};
const tags = {committed: 'transfer', proof1: 'shield', dense: 'unshield', zero: 'transfer2', max: 'deposit'};
const fixtures = {};
for (const [name, tag] of Object.entries(tags)) {
  const proof = JSON.parse(readFileSync(`${dir}/proof-${tag}.json`, 'utf8'));
  const inputs = JSON.parse(readFileSync(`${dir}/public-${tag}.json`, 'utf8'));
  fixtures[name] = {inputs, proof};
}
writeFileSync(out, JSON.stringify({vk, fixtures}) + '\n');
console.log('wrote', out, '- fixtures:', Object.keys(fixtures).join(','), '- nPublic', vk.nPublic, '- ic', vk.ic.length);
