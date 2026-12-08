// rebuild-chipnet-state.mjs — reconstruct /root/bls-test/bls-pool-state.json (the CHIPNET pool
// state) after the clobber incident (2026-12-08: a mainnet dry run passed --state instead of
// --state-out and overwrote the file; nothing on chain was touched).
//
// The recovery oracle = THE CHAIN ITSELF: every op's carrier (nf0/nf1/cm0/cm1/cm2/newRoot/pv/sign)
// and the state NFT's 64-B commitment are public on chain. The op-witness generator's note
// secrets are DETERMINISTIC (rng(seed='') = sha256(':N')) and the op args are all recorded —
// so the three generations REPLAY to the identical limbs. This script:
//   1. writes the genesis state (the records + the chain),
//   2. replays deposit/transfer/unshield via role2-op-witness-bls.mjs (--no-prove),
//   3. verifies EVERY replayed limb against the ON-CHAIN carrier of the matching tx,
//   4. advances the state per op (the op tool's exact logic),
//   5. writes the state + the final check: the state NFT's on-chain commitment.
import { readFileSync, writeFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import tls from 'node:tls';
import { hexToBin, binToHex, decodeTransaction } from '@bitauth/libauth';

const rpc = (method, params) => new Promise((res, rej) => {
    const sock = tls.connect(50002, 'chipnet.bch.ninja', { timeout: 12000 });
    let buf = '';
    sock.on('secureConnect', () => sock.write(JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) + '\n'));
    sock.on('data', (d) => { buf += d.toString(); const line = buf.split('\n')[0];
        if (line) { try { const o = JSON.parse(line); if (o.error) rej(new Error(JSON.stringify(o.error))); else res(o.result); sock.destroy(); } catch { /* more */ } } });
    sock.on('error', rej);
    sock.on('timeout', () => { sock.destroy(); rej(new Error('timeout: ' + method)); });
});

/* ---- the on-chain oracle: the carrier of an action tx + the state NFT commitment ---- */
const carrierOfTx = async (txid) => {
    const hex = await rpc('blockchain.transaction.get', [txid]);
    const tx = decodeTransaction(hexToBin(hex));
    const out0 = tx.outputs[0];
    const b = out0.lockingBytecode;
    /* 6a 4c c9 <201 B> — the OP_RETURN push */
    if (b[0] !== 0x6a || b[1] !== 0x4c || b[2] !== 0xc9) throw new Error('not a pool carrier: ' + txid);
    const body = b.slice(3);
    const limb = (i) => binToHex(body.slice(i * 32, (i + 1) * 32));
    return { nf0: limb(0), nf1: limb(1), cm0: limb(2), cm1: limb(3), cm2: limb(4), newRoot: limb(5), pv: binToHex(body.slice(192, 200)), sign: body[200], /* binToHex — a raw Uint8Array.toString('hex') silently returns comma-decimal (the Buffer-vs-Uint8Array landmine) */ raw: binToHex(body) };
};
const leToBig = (hex) => BigInt('0x' + Buffer.from(hex, 'hex').reverse().toString('hex'));
const beOf = (bi) => { const b = Buffer.alloc(32); let x = BigInt(bi); for (let i = 31; i >= 0 && x > 0n; i--) { b[i] = Number(x & 0xffn); x >>= 8n; } return b; };
const actionHashOf = (c, categoryDisplay) => {
    const pre = Buffer.concat([beOf(leToBig(c.nf0)), beOf(leToBig(c.nf1)), beOf(leToBig(c.cm0)), beOf(leToBig(c.cm1)), beOf(leToBig(c.cm2)), beOf(leToBig(c.pv)), beOf(BigInt(c.sign)), beOf(BigInt('0x' + categoryDisplay)), beOf(leToBig(c.newRoot))]);
    const h = createHash('sha256').update(pre).digest(); h[0] &= 0x1f;
    return BigInt('0x' + h.toString('hex'));
};

const CATEGORY = '56f3a4e1e6fb1ca7bf53230fb8dc7a8da432102399ffe0280891c244a9efb94f';
const OPS = [
    { action: 'deposit', txid: '2771bfc3fda25d78d046c9f32a6d884f1fee9afcfa8b2bc336d4371479c95697', args: ['--action', 'deposit', '--amount', '1000'] },
    { action: 'transfer', txid: '213d5011567ec3a20c14be3620f2cbefc09db18ab89c72be870e3a93e150de27', args: ['--action', 'transfer', '--in', '0,1'] },
    { action: 'unshield', txid: '42d2d655bcb1706e3b0896d219d166c96dc41e27f66a5afe9ae1d6ac65e2bdd8', args: ['--action', 'unshield', '--amount', '400', '--in', '3,4'] },
];
const GEN_ROOT = 4114431861717178184197895769374077586304410975344107986503971619477680900247n;
const EMPTY_NULL_ROOT_HEX = 'e579b9be0b8f58daacc4f66c959ed3ec903884d1914e11e7e0c3bbf2a5627b43'; /* 64 chars — verified against the deposit's on-chain nullSetRootBefore */ /* the deposit's on-chain nullSetRootBefore */
const le32 = (bi) => beOf(bi).reverse().toString('hex');
const PROGRAM = {
    codeSha256: '2c5b25389582a340a61920bed3a40f0cc830c1304029f3667ba6a3fbef2d29fd',
    locking: 'aa20172e0095513d5f078d0f702e3b370bf3a4f9fa10b5ab67070d2b44d9822de3ef87',
    walkAHash: 'bea0a461f84b25707c0fe2573be429fe1c636efab2f76d5f4d64aca5a8e759fa',
    walkBHash: 'b50e6c32faa172549422858b420de5fc7a02949955a46eadaeabd5f76a59ebc6',
    walkALockingHex: 'aa20b564ac35a38256908acfad81c6bdf529d0146d79efa917f3a467f8ac1530ccde87',
    walkBLockingHex: 'aa20c1de6d82421041d84c847ec5bc34908a9e13615996e3791623eb218778af427a87',
};

/* ---- 1. the genesis state ---- */
const genesis = {
    id: 'chipnet-role2-pool4-bls12381', network: 'chipnet',
    category: CATEGORY, anchorTxid: CATEGORY,
    mintTxid: '659b8c3513fe994baeb63af3b0dd0a606b0d5b42c48ab9f2300594d4b38f8c5c',
    deployTxid: '22258f58930476c9c957b9a165ad8f40412452ba41996c04267aadcaf215f2a0',
    fundingAddress: 'bchtest:qze8xcnypjah3zjse30pwrvdq497wlm6ygk7lxlj2u',
    program: PROGRAM,
    guard: { txid: '7ee141330dc04f2188c4981f00e9506c99157f36fb4f8e1399ad66a45078af16', k: 64, locking: 'aa20023bd733bb448d6d416c6f39a2325998f064b2e956d47a770dbc3827ac5739d087' },
    tagBlanks: { minted: 64, txid: '7ee141330dc04f2188c4981f00e9506c99157f36fb4f8e1399ad66a45078af16' },
    pool: { root: GEN_ROOT.toString(), rootLE: le32(GEN_ROOT), balance: '0',
        commitmentHex: le32(GEN_ROOT) + EMPTY_NULL_ROOT_HEX, leaves: [], notes: [] },
    nullSet: [], ops: [],
    outpoints: { state: { txid: '22258f58930476c9c957b9a165ad8f40412452ba41996c04267aadcaf215f2a0', vout: 0, sats: 10000, ftAmount: '0' }, actionInputs: [] },
};
console.log('genesis state written (root ' + GEN_ROOT.toString().slice(0, 18) + '…, empty tree)');

let state = genesis;
for (const step of OPS) {
    console.log('--- replay ' + step.action + ' ---');
    writeFileSync('/tmp/rebuild-state.json', JSON.stringify(state, null, 2) + '\n');
    execFileSync('node', ['role2-op-witness-bls.mjs', ...step.args, '--no-prove', '--state', '/tmp/rebuild-state.json', '--out', '/tmp/rebuild-op.json'], { stdio: ['inherit', 'inherit', 'inherit'] });
    const w = JSON.parse(readFileSync('/tmp/rebuild-op.json', 'utf8'));
    const op = JSON.parse(readFileSync('/tmp/rebuild-op.json.full', 'utf8'));
    /* ---- 3. verify EVERY limb against the chain ---- */
    const chain = await carrierOfTx(step.txid);
    const c = {
        nf0: le32(BigInt(w.nf[0])), nf1: le32(BigInt(w.nf[1])),
        cm0: le32(BigInt(w.cm[0])), cm1: le32(BigInt(w.cm[1])), cm2: le32(BigInt(w.cm[2])),
        newMerkleRoot: le32(BigInt(w.newMerkleRoot)), publicValueAbs: w.publicValueAbs, isUnshield: w.publicValueSign,
    };
    const opPublic = [w.merkleRoot, w.actionHash];
    const checks = [
        ['nf0', c.nf0, chain.nf0], ['nf1', c.nf1, chain.nf1], ['cm0', c.cm0, chain.cm0], ['cm1', c.cm1, chain.cm1],
        ['cm2', c.cm2, chain.cm2], ['newRoot', c.newMerkleRoot, chain.newRoot],
        ['n0 == prevRoot', opPublic[0], state.pool.root],
        ['n1 == chain actionHash', opPublic[1], actionHashOf(chain, CATEGORY).toString()],
        ['nullSetRootBefore', op.nullSet.nullSetRootBefore, state.pool.commitmentHex.slice(64)],
    ];
    for (const [what, a, b] of checks) if (String(a) !== String(b)) throw new Error(`REPLAY MISMATCH at ${step.action}/${what}: ${a} != ${b}`);
    console.log('  all limbs match the on-chain carrier of ' + step.txid.slice(0, 14) + '… ✓');
    /* ---- 4. advance (the op tool's exact logic) ---- */
    const inIdx = op.inIdx ?? [];
    const remaining = inIdx.length ? state.pool.notes.filter((n) => !inIdx.includes(Number(n.index))) : state.pool.notes;
    state = {
        ...state,
        outpoints: { ...state.outpoints, state: { txid: step.txid, vout: 1, sats: 10000, ftAmount: (BigInt(state.pool.balance) + BigInt(c.publicValueAbs) - 2n * BigInt(c.isUnshield) * BigInt(c.publicValueAbs)).toString() }, actionInputs: [] },
        pool: {
            root: op.newRoot, rootLE: le32(BigInt(op.newRoot)),
            balance: (BigInt(state.pool.balance) + BigInt(c.publicValueAbs) - 2n * BigInt(c.isUnshield) * BigInt(c.publicValueAbs)).toString(),
            commitmentHex: le32(BigInt(op.newRoot)) + op.nullSet.finalNullRoot,
            leaves: op.newLeaves,
            notes: [...remaining, ...op.outNotes.map((n, i) => ({ note: { value: n.value, ownerPub: n.ownerPub, rho: n.rho, r: n.r }, nk: n.nk, index: Number(op.appendIndex) + i }))], /* the .full outNotes carry no index — derived from appendIndex */
        },
        nullSet: [...state.nullSet, ...op.nullSet.keysAdded],
        ops: [...state.ops, { action: step.action, txid: step.txid, pv: c.publicValueAbs, sign: c.isUnshield, isDeposit: op.isDeposit, confirmed: true }],
    };
}

/* ---- 5. the final oracle: the state NFT's on-chain commitment ---- */
const dep = await rpc('blockchain.transaction.get', ['22258f58930476c9c957b9a165ad8f40412452ba41996c04267aadcaf215f2a0']);
const depTx = decodeTransaction(hexToBin(dep));
const nft = depTx.outputs[0].token;
const onChainCommit = nft ? binToHex(nft.nft.commitment) : null;
console.log('the deployed state NFT commitment : ' + onChainCommit);
console.log('the genesis commitment (recomputed): ' + genesis.pool.commitmentHex);
if (onChainCommit !== genesis.pool.commitmentHex) throw new Error('the genesis commitment does not match the chain!');
const unshieldTx = decodeTransaction(hexToBin(await rpc('blockchain.transaction.get', [OPS[2].txid])));
const finalCommit = binToHex(unshieldTx.outputs[1].token.nft.commitment);
console.log('the FINAL on-chain state commitment: ' + finalCommit);
console.log('the rebuilt state commitment      : ' + state.pool.commitmentHex);
if (finalCommit !== state.pool.commitmentHex) throw new Error('THE FINAL COMMITMENT DOES NOT MATCH — the rebuild is wrong, DO NOT USE');
writeFileSync('/root/bls-test/bls-pool-state.json', JSON.stringify(state, null, 2) + '\n');
console.log('');
console.log('CHIPNET STATE REBUILT + VERIFIED AGAINST THE CHAIN.');
console.log('balance ' + state.pool.balance + ' · notes ' + state.pool.notes.length + ' (' + state.pool.notes.map((n) => n.index + ':' + n.note.value).join(', ') + ') · nullSet ' + state.nullSet.length + ' keys · ops ' + state.ops.length);
process.exit(0);
