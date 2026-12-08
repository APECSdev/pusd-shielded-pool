// pool-op-role2-bls.mjs — build, VM-eval (×6 inputs), broadcast and confirm a REAL BLS pool action.
//
// pool-op-role2-v3.mjs ported to the SIX-input shape. Consumes the deployment state
// (bls-pool-state.json) + a proved op (bls-op.json from role2-op-witness-bls.mjs).
//   inputs  0/1 — program-locking TAGGED fuel UTXOs (hook 4c/4g; the deposit FT rides 0)
//   input   2   — the tokenless STEP UTXO at the program locking (burn-by-omission);
//   input   3   — the pool state NFT (commitment = noteRoot ‖ nullSetRoot);
//   inputs  4/5 — the walk-data UTXOs (the walk scripts P2SH32-wrapped, v3.1 form).
//   outputs    — out0 the 201-B carrier, out1 the new state, and for an unshield out2
//                the public payout (≥ 1,000 sats — the token dust floor, measured).
// NO SIGNATURES anywhere: the P2SH32(R) script satisfaction IS the spend authorization
// (the graph pins TXINPUTCOUNT == 6, so fees ride on the locked UTXOs' own sats).
// Every input is VM-evaluated against the REAL source outputs in BOTH modes before
// broadcast — the acceptance the 29/29 suite, the 64/64 sweep and the 68/68 red team
// proved, now on the real chipnet tx.
//
// Usage (VPS, from the bench dir):
//   BLS_VK_FIXTURES=/root/bls-test/our-bls.fixtures.json node pool-op-role2-bls.mjs [--op …] [--no-broadcast]
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import tls from 'node:tls';
import { binToHex, cashAddressToLockingBytecode, decodeTransaction, encodeTransactionBCH, hash256, hexToBin, instantiateSha256 } from '@bitauth/libauth';

const LAYOUT = JSON.parse(readFileSync(new URL('./layout.json', import.meta.url), 'utf8'));
process.env.NATIVE_PLACE = JSON.stringify({...LAYOUT.place, blob: [1, 2, 3], blobLens: [4229, 2200]});
const { buildAll, setCovenant } = await import('./script.mjs');
const { prove, txPushes } = await import('./protocol.mjs');
const { fromSnarkjs } = await import('./math.mjs');
const { VMS, p2sh32, unlockingsFor } = await import('./vm.mjs');
const { covenantHook, covenantParams, carrierOf, carrierOutput, actionHashOf } = await import('./pool-hook-bls.mjs');
const { buildWalkScripts, walkAWitness, walkBWitness } = await import('./walk-scripts.mjs');
const { pushData } = await import('./asm.mjs');

const argOf = (n, d) => { const i = process.argv.indexOf(n); return i >= 0 ? process.argv[i + 1] : d; };
const NETWORK = argOf('--network', 'chipnet');
if (NETWORK !== 'mainnet' && NETWORK !== 'chipnet') throw new Error('--network must be mainnet|chipnet');
const ELECTRUM_HOST = argOf('--electrum', NETWORK === 'mainnet' ? 'bch.soul-dev.com' : 'chipnet.bch.ninja');
const PREFIX = NETWORK === 'mainnet' ? 'bitcoincash:' : 'bchtest:';
const STATE = argOf('--state', '/root/bls-test/bls-pool-state.json');
const OP = argOf('--op', '/root/bls-test/bls-op.json');
const NO_BROADCAST = process.argv.includes('--no-broadcast');
const STATE_FLOAT = 10_000n;

const rpc = (method, params) => new Promise((res, rej) => {
    const sock = tls.connect(50002, ELECTRUM_HOST, { timeout: 15000 });
    let buf = '';
    sock.on('secureConnect', () => sock.write(JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) + '\n'));
    sock.on('data', (d) => { buf += d.toString(); const line = buf.split('\n')[0];
        if (line) { try { const o = JSON.parse(line); if (o.error) rej(new Error(JSON.stringify(o.error))); else res(o.result); sock.destroy(); } catch { /* more */ } } });
    sock.on('error', rej);
    sock.on('timeout', () => { sock.destroy(); rej(new Error('electrum timeout: ' + method)); });
});

/* ---- state + op ---- */
const state = JSON.parse(readFileSync(STATE, 'utf8'));
const op = JSON.parse(readFileSync(OP, 'utf8'));
const CAT = hexToBin(state.category); /* display order */
const balance = BigInt(state.pool.balance);

/* ---- rebuild the HOOKED BLS program with the deployed category; drift guards ---- */
const CATEGORY_ONCHAIN = binToHex(hexToBin(state.category).slice().reverse());
const { walkA, walkB } = buildWalkScripts(CATEGORY_ONCHAIN, { idx: { state: 3, walkA: 4, walkB: 5 } });
const WALK_LOCKS = [p2sh32(Uint8Array.from(walkA)), p2sh32(Uint8Array.from(walkB))];
const [walkAHash, walkBHash] = WALK_LOCKS.map((l) => createHash('sha256').update(Buffer.from(l)).digest());
assert.equal(walkAHash.toString('hex'), state.program.walkAHash, 'walkA locking drifted from the deployed build');
assert.equal(walkBHash.toString('hex'), state.program.walkBHash, 'walkB locking drifted from the deployed build');
assert.equal(binToHex(WALK_LOCKS[0]), state.program.walkALockingHex, 'walkA P2SH32 locking drifted from the deployed build');
assert.equal(binToHex(WALK_LOCKS[1]), state.program.walkBLockingHex, 'walkB P2SH32 locking drifted from the deployed build');
process.env.POOL_NULLDATA_HASHES = JSON.stringify([walkAHash.toString('hex'), walkBHash.toString('hex')]);
setCovenant(covenantHook(covenantParams({ categoryOnChain: CATEGORY_ONCHAIN }), 3, { walkAHash, walkBHash, walkAIndex: 4, walkBIndex: 5 }));
const prog = buildAll();
const programLocking = p2sh32(prog.R);
assert.equal(createHash('sha256').update(prog.blob).digest('hex'), state.program.codeSha256, 'program code drifted from the deployed build');
assert.equal(binToHex(programLocking), state.program.locking, 'program locking drifted from the deployed build');

/* ---- the scenario (self-checked against the proof's own public inputs) ---- */
const leToBig = (hex) => BigInt('0x' + Buffer.from(hex, 'hex').reverse().toString('hex') || '0');
const c = op.covenant;
const sc = { nf0: leToBig(c.nf0), nf1: leToBig(c.nf1), cm0: leToBig(c.cm0), cm1: leToBig(c.cm1), cm2: leToBig(c.cm2), newRoot: leToBig(c.newMerkleRoot), pv: BigInt(c.publicValueAbs), sign: BigInt(c.isUnshield) };
const n0 = BigInt(op.publicSignals[0]);
assert.equal(n0.toString(), state.pool.root, 'proof n0 != current pool root');
assert.equal(actionHashOf({ ...sc, categoryDisplay: state.category }, 3).toString(), BigInt(op.publicSignals[1]).toString(), 'actionHash mismatch — op is not self-consistent');
const be32 = (v) => { const b = Buffer.alloc(32); let x = BigInt(v); for (let i = 31; i >= 0 && x > 0n; i--) { b[i] = Number(x & 0xffn); x >>= 8n; } return b; };
const stateCommitExpected = Buffer.concat([Buffer.from(be32(n0)).reverse(), Buffer.from(op.nullSet.nullSetRootBefore, 'hex')]);
assert.equal(stateCommitExpected.toString('hex'), state.pool.commitmentHex, 'the state commitment (noteRoot ‖ nullSetRoot) does not match the op walk anchor — re-prove against the current state');
const carr = carrierOf(sc, 3);
const newBal = balance + sc.pv - 2n * sc.sign * sc.pv;
const newCommit = Buffer.concat([Buffer.from(be32(sc.newRoot)).reverse(), Buffer.from(op.nullSet.finalNullRoot, 'hex')]);
console.log(`${op.action} pv=${sc.pv} sign=${sc.sign} isDeposit=${op.isDeposit} · balance ${balance} → ${newBal} · nullSet ${op.nullSet.nullSetRootBefore.slice(0, 12)}… → ${op.nullSet.finalNullRoot.slice(0, 12)}…`);

/* ---- the witness: prove(fx) + txPushes against the HOOKED blob (the pushesFor trap) ---- */
const fx = fromSnarkjs({ inputs: op.publicSignals, proof: op.proof });
const w = prove(fx);
const pushes = txPushes(w, blobOf(prog));
const programUnl = unlockingsFor(pushes, Uint8Array.from(prog.R)).map((u) => Uint8Array.from(u));
const walkW = [
    Uint8Array.from([...walkAWitness(Buffer.from(op.nullSet.midRoot, 'hex'), op.nullSet.sibsA.map((h) => Buffer.from(h, 'hex'))), ...pushData(Uint8Array.from(walkA))]),
    Uint8Array.from([...walkBWitness(op.nullSet.sibsB.map((h) => Buffer.from(h, 'hex'))), ...pushData(Uint8Array.from(walkB))]),
];
console.log(`program unlockings ${programUnl.map((u) => u.length).join('/')} · walk unlockings ${walkW.map((u) => u.length).join('/')} · nq ${w.nq}`);

/* ---- assemble the REAL transaction (6 inputs) ---- */
const inA = state.outpoints.actionInputs[0], inB = state.outpoints.actionInputs[1], inStep = state.outpoints.actionInputs[2], inWA = state.outpoints.actionInputs[3], inWB = state.outpoints.actionInputs[4], inS = state.outpoints.state;
if (!inA || !inB || !inStep || !inWA || !inWB || inWA.walk !== 'A' || inWB.walk !== 'B') throw new Error('state.outpoints.actionInputs must hold the tagged fuel pair + the step + the walk-data pair (refill first if consumed)');
if (!inA.tag || !inB.tag) throw new Error('actionInputs lack tags — fuel from a pre-tagging build; run pool-refill-role2-bls.mjs');
const opTag = createHash('sha256').update(Buffer.concat([hexToBin(c.nf0), hexToBin(c.nf1)])).digest('hex');
assert.equal(inA.tag, opTag, "fuel tag != this op's nullifier-hash (locked for ANOTHER action)");
assert.equal(inB.tag, opTag, "fuel tag != this op's nullifier-hash (locked for ANOTHER action)");
const mkIn = (spec, unlocking) => ({ outpointTransactionHash: hexToBin(spec.txid), outpointIndex: spec.vout, sequenceNumber: 0xfffffffe, unlockingBytecode: new Uint8Array(unlocking) });
const inputs = [mkIn(inA, programUnl[0]), mkIn(inB, programUnl[1]), mkIn(inStep, programUnl[2]), mkIn(inS, programUnl[3]), mkIn(inWA, walkW[0]), mkIn(inWB, walkW[1])];
const walletLocking = cashAddressToLockingBytecode(state.fundingAddress).bytecode;
const outputs = [
    { lockingBytecode: new Uint8Array(carrierOutput(carr)), valueSatoshis: 0n },
    { lockingBytecode: new Uint8Array(programLocking), valueSatoshis: STATE_FLOAT, token: { category: new Uint8Array(CAT), amount: newBal, nft: { capability: 'mutable', commitment: new Uint8Array(newCommit) } } },
];
if (sc.sign === 1n) outputs.push({ lockingBytecode: new Uint8Array(walletLocking), valueSatoshis: 1000n, token: { category: new Uint8Array(CAT), amount: sc.pv } });
const tx = { version: 2, locktime: 0, inputs, outputs };

/* the REAL source outputs (for VM-eval): the fuel pair carries the tagged mutable NFTs
   (fuel0 also the FT deposit); input 2 is the tokenless step; input 3 the state NFT;
   inputs 4/5 the P2SH32-wrapped walk lockings. */
const fuelToken = (spec) => ({ category: new Uint8Array(CAT), amount: spec.ftAmount !== undefined && spec.ftAmount !== null ? BigInt(spec.ftAmount) : 0n, nft: { capability: 'mutable', commitment: hexToBin(spec.tag) } });
const sources = [
    { lockingBytecode: new Uint8Array(programLocking), valueSatoshis: BigInt(inA.sats), token: fuelToken(inA) },
    { lockingBytecode: new Uint8Array(programLocking), valueSatoshis: BigInt(inB.sats), token: fuelToken(inB) },
    { lockingBytecode: new Uint8Array(programLocking), valueSatoshis: BigInt(inStep.sats) },
    { lockingBytecode: new Uint8Array(programLocking), valueSatoshis: BigInt(inS.sats), token: { category: new Uint8Array(CAT), amount: balance, nft: { capability: 'mutable', commitment: new Uint8Array(stateCommitExpected) } } },
    { lockingBytecode: new Uint8Array(WALK_LOCKS[0]), valueSatoshis: BigInt(inWA.sats) },
    { lockingBytecode: new Uint8Array(WALK_LOCKS[1]), valueSatoshis: BigInt(inWB.sats) },
];

/* ---- VM-eval every input, both modes, against the REAL shape ---- */
for (const mode of ['consensus', 'standard']) {
    const rs = [0, 1, 2, 3, 4, 5].map((i) => {
        const st = VMS[mode].evaluate({ inputIndex: i, sourceOutputs: sources, transaction: { version: 2, locktime: 0, inputs: tx.inputs.map((q) => ({ ...q, unlockingBytecode: new Uint8Array(q.unlockingBytecode) })), outputs: tx.outputs } });
        const top = st.stack?.[st.stack.length - 1];
        const ok = st.error === undefined && st.stack.length === 1 && top?.length === 1 && top[0] === 1;
        return { ok, err: st.error, op: st.metrics.operationCost, budget: (41 + tx.inputs[i].unlockingBytecode.length) * 800 };
    });
    console.log(`${mode}: ${rs.map((r) => `${r.ok ? 'ACCEPT' : 'REJECT ' + r.err}`.slice(0, 40) + ` ${r.op}/${r.budget}`).join(' | ')}`);
    assert.ok(rs.every((r) => r.ok), `${mode} mode rejected the action — NOT broadcasting`);
}

/* ---- conservation + fee sanity (consensus token rules) ---- */
const ftIn = BigInt(inA.ftAmount ?? '0') + BigInt(inB.ftAmount ?? '0') + balance;
const ftOut = newBal + (sc.sign === 1n ? sc.pv : 0n);
assert.equal(ftIn, ftOut, 'fungible conservation violated');
const satsIn = BigInt(inA.sats) + BigInt(inB.sats) + BigInt(inStep.sats) + BigInt(inWA.sats) + BigInt(inWB.sats) + BigInt(inS.sats);
const satsOut = outputs.reduce((a, o) => a + o.valueSatoshis, 0n);
const sha256a = await instantiateSha256();
const hex = binToHex(encodeTransactionBCH(tx));
const decoded = decodeTransaction(hexToBin(hex));
if (typeof decoded === 'string') throw new Error('op tx does not decode: ' + decoded);
const fee = satsIn - satsOut;
const txid = binToHex(new Uint8Array(hash256(hexToBin(hex), sha256a)).reverse());
console.log(`tx ${txid} · ${hex.length / 2}B · fee ${fee} sats (${Number(fee) / (hex.length / 2)} sat/B) · FT ${ftIn} → ${ftOut}`);
assert.ok(fee >= BigInt(hex.length / 2), `fee below 1 sat/B — underfunded lock: need ${hex.length / 2}, have ${fee} (raise --fuel-per in pool-refill-role2-bls.mjs)`);

/* ---- broadcast + confirm ---- */
if (NO_BROADCAST) { console.log('--no-broadcast — op assembled and VM-accepted, nothing sent.'); process.exit(0); }
console.log('broadcasting…');
console.log('RESULT: ' + await rpc('blockchain.transaction.broadcast', [hex]));

let confirmed = false;
for (let i = 0; i < 50; i += 1) {
    await new Promise((r) => setTimeout(r, 30000));
    try { await rpc('blockchain.transaction.get_merkle', [txid]); confirmed = true; break; } catch { }
    process.stdout.write('.');
}
console.log('');
console.log(confirmed ? 'CONFIRMED (merkle proof available)' : 'still unconfirmed after polling — chipnet mining may be stalled; check later');

/* ---- advance the pool state ---- */
const remaining = op.inIdx.length ? state.pool.notes.filter((n) => !op.inIdx.includes(Number(n.index))) : state.pool.notes;
state.outpoints = { ...state.outpoints, state: { txid, vout: 1, sats: Number(STATE_FLOAT), ftAmount: newBal.toString() }, actionInputs: [] };
state.pool = { root: op.newRoot, rootLE: be32(BigInt(op.newRoot)).reverse().toString('hex'), balance: newBal.toString(),
    commitmentHex: Buffer.concat([Buffer.from(be32(BigInt(op.newRoot))).reverse(), Buffer.from(op.nullSet.finalNullRoot, 'hex')]).toString('hex'),
    leaves: op.newLeaves,
    notes: [...remaining, ...op.outNotes.map((n) => ({ note: { value: n.value, ownerPub: n.ownerPub, rho: n.rho, r: n.r }, nk: n.nk, index: n.index }))] };
state.nullSet = [...state.nullSet, ...op.nullSet.keysAdded];
state.ops = [...(state.ops ?? []), { action: op.action, txid, pv: sc.pv.toString(), sign: sc.sign.toString(), isDeposit: op.isDeposit, confirmed, at: new Date().toISOString() }];
writeFileSync(STATE, JSON.stringify(state, null, 2) + '\n');
console.log('state advanced: root ' + op.newRoot.slice(0, 18) + '… · balance ' + newBal + ' · nullSet ' + state.nullSet.length + ' keys · notes ' + state.pool.notes.length + ' · next op needs an actionInputs refill');
process.exit(0);

/* the hooked blob accessor (buildAll returns {blob, R, ...}) */
function blobOf(p) { return Uint8Array.from(p.blob); }
