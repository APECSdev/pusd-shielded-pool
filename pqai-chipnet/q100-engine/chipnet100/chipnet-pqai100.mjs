// chipnet-pqai100.mjs — the PQAI Q100 (generation 2) chipnet dress rehearsal driver.
// Runs from groth16_cashscript/research/pq-pool/chipnet100/ on the apecsdev VM (imports the Q100 reference
// modules verbatim; this file carries ALL chipnet deltas, zero source edits).
//
// The Q100 pool (the row-8 build: the ×2 domain-separated pair withdrawal + the d-lane deposit/flush at
// digest 40) — deployed and exercised END TO END on PUBLIC CHIPNET:
//   setup (thread anchor + pool anchor) → genesis (baton + D + W) → 16 deposits → flush 1 → 16 deposits →
//   flush 2 → ONE PAIR WITHDRAWAL: prove m1q100 as a ds=0/ds=1 PAIR against the real chipnet note/root/ctx,
//   then the 4-tx plan (A-opener → A-tail → B-opener → B-tail+W) with the receipt chain — every R input
//   verified by consensus on chain, the payout landing publicly on the ops wallet.
//
// Standing rules honored: every input of every broadcast tx is VM-eval'd consensus + standard BEFORE
// broadcast; fees ≥ 1 sat/B (each of the 4 txs fee-engineered to its measured size); confirmations
// merkle-verified against the block header (electrum get_merkle 1-arg form).
//
// Chipnet parameters (the t-8 rehearsal's demo denomination): D = 100,000 sats, f = 10,000, PHI = 35,000
// ⇒ payout = 65,000 sats. The Q100 costs are measured: the flush = 66.4 KB ⇒ keeper fee 70,000 (1.05 sat/B);
// the pair withdrawal = 4 × ~66 KB ⇒ each tx's carriers carry fee = ceil(size × 1.1).
//
// Usage (phases checkpoint the state file; run in order; safe to re-run — mempool broadcasts are idempotent):
//   node chipnet-pqai100.mjs --secrets ../chipnet/pqai-ops-wallet.json --state pqai100-chipnet-state.json \
//        --prover ../prover/target/release/pq-pool-prover --vec ../prover/vectors/Q100/m1q100-pair-0-Q128.json <phase>
//   phases: setup | genesis | deposits | flush | withdraw --note N --root F | status
import tls from 'node:tls';
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import {
  encodeTransaction, hash256, decodeCashAddress, hash160, instantiateSecp256k1,
  generateSigningSerializationBch, binToHex, hexToBin,
} from '@bitauth/libauth';

import { readVector } from '../../pq-stark-batch/onchain/layoutn.mjs';
import { vkxA } from '../r100/modela100.mjs';
import { makePlanA, programA, spendPair, evaluateTxA, verifyTxA } from '../r100/layouta100.mjs';
import { wSpend100, wSpendN } from '../r100/pool100.mjs';
import { tree, treeRoot, treePath } from '../r100/genesis100.mjs';
import { sha256, ringRoot, keyOf } from '../w/smt.mjs';
import { ctxOf } from '../r/ctx.mjs';
import {
  makePoolD, DState, WState, depositTx, flushTx, noteOf, noteLanes, genesisOutputs,
  runTx, WORKER_VALUE, txidOf,
} from '../d100/dpool100.mjs';
import { lanes5 } from '../r100/p12gl.mjs';

// ------------------------------------------------- parameters (the k=3 self-funding rehearsal)
// THE OWNER'S DECISIONS (2026-12-12): k=3 (8-deposit flush chunks — the measured k=2 wall recorded in the
// build spec row 12) and the SELF-FUNDING WITHDRAWAL (the withdrawer pays their own way; no operator subsidy).
// D = the covenant default 1,000,000 so the withdrawal fee fits beneath it; PHI sized to the REAL chain cost
// (the measured grades: the N=1 chain ≈ 203k sats all-in, the m1n2 chain ≈ 400k = 200k/note) ⇒ 210k/note
// covers every shape with margin. f stays 10k: at k=3 each flush releases 8f = 80k > KEEPER_FEE 70k — the
// flush self-funds and the keeper surplus is 10k (the permissionless bounty for whoever runs the flush).
// TIER-FLEET PARAMETERIZATION (the owner's GO 2026-12-12): every pool bakes its own D/f at build
// (makePoolD/buildW take them as parameters) — the driver reads the tier's denomination from
// PQAI_D so one driver serves the whole fleet; the runtime is state-driven (poolOf). The other
// fees are DENOMINATION-INDEPENDENT (the proof/flush bytes do not care about the amount):
// f = 10k flat (8f = 80k > the ~73k flush fee + the keeper surplus at k=3), PHI = 210k flat
// (~2.1% of mainnet's smallest tier 10M, vanishing above; the withdrawal must refuse D ≤ PHI —
// the payout would be negative). Per-pool NOTE tags: the same tag across pools = IDENTICAL note
// secrets (cross-pool linkability) — every fleet pool runs its own tag.
const D_SATS = BigInt(process.env.PQAI_D ?? 1_000_000);   // the tier denomination (PHI must fit beneath it)
const FEE_DEP = 10_000n;         // per-deposit flush fee f (BATCH·f released at each flush: KEEPER_FEE + the keeper surplus)
const PHI = BigInt(process.env.PQAI_PHI ?? 210_000);  // the SELF-FUNDING withdrawal fee ⇒ payout = D − PHI
const PAYOUT_SATS = D_SATS - PHI;
const KEEPER_FEE = 70_000n;      // doubles as the flush's miner fee (66.4 KB ⇒ 1.05 sat/B)
const DEPOSIT_FUND = D_SATS + FEE_DEP + 3_500n; // D + FEE + 2,000 deposit fee + 1,500 change
// THE W-ANCHOR RULING (the fleet design, source-verified): the W covenant enforces ONLY the
// per-tx deltas (flush: W' = W + BATCH·D; withdrawal: W' = W − N·D — wcov.mjs has NO genesis
// value floor), and a withdrawal can never precede a flush (no roots exist until one lands,
// and the first flush puts BATCH·D = 8·D ≥ N·D into W). The M1-N "born at N×D" anchor was
// belt-and-braces that PERMANENTLY locks 2·D per pool (wind-down returns W to exactly its
// genesis value — the anchor never comes back). The FLOAT shape (the library's own default,
// genesisOutputs wValue = 100_000n) makes W = the live backing EXACTLY at all times, keeps the
// fail-closed property (a pre-flush withdrawal has no root; an underfunded W cannot balance),
// and costs ~$0.56 of capital across the entire seven-tier fleet instead of ~333 BCH.
const POOL_ANCHOR = BigInt(process.env.PQAI_POOL_ANCHOR ?? 400_000); // the float-only genesis (D 100k + W 100k + fees)
const W_GENESIS = BigInt(process.env.PQAI_WGEN ?? 100_000);           // the W born at the float (see the ruling above)
const THREAD_ANCHOR = 100_000n;
const THREAD_BATON_VALUE = 20_000n;
const CARRIER_VALUE = 5_000n;    // every R-locked carrier output (the pair plan's fixture)
const NOTE_TAG = process.env.PQAI_TAG ?? 'pqai q100 chipnet'; // deterministic note-seed tag (per-pool in the fleet; archived in the state file)
const FEE_RATE = 1.1;            // pool txs: fee = ceil(size × 1.1), always ≥ 1 sat/B
const WALLET_FEE_RATE = 1.05;    // wallet txs
// THE K-PORT (pusd e27ab4c): the driver reads the SAME env as the engine/covenants — run under
// PQAI_K_LOG=3 for the k=3 rehearsal pools; unset = k=4 (the deployed shape). The pool is k-BAKED
// (the D covenant's BATCH, the worker subtree depths) at setup; the driver's round size must match.
const K_LOG = +(process.env.PQAI_K_LOG ?? 4);
if (![2, 3, 4].includes(K_LOG)) throw new Error('PQAI_K_LOG must be 2, 3 or 4');
const BATCH = 2 ** K_LOG;

// ---------------------------------------------------------------- args
const argv = process.argv.slice(2);
const flags = new Map();
let PHASE = 'status';
for (let i = 0; i < argv.length; i++) {
  if (argv[i].startsWith('--')) { flags.set(argv[i].slice(2), argv[i + 1]); i++; }
  else PHASE = argv[i];
}
const SECRETS = flags.get('secrets') ?? '../chipnet/pqai-ops-wallet.json';
const STATE_PATH = flags.get('state') ?? './pqai100-chipnet-state.json';
const PROVER = flags.get('prover') ?? '../prover/target/release/pq-pool-prover';
const POOL_N = +(flags.get('n') ?? 1);   // M1-N: the pool's W-covenant N — the pool is BORN at this N (2 or 4); 1 = the deployed shape
if (!(POOL_N === 1 || POOL_N === 2 || POOL_N === 4)) throw new Error('--n must be 1, 2 or 4 (M1-N is built for N = 2 or 4)');
const VEC0 = flags.get('vec') ?? (POOL_N > 1 ? `../prover/vectors/Q100-M1N/m1n${POOL_N}-pair-0-Q128.json` : '../prover/vectors/Q100/m1q100-pair-0-Q128.json');
const DRY = flags.get('dry') === '1';   // the full-driver dress rehearsal: synthetic funding, no electrum, no broadcast

const rev = (b) => Uint8Array.from(b).reverse();
const hex = binToHex;
const J = (x) => JSON.stringify(x, (_, v) => (typeof v === 'bigint' ? String(v) : v instanceof Uint8Array ? binToHex(v) : v));
const loadState = () => (existsSync(STATE_PATH) ? JSON.parse(readFileSync(STATE_PATH, 'utf8')) : {});
const saveState = (s) => { writeFileSync(STATE_PATH, J(s) + '\n', { mode: 0o600 }); };
const log = (m) => { console.log(new Date().toISOString().slice(11, 19), m); };
const S = loadState();

const CAT_BYTES = () => rev(hexToBin(S.poolCategory));
const THR_BYTES = () => rev(hexToBin(S.threadCategory));
const up = (txidHex, vout, value) => ({ txid: hexToBin(txidHex), vout, value });

// ---------------------------------------------------------------- wallet
const sec = JSON.parse(readFileSync(SECRETS, 'utf8'));
const PRIV = hexToBin(sec.privateKeyHex.replace(/^0x/, ''));
const secp = await instantiateSecp256k1();
const PUB = secp.derivePublicKeyCompressed(PRIV);
if (typeof PUB === 'string') throw new Error('pubkey derivation: ' + PUB);
const H160 = await hash160(PUB);
const P2PKH = Uint8Array.from([0x76, 0xa9, 0x14, ...H160, 0x88, 0xac]);
const dec = decodeCashAddress(sec.address);
if (hex(new Uint8Array(dec.payload)) !== hex(H160)) throw new Error('secrets/address mismatch');
const SH = () => Buffer.from(createHash('sha256').update(P2PKH).digest()).reverse().toString('hex');

const signInput = (txObj, inputIndex, sourceOutputs) => {
  const ss = generateSigningSerializationBch(
    { inputIndex, sourceOutputs, transaction: txObj },
    { coveredBytecode: P2PKH, signingSerializationType: Uint8Array.of(0x41) },
  );
  const sig = secp.signMessageHashSchnorr(PRIV, hash256(ss));
  if (typeof sig === 'string') throw new Error('sign: ' + sig);
  return Uint8Array.from([0x41, ...sig, 0x41, 0x21, ...PUB]);
};
const mustVerify = (txObj, sourceOutputs, label) => {
  for (const vm of ['bchCons', 'bchStd']) {
    const v = verifyTxA({ transaction: txObj, sourceOutputs }, vm);
    if (v !== true) throw new Error(`${label}: libauth ${vm} verify failed: ${String(v).slice(0, 200)}`);
  }
};

// ---------------------------------------------------------------- electrum (chipnet.bch.ninja:50002)
let elBuf = ''; const elPending = new Map(); let elId = 1; let elSock;
// the DRY mocks: a replenishing synthetic wallet (10M sats per call, distinct outpoints), a baton at
// vout 1 of the same tx, broadcast = the computed txid, confirmations immediate. Everything else —
// the pool builders, the proves, the VM gates, the fee engineering — runs IDENTICALLY.
let dryCall = 0;
const dryTx = (tag) => Buffer.from(sha256(Buffer.from('q100 dry ' + tag))).toString('hex');
const DRY_POOL = 10_000_000n;
const elConnect = DRY ? async () => {} : () => new Promise((res, rej) => {
  elSock = tls.connect(50002, 'chipnet.bch.ninja', { rejectUnauthorized: false, servername: 'chipnet.bch.ninja' }, () => {
    elSock.on('data', (d) => {
      elBuf += d.toString();
      let i;
      while ((i = elBuf.indexOf('\n')) >= 0) {
        const line = elBuf.slice(0, i); elBuf = elBuf.slice(i + 1);
        if (!line.trim()) continue;
        try { const j = JSON.parse(line); if (elPending.has(j.id)) { elPending.get(j.id)(j); elPending.delete(j.id); } } catch {}
      }
    });
    res();
  });
  elSock.on('error', (e) => rej(e));
  setTimeout(() => rej(new Error('electrum connect timeout')), 15000);
});
const elOnce = (method, ...params) => new Promise((res2, rej) => {
  const id = elId++; elPending.set(id, res2);
  elSock.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n');
  setTimeout(() => { if (elPending.has(id)) { elPending.delete(id); rej(new Error('electrum timeout: ' + method)); } }, 30000);
});
const el = async (method, ...params) => {
  try { return await elOnce(method, ...params); }
  catch (e) {
    if (String(e).includes('timeout')) { elSock.destroy(); await elConnect(); return await elOnce(method, ...params); }
    throw e;
  }
};
const elOk = async (method, ...params) => {
  if (DRY) {
    if (method === 'blockchain.scripthash.listunspent') {
      const tx = dryTx('utxo ' + (dryCall++));
      const plain = [{ tx_hash: tx, tx_pos: 0, value: Number(DRY_POOL) }];
      if (params[1] === 'include_tokens' && S.threadCategory) {
        return [...plain, { tx_hash: tx, tx_pos: 1, value: 20_000, token_data: { category: S.threadCategory, nft: { capability: 'minting', commitment: '' } } }];
      }
      return plain;
    }
    if (method === 'blockchain.transaction.get_merkle') return { block_height: 999, pos: 0, merkle: [] };
    if (method === 'server.version') return ['dry', '1.5'];
    throw new Error('DRY: unexpected electrum call ' + method);
  }
  const r = await el(method, ...params);
  if (r.error) throw new Error(`electrum ${method}: ${JSON.stringify(r.error).slice(0, 200)}`);
  return r.result;
};
const myUtxos = async () => {
  const un = await elOk('blockchain.scripthash.listunspent', SH(), 'include_tokens');
  return un.filter((u) => !u.token_data).map((u) => ({ txid: u.tx_hash, vout: u.tx_pos ?? u.vout, value: BigInt(u.value) })).sort((a, b) => Number(b.value - a.value));
};
const merkleFold = (txidHex, mk) => {
  let t = hexToBin(txidHex).reverse();
  let pos = mk.pos;
  for (const h of mk.merkle) {
    const hb = hexToBin(h).reverse();
    t = (pos & 1) ? hash256(Uint8Array.from([...hb, ...t])) : hash256(Uint8Array.from([...t, ...hb]));
    pos >>= 1;
  }
  return binToHex(t);
};
const broadcast = async (raw, label) => {
  const txid = Buffer.from(hash256(raw)).reverse().toString('hex');
  if (DRY) { log(`${label}: ${raw.length} B → ${txid} (dry)`); return { txid, bytes: raw.length }; }
  const r = await el('blockchain.transaction.broadcast', hex(raw));
  if (r.error && !String(r.error.message ?? r.error).includes('already')) throw new Error(`broadcast ${label} rejected: ${JSON.stringify(r.error).slice(0, 300)}`);
  log(`${label}: ${raw.length} B → ${txid}`);
  return { txid, bytes: raw.length };
};
const waitConfirmed = async (txidHex, label, maxMin = 45) => {
  if (DRY) { log(`${label}: CONFIRMED (dry, block 999)`); return 999; }
  log(`${label}: waiting for confirmation…`);
  const t0 = Date.now();
  for (;;) {
    const mk = await elOk('blockchain.transaction.get_merkle', txidHex).catch(() => null); // 1-arg form (the multi6 landmine)
    if (mk && mk.block_height > 0) {
      const hdr = await elOk('blockchain.block.header', mk.block_height);
      const rootHex = hdr.slice(72, 136);
      if (merkleFold(txidHex, mk) !== rootHex) throw new Error(`${label}: MERKLE MISMATCH`);
      log(`${label}: CONFIRMED at block ${mk.block_height} (merkle-verified)`);
      return mk.block_height;
    }
    if (Date.now() - t0 > maxMin * 60_000) throw new Error(`${label}: no confirmation in ${maxMin} min`);
    await new Promise((r) => setTimeout(r, 20000));
  }
};

// ---------------------------------------------------------------- wallet tx builder (all-P2PKH inputs)
const walletTx = (inputs, outputs, { feeRate = WALLET_FEE_RATE } = {}) => {
  const inSum = inputs.reduce((s, u) => s + u.value, 0n);
  const outSum = outputs.reduce((s, o) => s + o.valueSatoshis, 0n);
  if (inSum <= outSum + 546n) throw new Error(`walletTx: in ${inSum} ≤ out ${outSum}`);
  let change = inSum - outSum - 1000n;
  let txObj, raw, sourceOutputs;
  for (let pass = 0; pass < 4; pass++) {
    txObj = {
      version: 2, locktime: 0,
      inputs: inputs.map((u) => ({ outpointTransactionHash: hexToBin(u.txid), outpointIndex: u.vout, sequenceNumber: 0xffffffff, unlockingBytecode: new Uint8Array(0) })),
      outputs: [...outputs.map((o) => ({ ...o })), { lockingBytecode: P2PKH, valueSatoshis: change }],
    };
    sourceOutputs = inputs.map((u) => ({ lockingBytecode: P2PKH, valueSatoshis: u.value, ...(u.token ? { token: u.token } : {}) }));
    txObj.inputs.forEach((_, i) => { txObj.inputs[i].unlockingBytecode = signInput(txObj, i, sourceOutputs); });
    raw = encodeTransaction(txObj);
    const wantFee = BigInt(Math.max(Math.ceil(raw.length * feeRate), raw.length));
    const newChange = inSum - outSum - wantFee;
    if (newChange === change) break;
    if (newChange < 546n) throw new Error(`walletTx: change ${newChange} under dust (in ${inSum} out ${outSum}) — need more funding`);
    change = newChange;
  }
  const fee = inSum - outSum - change;
  return { raw, txObj, sourceOutputs, txid: Buffer.from(hash256(raw)).reverse().toString('hex'), changeVout: outputs.length, change, fee, bytes: raw.length };
};

// ---------------------------------------------------------------- pool state helpers
const note = (i) => ({ ...noteOf(noteLanes(`${NOTE_TAG} nk`, i), noteLanes(`${NOTE_TAG} r`, i)), index: i });
const stNote = (i) => { const n = S.notes[i]; return { index: n.index, nk: n.nk.map(BigInt), r: n.r.map(BigInt), nf: n.nf.map(BigInt), leaf: n.leaf.map(BigInt) }; };
const treeOf = (fi) => tree(S.notes.slice(0, BATCH * (fi + 1)).map((x) => x.leaf.map(BigInt)));
const tokin = (catInternal, commitment, capability = 'mutable') => ({ amount: 0n, category: Uint8Array.from(catInternal).reverse(), nft: { capability, commitment: Uint8Array.from(commitment) } });

// the Q100 R program: the vk from ANY official pair vector (statement-level, note-independent);
// the program bytes bake the categories via the gen opts (the t-8's pattern).
const PAIR_COUNTS = [[2, 2, 2], [2, 2, 2], [2, 2, 2], [2, 2, 2]];
// M1-N: QPQ = 1 (the ~5-KB per-query data busts the 10-KB unlocking cap at 2) over 4 txs (the 100-KB
// whole-tx gate) — the QRY inputs distributed exactly like grade-a100's counts; the pads per PAD_TABLE.
const planCounts = (vk) => {
  if (!(vk.m1n > 1)) return PAIR_COUNTS;
  const QPQ = 1, TXS = 4, groups = Math.ceil(vk.Q / QPQ);
  return Array.from({length: TXS}, (_, t) => Array.from({length: Math.floor(groups / TXS) + (t < groups % TXS ? 1 : 0)}, () => QPQ));
};
const padsOf = (vk) => (vk.m1n > 1 ? {padFin: true, padQry: true} : {});
const buildPlan = (v) => {
  const vk = vkxA(v);
  // wCategory: the head PINS the W input's token category (WCAT‖0x01) — without it the plan bakes the bench's
  // W_TEST_CATEGORY and every real-pool withdrawal dies at the head's UTXOTOKENCATEGORY check (the t-8's driver
  // passed wCategory: CAT_BYTES(); the pin makes R pool-specific BY DESIGN — gena100.mjs:62/331).
  const plan = { ...makePlanA(vk, planCounts(vk), { nc: 3, ctx: 'witness', w: true, pair: true, wCategory: CAT_BYTES() }), thread: { category: THR_BYTES() } };
  return { vk, plan };
};
const buildPool = () => {
  const v0 = readVector(VEC0);
  const { vk, plan } = buildPlan(v0);
  const pis0 = v0.public_values.flat().map(BigInt);
  const pg = programA(vk, pis0, plan, { padBlobs: true, ...padsOf(vk), nodeCategory: THR_BYTES(), pool: CAT_BYTES() });
  const pool = makePoolD({ CAT: CAT_BYTES(), R: pg.redeem, nIn: pg.inCount[pg.inCount.length - 1], wIdx: pg.wIdx, D: D_SATS, FEE: FEE_DEP, N: POOL_N });
  return { R: pg.redeem, pool, pg, vk, plan };
};
const poolOf = () => {
  const p = S.pool;
  return makePoolD({ CAT: CAT_BYTES(), R: hexToBin(p.R), nIn: p.nIn, wIdx: p.wIdx, D: BigInt(p.D), FEE: BigInt(p.FEE), N: p.N ? +p.N : 1 });
};
const dState = () => { const d = new DState(); const s = S.dState; if (s) { d.len = s.len; d.chain = Buffer.from(s.chain, 'hex'); d.count = s.count; d.F = s.F.map((x) => Buffer.from(x, 'hex')); d.pending = s.pending.map((x) => Buffer.from(x, 'hex')); d.leaves = s.leaves.map((x) => Buffer.from(x, 'hex')); } return d; };
const wState = () => { const w = new WState(); const s = S.wState; if (s) { w.keys = s.keys.map(BigInt); w.slots = s.slots.map((x) => Buffer.from(x, 'hex')); w.epoch = s.epoch; } return w; };
const putD = (d) => { S.dState = { len: d.len, chain: hex(d.chain), count: d.count, F: d.F.map(hex), pending: d.pending.map(hex), leaves: d.leaves.map(hex) }; };
const putW = (w) => { S.wState = { keys: w.keys.map(String), slots: w.slots.map(hex), epoch: w.epoch }; };
const pick = (utxos, need, exclude = new Set()) => {
  const out = []; let acc = 0n;
  for (const u of utxos) { const k = `${u.txid}:${u.vout}`; if (exclude.has(k)) continue; if (acc >= need) break; out.push(u); acc += u.value; }
  if (acc < need) throw new Error(`underfunded: have ${acc} < need ${need}`);
  return { out, acc };
};

// pool-internal tx VM gates (both modes, per input, before broadcast)
const libP = (tx, roles, pool) => {
  const a = runTx(tx, 'bchStd', { pool, roles }), b = runTx(tx, 'bchCons', { pool, roles });
  const per = a.ins.map((x, i) => `${roles[i] ?? i}:${x.accepted && b.ins[i].accepted ? 'ok' : 'REJ ' + (x.error ?? b.ins[i].error)}:${x.pct}%`);
  if (!(a.ok && b.ok)) throw new Error('libauth pool eval failed: ' + per.join(' | '));
  log(`  libauth pool tx: OK ${per.join(' ')} (max ${Math.max(...a.ins.map((x) => x.pct))}%)`);
};
// the R-side pair txs: both modes per input + the whole-tx verify + the BCHN-adjusted op budget
const libR = (tx, pg, wIdx, label) => {
  const std = evaluateTxA(tx, 'bchStd', { stopAtReject: false }), cons = evaluateTxA(tx, 'bchCons');
  const whole = verifyTxA(tx, 'bchStd');
  const per = std.map((r, j) => {
    const isW = j === wIdx;
    const op = Math.max(r.opCost ?? 0, cons[j].opCost ?? 0) + (isW ? 0 : pg.defineBytes);
    const budget = (41 + tx.transaction.inputs[j].unlockingBytecode.length) * 800;
    return { j, isW, ok: r.accepted && cons[j].accepted, op, budget, pct: +(100 * op / budget).toFixed(2) };
  });
  const ok = whole === true && per.every((x) => x.ok && x.op <= x.budget);
  if (!ok) throw new Error(`libauth R eval failed (${label}): ` + per.map((x) => `${x.j}${x.isW ? 'W' : ''}:${x.ok ? 'ok' : 'REJ ' + String(std[x.j].error).slice(0, 80)}:${x.pct}%`).join(' | '));
  log(`  libauth R ${label}: OK ${per.map((x) => `${x.j}${x.isW ? 'W' : ''}:${x.pct}%`).join(' ')} (max ${Math.max(...per.map((x) => x.pct))}%)`);
};

// ---------------------------------------------------------------- phases
const phaseSetup = async () => {
  await elConnect();
  if (S.poolCategory) { log(`setup already done (THREAD_CAT ${S.threadCategory} · POOL_CAT ${S.poolCategory})`); return; }
  await elOk('server.version', ['pqai100-chipnet', '1.5']);
  const utxos = await myUtxos();
  const have = utxos.reduce((s, u) => s + u.value, 0n);
  log(`ops wallet ${sec.address}: ${have} sats / ${utxos.length} UTXOs`);
  const need = THREAD_ANCHOR + POOL_ANCHOR + 20_000n;
  const { out } = pick(utxos, need);
  const t1 = walletTx(out, [{ lockingBytecode: P2PKH, valueSatoshis: THREAD_ANCHOR }]);
  mustVerify(t1.txObj, t1.sourceOutputs, 'thread anchor');
  const t2 = walletTx([{ txid: t1.txid, vout: t1.changeVout, value: t1.change }], [{ lockingBytecode: P2PKH, valueSatoshis: POOL_ANCHOR }]);
  mustVerify(t2.txObj, t2.sourceOutputs, 'pool anchor');
  await broadcast(t1.raw, 'thread anchor');
  await broadcast(t2.raw, 'pool anchor (chained)');
  S.threadCategory = t1.txid;
  S.poolCategory = t2.txid;
  S.anchors = { thread: { txid: t1.txid, vout: 0, value: String(THREAD_ANCHOR) }, pool: { txid: t2.txid, vout: 0, value: String(POOL_ANCHOR) } };
  log(`THREAD_CAT = ${S.threadCategory}`);
  log(`POOL_CAT   = ${S.poolCategory}`);
  saveState(S);
  log('next: genesis (anchors may be unconfirmed — the mint/genesis chain them, first-seen)');
};

const phaseGenesis = async () => {
  await elConnect();
  if (!S.poolCategory || !S.threadCategory) throw new Error('run setup first');
  if (S.dOutpoint?.txid) { log(`genesis already done (${S.dOutpoint.txid}) — verifying confirmation`); await waitConfirmed(S.dOutpoint.txid, 'genesis'); return; }
  const { R, pool, pg } = buildPool();
  log(`R ${R.length} B sha256 ${hex(sha256(R)).slice(0, 16)}… nIn ${pg.inCount[pg.inCount.length - 1]} wIdx ${pg.wIdx}`);
  log(`Dlocking ${hex(pool.Dlocking).slice(0, 24)}… Wlocking ${hex(pool.Wlocking).slice(0, 24)}… worker ${hex(pool.WORKER).slice(0, 20)}…`);

  // tx A (thread mint): spends threadAnchor:0 (the category outpoint) → the minting-NFT baton to us + change.
  const tA = { version: 2, locktime: 0, inputs: [{ outpointTransactionHash: hexToBin(S.anchors.thread.txid), outpointIndex: 0, sequenceNumber: 0xffffffff, unlockingBytecode: new Uint8Array(0) }], outputs: [
    { lockingBytecode: P2PKH, valueSatoshis: THREAD_BATON_VALUE, token: tokin(THR_BYTES(), new Uint8Array(0), 'minting') },
    { lockingBytecode: P2PKH, valueSatoshis: 0n },
  ] };
  const srcA = [{ lockingBytecode: P2PKH, valueSatoshis: THREAD_ANCHOR }];
  { tA.inputs[0].unlockingBytecode = signInput(tA, 0, srcA); const r = encodeTransaction(tA); tA.outputs[1].valueSatoshis = THREAD_ANCHOR - THREAD_BATON_VALUE - BigInt(Math.ceil(r.length * WALLET_FEE_RATE)); }
  tA.inputs[0].unlockingBytecode = signInput(tA, 0, srcA);
  mustVerify(tA, srcA, 'thread mint');
  const aT = await broadcast(encodeTransaction(tA), 'thread mint (baton)');
  S.threadMint = { txid: aT.txid, vout: 0, value: String(THREAD_BATON_VALUE) };

  // tx B (genesis): spends poolAnchor:0 (the category outpoint) → D + W, the two mutable NFTs, NO minting NFT.
  const gOuts = genesisOutputs(pool, { wValue: W_GENESIS });   // the FLOAT anchor (the ruling above): the covenant has no floor; the first flush funds the first withdrawal
  const g = { version: 2, locktime: 0, inputs: [{ outpointTransactionHash: hexToBin(S.anchors.pool.txid), outpointIndex: 0, sequenceNumber: 0xffffffff, unlockingBytecode: new Uint8Array(0) }], outputs: [...gOuts, { lockingBytecode: P2PKH, valueSatoshis: 0n }] };
  const srcG = [{ lockingBytecode: P2PKH, valueSatoshis: POOL_ANCHOR }];
  { g.inputs[0].unlockingBytecode = signInput(g, 0, srcG); const r = encodeTransaction(g); const floats = gOuts.reduce((s, o) => s + o.valueSatoshis, 0n); g.outputs[2].valueSatoshis = POOL_ANCHOR - floats - BigInt(Math.ceil(r.length * WALLET_FEE_RATE)); }
  g.inputs[0].unlockingBytecode = signInput(g, 0, srcG);
  mustVerify(g, srcG, 'genesis');
  const gT = await broadcast(encodeTransaction(g), 'genesis (D + W)');
  S.dOutpoint = { txid: gT.txid, vout: 0 }; S.dValue = String(gOuts[0].valueSatoshis);
  S.wOutpoint = { txid: gT.txid, vout: 1 }; S.wValue = String(gOuts[1].valueSatoshis);
  S.pool = { R: hex(R), nIn: pg.inCount[pg.inCount.length - 1], wIdx: pg.wIdx, D: String(D_SATS), FEE: String(FEE_DEP), N: POOL_N };
  S.notes = []; S.roots = []; S.epoch = 0; S.withdrawals = [];
  const d = new DState(); putD(d);
  const w = new WState(); putW(w);
  saveState(S);
  await waitConfirmed(gT.txid, 'genesis');
  log('genesis complete — D + W born. next: deposits');
};

const phaseDeposits = async () => {
  await elConnect();
  const pool = poolOf();
  const round = S.roots.length;
  let ftxInfo = (S.depositFunds ?? [])[round];
  let ftxId = null;
  if (ftxInfo) {
    const un = await myUtxos();
    const outs = un.filter((u) => u.txid === ftxInfo.txid && u.value === DEPOSIT_FUND);
    if (outs.length === BATCH) { log(`reusing deposit fund tx ${ftxInfo.txid} (${BATCH} outputs unspent)`); ftxId = ftxInfo.txid; }
  }
  if (!ftxId) {
    const utxos = await myUtxos();
    const need = BigInt(BATCH) * DEPOSIT_FUND + 30_000n;
    const { out } = pick(utxos, need);
    const ftx = walletTx(out, Array.from({ length: BATCH }, () => ({ lockingBytecode: P2PKH, valueSatoshis: DEPOSIT_FUND })));
    mustVerify(ftx.txObj, ftx.sourceOutputs, 'deposit fund tx');
    await broadcast(ftx.raw, `deposit fund tx (round ${round})`);
    ftxId = ftx.txid;
    S.depositFunds = [...(S.depositFunds ?? []).slice(0, round), { txid: ftx.txid }];
    saveState(S);
  }

  let d = dState();
  let dOp = { ...S.dOutpoint }, dValue = BigInt(S.dValue);
  const built = [];
  for (let j = 0; j < BATCH; j++) {
    // BUG FIX (found by the M1-N dry): S.notes is pushed only AFTER this loop — reading its length
    // here built every note of the round as note(0) (the row-10 rehearsal's 32 notes are all
    // IDENTICAL: same nk/r/leaf — the pool accepted them, every root matched, but the anonymity
    // set was degenerate, and an N=2 withdrawal of two such notes carries the SAME NF twice —
    // correctly rejected by the W's pairwise-distinctness). The per-deposit index = length + j.
    const i = S.notes.length + j;
    const n = note(i);
    const tx = depositTx(pool, { d, dUtxo: up(dOp.txid, dOp.vout, dValue), C: lanes5(n.leaf), fund: up(ftxId, j, DEPOSIT_FUND) });
    // input 1 (the fund input) is OUR P2PKH, not the P2SH32(OP_1) fixture; the change output is ours too.
    tx.sourceOutputs[1].lockingBytecode = P2PKH;
    tx.transaction.outputs[1].lockingBytecode = P2PKH;
    tx.transaction.inputs[1].unlockingBytecode = signInput(tx.transaction, 1, tx.sourceOutputs);
    libP(tx, ['D-deposit', null], pool);
    built.push({ tx, n });
    d = tx.d2;
    dOp = { txid: Buffer.from(txidOf(tx)).reverse().toString('hex'), vout: 0 };
    dValue = tx.transaction.outputs[0].valueSatoshis;
  }
  for (let j = 0; j < BATCH; j++) await broadcast(encodeTransaction(built[j].tx.transaction), `deposit ${S.notes.length + j}`);
  S.notes.push(...built.map(({ n }) => ({ index: n.index, nk: n.nk.map(String), r: n.r.map(String), nf: n.nf.map(String), leaf: n.leaf.map(String) })));
  S.dOutpoint = dOp; S.dValue = String(dValue);
  putD(d);
  saveState(S);
  await waitConfirmed(dOp.txid, `deposit chain tail (round ${round})`);
  log(`deposits round ${round}: ${BATCH} confirmed. next: flush`);
};

const phaseFlush = async () => {
  await elConnect();
  const pool = poolOf();
  const utxos = await myUtxos();
  const { out } = pick(utxos, 6n * BigInt(WORKER_VALUE) + 30_000n);
  const ftx = walletTx(out, Array.from({ length: 6 }, () => ({ lockingBytecode: pool.WORKER, valueSatoshis: BigInt(WORKER_VALUE) })));
  mustVerify(ftx.txObj, ftx.sourceOutputs, 'worker fund tx');
  await broadcast(ftx.raw, 'worker fund tx');

  const d = dState(), w = wState();
  if (d.pending.length !== BATCH) throw new Error(`flush needs ${BATCH} queued leaves, D has ${d.pending.length}`);
  const tx = flushTx(pool, {
    d, w,
    dUtxo: up(S.dOutpoint.txid, S.dOutpoint.vout, BigInt(S.dValue)),
    wUtxo: up(S.wOutpoint.txid, S.wOutpoint.vout, BigInt(S.wValue)),
    workers: [0, 1, 2, 3, 4, 5].map((i) => up(ftx.txid, i, BigInt(WORKER_VALUE))),
    keeperFee: KEEPER_FEE,
  });
  tx.transaction.outputs[2].lockingBytecode = P2PKH; // the keeper output is ours
  libP(tx, ['D-flush', null, 'worker', 'worker', 'worker', 'worker', 'worker', 'worker'], pool);
  const off = lanes5(treeRoot(tree(S.notes.map((x) => x.leaf.map(BigInt)))));
  if (!Buffer.from(tx.plan.rootBytes).equals(off)) throw new Error('flush root != offline tree root');
  log(`  flush root ${hex(tx.plan.rootBytes).slice(0, 24)}… == offline tree ✓ (slot ${tx.plan.slot})`);
  const t = await broadcast(encodeTransaction(tx.transaction), `flush ${S.epoch}`);
  const plan = tx.plan;
  S.dOutpoint = { txid: t.txid, vout: 0 }; S.dValue = String(tx.transaction.outputs[0].valueSatoshis);
  S.wOutpoint = { txid: t.txid, vout: 1 }; S.wValue = String(tx.transaction.outputs[1].valueSatoshis);
  putD(plan.d2); putW(plan.w2);
  S.roots.push(hex(plan.rootBytes)); S.epoch = plan.w2.epoch;
  saveState(S);
  await waitConfirmed(t.txid, `flush ${S.epoch - 1}`);
  log(`flush epoch ${S.epoch - 1} complete — roots in ring: ${S.roots.length}`);
};

const phaseWithdraw = async () => {
  if (PAYOUT_SATS <= 0n) throw new Error(`this tier cannot self-fund: D ${D_SATS} ≤ PHI ${PHI} (the payout would be negative — withdrawal refused)`);
  // M1-N: --notes i,j,… (N = 2 or 4) spends N notes in ONE proof pair; --note i keeps the deployed N=1 shape.
  // The pool's W covenant is N-BAKED at genesis — the leaf count must match it exactly.
  const fi = +(flags.get('root') ?? 0);
  const PN = S.pool.N ? +S.pool.N : 1;
  const leaves = flags.get('notes') ? flags.get('notes').split(',').map((x) => +x.trim()) : [+(flags.get('note') ?? 3)];
  const N = leaves.length;
  if (N !== PN) throw new Error(`the pool's W covenant is N=${PN} but this withdrawal carries ${N} note(s) — use ${PN > 1 ? `--notes with exactly ${PN} leaves` : '--note'}`);
  if (new Set(leaves).size !== N) throw new Error('duplicate note in the list');
  await elConnect();
  const pool = poolOf();
  for (const ni of leaves) if (ni >= S.notes.length) throw new Error(`note ${ni} not deposited (${S.notes.length} notes)`);
  if (fi >= S.roots.length) throw new Error(`root ${fi} not flushed (${S.roots.length} roots)`);

  // 1. prove the statement AS A PAIR (ds=0/ds=1): the N notes against root fi, CTX bound to our N payouts.
  //    The witness per note: nk[4] r[4] then the 30 siblings (level 0 first) x 5 lanes — N x 158 lanes of 16 hex (BE < p).
  const levels = treeOf(fi);
  const root = treeRoot(levels);
  const notes = leaves.map(stNote);
  // THE SELF-FUNDING WITHDRAWAL (the owner's order 2026-12-12): the withdrawer's fund tx fronts
  // tx0-2's fees, and tx3 RETURNS the PHI release as a CHANGE output — proven via the CTX (the CTX
  // binds outputs[1..] injectively, so the change is part of the proven statement). Net withdrawer
  // cost = the chain's miner fees ≈ PHI×N (sized): no operator subsidy anywhere. The change address =
  // whoever runs this (the ops wallet in the driver; the withdrawer's own in a client).
  const SF_EST = S.sfEst ?? ({ 1: { n3: 11, tx3: 52_000 }, 2: { n3: 12, tx3: 87_000 }, 4: { n3: 12, tx3: 88_000 } })[N];
  if (!SF_EST) throw new Error('self-funding estimate missing for N=' + N);
  const fee3target = BigInt(Math.ceil(SF_EST.tx3 * FEE_RATE));
  const CHANGE = PHI * BigInt(N) + BigInt(SF_EST.n3 - 1) * CARRIER_VALUE - fee3target;
  const payouts = Array.from({ length: N }, () => ({ lockingBytecode: P2PKH, valueSatoshis: PAYOUT_SATS }));
  payouts.push({ lockingBytecode: P2PKH, valueSatoshis: CHANGE });   // the proven change (index N)
  const ctx = ctxOf(payouts);
  const WLBL = N > 1 ? `${N} notes (${leaves.join(',')})` : `note${leaves[0]}`;   // the label for every broadcast/confirm line
  const hex16 = (x) => BigInt(x).toString(16).padStart(16, '0');
  const wit = notes.flatMap((n) => [...n.nk, ...n.r, ...treePath(levels, n.index).flat()]).map(hex16).join('');
  if (wit.length !== 16 * 158 * N) throw new Error(`witness lanes: ${wit.length / 16} (want ${158 * N})`);
  const vfile = `./pqai100-proof-n${N}-${leaves.join('_')}-root${fi}.json`;
  const caseName = N > 1 ? `m1n${N}@${notes.map((n) => n.index).join(',')}@0@${ctx.hex}@${wit}` : `m1q100@${notes[0].index}@0@${ctx.hex}@${wit}`;
  const t0 = Date.now();
  execFileSync('nice', [PROVER, 'pair', '--case', caseName, '--set', 'Q128', '--seed', String(4000 + leaves[0] * 10 + fi), '--out', vfile], { env: { ...process.env, RAYON_NUM_THREADS: '4' }, stdio: ['ignore', 'ignore', 'inherit'] });
  log(`proved ${N > 1 ? `notes ${leaves.join('+')} (m1n${N})` : `note ${leaves[0]}`} @ root ${fi} as a ds=0/ds=1 PAIR in ${((Date.now() - t0) / 1000).toFixed(1)}s`);
  const v = readVector(vfile);
  const pis = v.public_values.flat().map(BigInt);
  const want = [...root, ...notes.flatMap((n) => n.nf), ...ctx.lanes];
  if (!want.every((x, j) => x === pis[j])) throw new Error(`public values differ from (root, NF${N > 1 ? 's' : ''}, CTX)`);
  if (pis.length !== 9 + 5 * N) throw new Error(`pis lanes: ${pis.length} (want ${9 + 5 * N})`);
  log(`  public values (root, NF${N > 1 ? 's' : ''}, CTX) match ✓ pair proofs ${v.proofs.map((p) => Math.floor((p.proof_hex.length / 2))).join(' / ')} B`);

  // 2. build the 4-tx pair plan against the REAL W state
  const { vk, plan } = buildPlan(v);
  const vk0 = vkxA(readVector(VEC0));
  if (hex(vkHash(vk)) !== hex(vkHash(vk0))) throw new Error('the fresh vector\'s vk differs from the pool\'s (config drift)');
  const w = wState();
  const st = { keys: w.keys, slots: w.slots, histRoot: ringRoot(w.slots), epoch: w.epoch, value: BigInt(S.wValue), outpoint: hexToBin(S.wOutpoint.txid), index: S.wOutpoint.vout };
  const ws = N > 1
    ? wSpendN(pool, st, pis.slice(0, 5), Array.from({ length: N }, (_, i) => pis.slice(5 + 5 * i, 10 + 5 * i)))
    : wSpend100(pool, st, pis.slice(0, 5), pis.slice(5, 10));
  if (N === 1 && ws.present) throw new Error(`note ${leaves[0]} already withdrawn (key in the nullifier set)`);
  // (N > 1: wSpendN itself throws on any present key — the honest path withdraws absent keys only)
  const sp = spendPair(vk, plan, Buffer.from(v.proofs[0].proof_hex, 'hex'), Buffer.from(v.proofs[1].proof_hex, 'hex'), pis, [ws.out0, ...payouts], { w: ws.w, gen: { padBlobs: true, ...padsOf(vk), nodeCategory: THR_BYTES(), pool: CAT_BYTES() } });
  const pg = sp.pg;
  const [tx0, tx1, tx2, tx3] = sp.txs;
  log(`  plan: ${sp.txs.map((t) => `${t.transaction.inputs.length}in/${t.transaction.outputs.length}out`).join(' · ')} — ${sp.txs.map((t) => t.txBytes).join(' + ')} B`);
  log(`  W slot ${ws.slot} (root ${fi}) — nfRoot' ${hex(Uint8Array.from(ws.out0.token.nft.commitment).subarray(0, 8))}…`);

  // 3. fee-engineer the carrier values (each tx's fee ≥ its size × FEE_RATE). The measured plan shape:
  //    tx0 = n0 inputs (in0 = the baton, the rest funded) / n0 outs ([baton, NFT_1A, NFT_2B, n0−3 carriers]);
  //    tx1 = in0 = NFT_1A + (n0−3) chained carriers from tx0 + (n1−1−(n0−3)) fresh funded;
  //    tx2 = in0 = NFT_2B + (n2−2) funded middles + in_last = the baton (from tx0:0) / [baton, NFT_3B, n2−1 carriers];
  //    tx3 = in0 = NFT_3B + (n3−2) chained carriers from tx2 + the W at wIdx.
  //    Fees: tx0's rides the baton input; tx1's rides its 2 fresh carriers; tx2's its middles;
  //    tx3's falls out of the W's D − PHI delta (verified below).
  const feeOf = (t) => BigInt(Math.ceil(t.txBytes * FEE_RATE));
  const n0 = tx0.transaction.inputs.length, n1 = tx1.transaction.inputs.length;
  const n2 = tx2.transaction.inputs.length, n3 = tx3.transaction.inputs.length;
  const chained1 = Math.min(n1 - 1, n0 - 3), fresh1 = (n1 - 1) - chained1;
  if (n0 - 1 + fresh1 + (n2 - 2) < 1) throw new Error('plan shape');
  const fee0 = feeOf(tx0), fee1 = feeOf(tx1), fee2 = feeOf(tx2);
  const batonIn0 = BigInt(n0) * CARRIER_VALUE + fee0 - BigInt(n0 - 1) * CARRIER_VALUE; // in0 = outSum + fee0 − the other 7×5,000
  tx0.sourceOutputs[0].valueSatoshis = batonIn0;
  const perFresh1 = fresh1 > 0 ? fee1 / BigInt(fresh1) + 1n : 0n;
  const perMid2 = fee2 / BigInt(n2 - 2) + 1n;
  for (let j = 1; j < n0; j++) tx0.sourceOutputs[j].valueSatoshis = CARRIER_VALUE;
  for (let j = chained1 + 1; j < n1; j++) tx1.sourceOutputs[j].valueSatoshis = CARRIER_VALUE + perFresh1;
  for (let j = 1; j < n2 - 1; j++) tx2.sourceOutputs[j].valueSatoshis = CARRIER_VALUE + perMid2;
  // tx3's fee (self-funding): inSum − outSum = (n3−1)×5,000 + PHI×N − CHANGE = the fee3target by
  // construction; the pads jitter the size ±~700 B so the ratio lands 1.0..1.1 sat/B — assert the floor.
  const fee3 = BigInt(n3 - 1) * CARRIER_VALUE + PHI * BigInt(N) - CHANGE;
  if (fee3 < BigInt(tx3.txBytes)) throw new Error(`tx3 fee ${fee3} < size ${tx3.txBytes} (self-funding assert)`);
  S.sfEst = { n3, tx3: tx3.txBytes };   // the measured estimate for the NEXT withdrawal's change sizing
  log(`  fees: tx0 ${fee0} (baton in0 ${batonIn0}) · tx1 ${fee1} (${fresh1} fresh × ${CARRIER_VALUE + perFresh1}) · tx2 ${fee2} (${n2 - 2} × ${CARRIER_VALUE + perMid2}) · tx3 ${fee3} = ${(Number(fee3) / tx3.txBytes).toFixed(3)} sat/B · change ${CHANGE} returned`);

  // 3b. THE PRE-BROADCAST GATE (the dry-run discipline): all four txs on both VMs with the built
  //     sources (placeholder outpoints — the VM never reads them; the sources' shapes and the
  //     fee-engineered values are what the scripts check). Nothing is broadcast before this passes.
  libR(tx0, pg, -1, 'tx0 pre-pass');
  libR(tx1, pg, -1, 'tx1 pre-pass');
  libR(tx2, pg, -1, 'tx2 pre-pass');
  libR(tx3, pg, pg.wIdx, 'tx3 pre-pass (W)');

  // 4. fund the carriers in ONE wallet tx: tx0's baton (in 0, the minting NFT, re-held at the passthrough
  //    output) + tx0's plain carriers + tx1's fresh carriers + tx2's middle carriers.
  const funds = [
    { lockingBytecode: pg.redeem, valueSatoshis: batonIn0, token: tokin(THR_BYTES(), new Uint8Array(0), 'minting') },
    ...Array.from({ length: n0 - 1 }, () => ({ lockingBytecode: pg.redeem, valueSatoshis: CARRIER_VALUE })),
    ...Array.from({ length: fresh1 }, () => ({ lockingBytecode: pg.redeem, valueSatoshis: CARRIER_VALUE + perFresh1 })),
    ...Array.from({ length: n2 - 2 }, () => ({ lockingBytecode: pg.redeem, valueSatoshis: CARRIER_VALUE + perMid2 })),
  ];
  const un = await elOk('blockchain.scripthash.listunspent', SH(), 'include_tokens');
  const batonU = un.find((u) => u.token_data?.nft?.capability === 'minting' && u.token_data.category === S.threadCategory);
  if (!batonU) throw new Error('thread baton not found at the ops wallet');
  const batonIn = { txid: batonU.tx_hash, vout: batonU.tx_pos ?? batonU.vout, value: BigInt(batonU.value), token: tokin(THR_BYTES(), new Uint8Array(0), 'minting') };
  const need = funds.reduce((s, o) => s + o.valueSatoshis, 0n) + THREAD_BATON_VALUE + 30_000n;
  const { out } = pick(await myUtxos(), need, new Set([`${batonIn.txid}:${batonIn.vout}`]));
  const ftx = walletTx([batonIn, ...out], [...funds, { lockingBytecode: P2PKH, valueSatoshis: THREAD_BATON_VALUE, token: batonIn.token }]);
  mustVerify(ftx.txObj, ftx.sourceOutputs, 'withdrawal fund tx');
  await broadcast(ftx.raw, `withdrawal fund tx (${WLBL}@root${fi})`);
  S.threadMint = { txid: ftx.txid, vout: funds.length, value: String(THREAD_BATON_VALUE) }; // the passthrough output
  saveState(S);

  // 5. wire the outpoints + VM-eval all four + broadcast the 4-tx chain (first-seen, chained unconfirmed).
  const ops = funds.map((_, j) => ({ txid: ftx.txid, vout: j }));
  const setOp = (inp, op) => { inp.outpointTransactionHash = hexToBin(op.txid); inp.outpointIndex = op.vout; };
  // tx0: all funded (in 0 = the baton output at ftx:0)
  tx0.transaction.inputs.forEach((inp, j) => setOp(inp, ops[j]));
  // tx1: in0 = tx0's NFT_1A (out 1); in1..chained1 = tx0's carrier outputs (outs 3..); the rest = the funded fresh
  // tx2: in0 = tx0's NFT_2B (out 2); in1..n2-2 = the funded middles; in_last = tx0's baton (out 0)
  // tx3: in0 = tx2's NFT_3B (out 1); in1.. = tx2's carrier outputs (outs 2..); the W at wIdx
  // (the outpoints of the CHAINED inputs are finalized after each parent's broadcast — the txid is in the tx)
  const wIdx = pg.wIdx;
  for (let j = 1; j <= chained1; j++) setOp(tx1.transaction.inputs[j], { txid: 'PENDING', vout: 3 + (j - 1) });
  for (let j = chained1 + 1; j < n1; j++) setOp(tx1.transaction.inputs[j], ops[n0 + (j - chained1 - 1)]);
  for (let j = 1; j < n2 - 1; j++) setOp(tx2.transaction.inputs[j], ops[n0 + fresh1 + (j - 1)]);
  setOp(tx3.transaction.inputs[pg.wIdx], { txid: S.wOutpoint.txid, vout: S.wOutpoint.vout });

  // VM-eval tx0 (its sources are all funded — final); finalize each child's chained sources from its parent's
  // ACTUAL outputs (the values + token commitments), then evaluate, then broadcast in order.
  libR(tx0, pg, -1, 'tx0 (A-opener)');
  const raw0 = encodeTransaction(tx0.transaction);
  const id0 = Buffer.from(hash256(raw0)).reverse().toString('hex');
  // tx1: in0 = tx0:1 (NFT_1A); in1..chained1 = tx0:3..
  for (let j = 0; j <= chained1; j++) {
    const vout = j === 0 ? 1 : 3 + (j - 1);
    tx1.sourceOutputs[j] = { ...tx0.transaction.outputs[vout] };
    setOp(tx1.transaction.inputs[j], { txid: id0, vout });
  }
  libR(tx1, pg, -1, 'tx1 (A-tail)');
  const raw1 = encodeTransaction(tx1.transaction);
  const id1 = Buffer.from(hash256(raw1)).reverse().toString('hex');
  // tx2: in0 = tx0:2 (NFT_2B); in_last = tx0:0 (the baton)
  tx2.sourceOutputs[0] = { ...tx0.transaction.outputs[2] };
  tx2.sourceOutputs[n2 - 1] = { ...tx0.transaction.outputs[0] };
  setOp(tx2.transaction.inputs[0], { txid: id0, vout: 2 });
  setOp(tx2.transaction.inputs[n2 - 1], { txid: id0, vout: 0 });
  libR(tx2, pg, -1, 'tx2 (B-opener)');
  const raw2 = encodeTransaction(tx2.transaction);
  const id2 = Buffer.from(hash256(raw2)).reverse().toString('hex');
  // tx3: in0 = tx2:1 (NFT_3B); in1.. = tx2:2.. (the carriers)
  for (let j = 0; j < n3 - 1; j++) {
    const vout = j === 0 ? 1 : 2 + (j - 1);
    tx3.sourceOutputs[j] = { ...tx2.transaction.outputs[vout] };
    setOp(tx3.transaction.inputs[j], { txid: id2, vout });
  }
  libR(tx3, pg, wIdx, 'tx3 (B-tail + W)');

  await broadcast(raw0, `withdrawal ${WLBL}@root${fi} tx0 (A-opener)`);
  await broadcast(raw1, `withdrawal ${WLBL}@root${fi} tx1 (A-tail)`);
  await broadcast(raw2, `withdrawal ${WLBL}@root${fi} tx2 (B-opener)`);
  const raw3 = encodeTransaction(tx3.transaction);
  const id3 = Buffer.from(hash256(raw3)).reverse().toString('hex');
  await broadcast(raw3, `withdrawal ${WLBL}@root${fi} tx3 (B-tail + W)`);
  await waitConfirmed(id3, `withdrawal ${WLBL}@root${fi}`);
  const height = (await elOk('blockchain.transaction.get_merkle', id3)).block_height;
  // confirmations for the whole chain
  for (const [id, lbl] of [[id0, 'tx0'], [id1, 'tx1'], [id2, 'tx2']]) await waitConfirmed(id, `withdrawal ${lbl}`).catch(() => log(`  ${lbl}: confirmation check skipped (parent of a confirmed child)`));
  for (const K of (ws.Ks ?? [ws.K])) S.wState.keys.push(String(K));
  S.wValue = String(ws.out0.valueSatoshis);
  S.wOutpoint = { txid: id3, vout: 0 };
  S.withdrawals.push({ note: leaves[0], notes: N > 1 ? leaves : undefined, n: N, root: fi, tx: [id0, id1, id2, id3], payout: String(PAYOUT_SATS * BigInt(N)), slot: ws.slot, block: height, bytes: [raw0.length, raw1.length, raw2.length, raw3.length] });
  saveState(S);
  log(`PAIR WITHDRAWAL ${N > 1 ? `${N} notes (${leaves.join(',')})` : `note${leaves[0]}`}@root${fi} CONFIRMED at block ${height} — ${N} payout${N > 1 ? 's' : ''} of ${PAYOUT_SATS} sats each publicly at ${sec.address}`);
  log(`  the receipt chain: NFT_1A ${hex(Uint8Array.from(tx0.transaction.outputs[1].token.nft.commitment).subarray(0, 10))}… → NFT_2B → NFT_3B — both proofs verified on chain`);
};

// the vk fingerprint (ic/selector-level): the vk is statement-config-derived; compare the full JSON
const vkHash = (vk) => Buffer.from(createHash('sha256').update(JSON.stringify(vk, (k, x) => (typeof x === 'bigint' ? String(x) : x))).digest());

// ---------------------------------------------------------------- dispatch
log(`PQAI Q100 chipnet rehearsal — phase: ${PHASE}`);
switch (PHASE) {
  case 'setup': await phaseSetup(); break;
  case 'genesis': await phaseGenesis(); break;
  case 'deposits': await phaseDeposits(); break;
  case 'flush': await phaseFlush(); break;
  case 'withdraw': await phaseWithdraw(); break;
  case 'status': console.log(J(S, null, 1)); break;
  default: throw new Error(`unknown phase ${PHASE} (setup | genesis | deposits | flush | withdraw | status)`);
}
process.exit(0);
