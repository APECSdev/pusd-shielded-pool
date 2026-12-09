// probe-outtokcat.mjs (P2SH spend form) — OP_OUTTOKCAT on output 0 across the token shapes
import {createVirtualMachineBch2026, hash256, encodeDataPush} from '@bitauth/libauth';
const vm = createVirtualMachineBch2026(false);
const cat = Uint8Array.from(Buffer.from('1111111111111111111111111111111111111111111111111111111111111111', 'hex'));
const catMutable = Uint8Array.from(Buffer.concat([Buffer.from(cat).reverse(), Buffer.from([0x01])]));
const script = Uint8Array.from([0x00, 0xd1, ...encodeDataPush(catMutable), 0x88, 0x51]);
const locking = Uint8Array.from([0xaa, 0x20, ...hash256(script), 0x87]);
const unlocking = Uint8Array.from([...encodeDataPush(script)]);
const src = {lockingBytecode: locking, valueSatoshis: 1000n};
const mk = (amount, nft) => ({lockingBytecode: Uint8Array.from([0x51]), valueSatoshis: 1000n,
    ...(amount !== null || nft ? {token: {category: cat, amount, ...(nft ? {nft: {capability: 'mutable', commitment: new Uint8Array(64)}} : {})}} : {})});
for (const [name, out] of [['amount=1000 + NFT', mk(1000n, true)], ['amount=0 + NFT', mk(0n, true)], ['bare FT', mk(125n, false)], ['tokenless', mk(null, false)]]) {
    const ctx = {sourceOutputs: [src],
        transaction: {version: 2, locktime: 0,
            inputs: [{outpointIndex: 0, outpointTransactionHash: new Uint8Array(32), sequenceNumber: 0, unlockingBytecode: unlocking}],
            outputs: [out]}};
    const st = vm.evaluate({inputIndex: 0, sourceOutputs: ctx.sourceOutputs, transaction: ctx.transaction});
    console.log(name, '->', st.error ?? 'ACCEPTED', '| stack:', st.stack.map((b) => Buffer.from(b).toString('hex').slice(0, 16)).join(','));
}
