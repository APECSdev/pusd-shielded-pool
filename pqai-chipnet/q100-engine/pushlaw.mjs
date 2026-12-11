// the op-cost law probe (v2): (a) data-push cost vs size; (b) INPUTBYTECODE cost vs target size.
import {VMS} from '../../pq-stark-batch/onchain/vm.mjs';
const vm = VMS.r100Cons;
const dataPush = (n) => {
  const b = Buffer.alloc(n, 0x5a);
  if (n < 76) return [n + 1, ...b];
  if (n <= 255) return [0x4c, n, ...b];
  if (n <= 65535) return [0x4d, n & 0xff, n >> 8, ...b];
  return [0x4e, ...[0, 1, 2, 3].map((i) => (n >> (8 * i)) & 0xff), ...b];
};
const tx1 = (unl0, lock0 = Uint8Array.from([0x51]), unl1) => ({
  inputIndex: 0,
  sourceOutputs: [{lockingBytecode: lock0, valueSatoshis: 1000n}, ...(unl1 ? [{lockingBytecode: Uint8Array.from([0x51]), valueSatoshis: 1000n}] : [])],
  transaction: {version: 2, locktime: 0, inputs: [{outpointTransactionHash: new Uint8Array(32).fill(0x70), outpointIndex: 0, sequenceNumber: 0, unlockingBytecode: unl0}, ...(unl1 ? [{outpointTransactionHash: new Uint8Array(32).fill(0x71), outpointIndex: 1, sequenceNumber: 0, unlockingBytecode: unl1}] : [])], outputs: [{lockingBytecode: Uint8Array.from([0x51]), valueSatoshis: 900n}]},
});
console.log('--- (a) unlocking data pushes: unl = [OP_1, push(N), OP_1], locking = DROP DROP DROP OP_1');
for (const n of [100, 1000, 4096, 5000, 8000]) {
  const unl = Uint8Array.from([0x51, ...dataPush(n), 0x51]);
  const lock = Uint8Array.from([0x75, 0x75, 0x75, 0x51]);
  const r = vm.evaluate(tx1(unl, lock));
  console.log(`push ${n} B: unl=${unl.length} op=${r.metrics.operationCost} instr=${r.metrics.evaluatedInstructionCount} err=${r.error ?? 'ok'} budget=${(41 + unl.length) * 800}`);
}
console.log('--- (b) INPUTBYTECODE of input 1 (size N): locking0 = OP_1 INPUTBYTECODE DROP OP_1');
for (const n of [100, 1000, 4096, 5000, 8000]) {
  const unl0 = Uint8Array.from([0x51, ...dataPush(3), 0x51]); // minimal pushes
  const lock0 = Uint8Array.from([0x51, 0xca, 0x75, 0x51, 0x75, 0x75, 0x75, 0x51]); // OP_1(1) INPUTBYTECODE DROP OP_1 then clear the 3 pushed
  const unl1 = Uint8Array.from(dataPush(n));
  const r = vm.evaluate(tx1(unl0, lock0, unl1));
  console.log(`INPUTBYTECODE ${n} B: op=${r.metrics.operationCost} err=${r.error ?? 'ok'}`);
}
