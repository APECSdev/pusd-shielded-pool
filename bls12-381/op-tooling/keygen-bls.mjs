// keygen-bls.mjs — a FRESH OS-CSPRNG chipnet wallet key for the BLS dress rehearsal.
// Writes the secrets JSON the op tools consume: {address, privateKeyHex, publicKeyHex}.
//   node keygen-bls.mjs /root/bls-test/bls-wallet.json
import { randomBytes } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { binToHex, cashAddressToLockingBytecode, encodeCashAddress, hash160, hexToBin, instantiateSecp256k1 } from '@bitauth/libauth';

const OUT = process.argv[2] ?? '/root/bls-test/bls-wallet.json';
const secp = await instantiateSecp256k1();
const privateKey = new Uint8Array(randomBytes(32));
const publicKey = secp.derivePublicKeyCompressed(privateKey);
if (typeof publicKey === 'string') throw new Error('pubkey derivation failed: ' + publicKey);
const h160 = await hash160(publicKey);
const NETWORK = process.argv.includes('--network') ? process.argv[process.argv.indexOf('--network') + 1] : 'chipnet';
const PREFIX = NETWORK === 'mainnet' ? 'bitcoincash' : 'bchtest';
const enc = encodeCashAddress({ prefix: PREFIX, type: 'p2pkh', payload: h160 });
const address = typeof enc === 'string' ? enc : enc?.address;
if (typeof address !== 'string' || !address.startsWith(PREFIX + ':')) throw new Error('cashaddr encoding failed: ' + JSON.stringify(enc));
const locking = cashAddressToLockingBytecode(address);
if (typeof locking === 'string' || !locking?.bytecode) throw new Error('cashaddr locking failed');
writeFileSync(OUT, JSON.stringify({ address, privateKeyHex: binToHex(privateKey), publicKeyHex: binToHex(publicKey) }, null, 2) + '\n', { mode: 0o600 });
console.log('address:', address);
console.log('wrote', OUT, '(mode 600)');
