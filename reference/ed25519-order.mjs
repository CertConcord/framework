import { types } from 'node:util';

// The eight Ed25519 points of small order have five values of y. An encoded point holds y and, in the
// top bit, the sign of x. The sign does not matter here, and a y that is not reduced names the same
// point.
const fieldPrime = 2n ** 255n - 19n,
  orderEightY = 0x7a03ac9277fdc74ec6cc392cfa53202a0f67100d760b3cba4fd84d3d706a17c7n,
  smallOrderY = new Set([0n, 1n, fieldPrime - 1n, orderEightY, fieldPrime - orderEightY]);

/** Whether 32 bytes encode an Ed25519 point of small order, in any encoding of it. */
export function isSmallOrder(encoding) {
  const number = BigInt('0x' + (Buffer.from(encoding).reverse().toString('hex') || '0'));
  return smallOrderY.has((number & (2n ** 255n - 1n)) % fieldPrime);
}
/** Whether `key` is an Ed25519 public key of small order. */
export const isSmallOrderKey = (key) =>
  key?.asymmetricKeyType === 'ed25519' &&
  isSmallOrder(key.export({ type: 'spki', format: 'der' }).subarray(-32));
// Every form of a signature that `verify` of node:crypto takes. Some Node.js versions throw for a string,
// others read it as UTF-8.
function bytesOf(value) {
  if (typeof value === 'string') return Buffer.from(value);
  if (ArrayBuffer.isView(value))
    return Buffer.from(value.buffer, value.byteOffset, value.byteLength);
  return types.isAnyArrayBuffer(value) ? Buffer.from(value) : Buffer.alloc(0);
}
/**
 * Whether the public key or the point R of an Ed25519 signature has small order. Such a signature
 * does not count as verified: anyone can make one for such a key, and Node.js versions differ in
 * whether they accept it. False for a key of another type.
 */
export function hasSmallOrderPoint(key, signature) {
  if (key?.asymmetricKeyType !== 'ed25519') return false;
  const point = bytesOf(signature).subarray(0, 32);
  return isSmallOrderKey(key) || (point.length === 32 && isSmallOrder(point));
}
