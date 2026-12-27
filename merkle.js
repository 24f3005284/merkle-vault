import crypto from 'node:crypto';

const EMPTY_ROOT = crypto.createHash('sha256').update('').digest();

/**
 * Largest power of two strictly less than n (for n > 1).
 * @param {number} n
 * @returns {number}
 */
function largestPowerOfTwoBelow(n) {
  let k = 1;
  while (k * 2 < n) {
    k *= 2;
  }
  return k;
}

/**
 * RFC 6962 §2.1 leaf hash: SHA-256(0x00 || utf8(data))
 * @param {string} data
 * @returns {Buffer}
 */
export function hashLeaf(data) {
  return crypto
    .createHash('sha256')
    .update(Buffer.from([0x00]))
    .update(Buffer.from(data, 'utf8'))
    .digest();
}

/**
 * RFC 6962 §2.1 interior node hash: SHA-256(0x01 || left || right)
 * @param {Buffer} left
 * @param {Buffer} right
 * @returns {Buffer}
 */
export function hashNode(left, right) {
  return crypto
    .createHash('sha256')
    .update(Buffer.from([0x01]))
    .update(left)
    .update(right)
    .digest();
}

/**
 * Compute Merkle Tree Hash (MTH) over a slice of leaf buffers.
 * @param {Buffer[]} leaves
 * @param {number} start
 * @param {number} end
 * @returns {Buffer}
 */
export function computeRoot(leaves, start = 0, end = leaves.length) {
  const n = end - start;
  if (n === 0) return EMPTY_ROOT;
  if (n === 1) return leaves[start];
  const k = largestPowerOfTwoBelow(n);
  const left = computeRoot(leaves, start, start + k);
  const right = computeRoot(leaves, start + k, end);
  return hashNode(left, right);
}

/**
 * Compute RFC 6962 §2.1.1 inclusion (audit) path for leaf at `index`.
 * @param {Buffer[]} leaves
 * @param {number} index
 * @param {number} start
 * @param {number} end
 * @returns {Buffer[]}
 */
export function computeAuditPath(leaves, index, start = 0, end = leaves.length) {
  const n = end - start;
  if (n <= 1) return [];
  const k = largestPowerOfTwoBelow(n);
  if (index < k) {
    const subPath = computeAuditPath(leaves, index, start, start + k);
    const sibling = computeRoot(leaves, start + k, end);
    return [...subPath, sibling];
  } else {
    const subPath = computeAuditPath(leaves, index - k, start + k, end);
    const sibling = computeRoot(leaves, start, start + k);
    return [...subPath, sibling];
  }
}

/**
 * Verify an RFC 6962 inclusion proof.
 * @param {string} leafHex
 * @param {number} index
 * @param {number} size
 * @param {string[]} auditPathHex
 * @param {string} rootHex
 * @returns {boolean}
 */
export function verifyInclusion(leafHex, index, size, auditPathHex, rootHex) {
  if (index < 0 || index >= size) return false;
  if (size === 1) return auditPathHex.length === 0 && leafHex === rootHex;

  let fn = index;
  let sn = size - 1;
  let r = Buffer.from(leafHex, 'hex');

  for (const pHex of auditPathHex) {
    const p = Buffer.from(pHex, 'hex');
    if (sn === 0) return false;
    if (fn % 2 === 1 || fn === sn) {
      r = hashNode(p, r);
      while (fn !== 0 && fn % 2 === 0) {
        fn >>= 1;
        sn >>= 1;
      }
    } else {
      r = hashNode(r, p);
    }
    fn >>= 1;
    sn >>= 1;
  }

  return sn === 0 && r.toString('hex') === rootHex;
}

/**
 * Compute HMAC-SHA256(key, nonce) as lowercase hex.
 * @param {string} key
 * @param {string} nonce
 * @returns {string}
 */
export function attestNonce(key, nonce) {
  return crypto.createHmac('sha256', key).update(nonce, 'utf8').digest('hex');
}
