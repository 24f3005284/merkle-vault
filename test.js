import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  hashLeaf,
  computeRoot,
  computeAuditPath,
  verifyInclusion,
  attestNonce,
} from './merkle.js';

// 1. Empty log root == SHA-256("")
const emptyRoot = computeRoot([]).toString('hex');
assert.equal(
  emptyRoot,
  'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
);

// 2. Single leaf
const leaves1 = [hashLeaf('hello')];
assert.equal(computeRoot(leaves1).toString('hex'), leaves1[0].toString('hex'));
assert.deepEqual(computeAuditPath(leaves1, 0), []);
assert.equal(
  verifyInclusion(leaves1[0].toString('hex'), 0, 1, [], leaves1[0].toString('hex')),
  true
);

// 3. Multi-leaf trees (sizes 2..17) - verify every leaf's inclusion proof
for (let size = 2; size <= 17; size++) {
  const leaves = Array.from({ length: size }, (_, i) =>
    hashLeaf(`entry-${i}-${crypto.randomUUID()}`)
  );
  const rootHex = computeRoot(leaves).toString('hex');
  for (let i = 0; i < size; i++) {
    const pathHex = computeAuditPath(leaves, i).map((b) => b.toString('hex'));
    const ok = verifyInclusion(
      leaves[i].toString('hex'),
      i,
      size,
      pathHex,
      rootHex
    );
    assert.equal(ok, true, `Failed inclusion proof for size=${size}, index=${i}`);
  }
}

// 4. Attest HMAC-SHA256
const key = '847a04f3ce056851102d963095a8a6d2a2965ea7314f98739f9307d3299f4c18';
const expected = crypto.createHmac('sha256', key).update('test-nonce').digest('hex');
assert.equal(attestNonce(key, 'test-nonce'), expected);

console.log('All RFC 6962 Merkle Vault tests passed!');
