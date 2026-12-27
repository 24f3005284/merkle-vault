import http from 'node:http';
import {
  hashLeaf,
  computeRoot,
  computeAuditPath,
  attestNonce,
} from './merkle.js';

const ATTEST_KEY =
  process.env.ATTEST_KEY ||
  '847a04f3ce056851102d963095a8a6d2a2965ea7314f98739f9307d3299f4c18';

const PORT = Number(process.env.PORT || 3000);

/** @type {Map<string, Buffer[]>} */
const logs = new Map();

function sendJson(res, status, body) {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    'Content-Type': 'application/json',
    'Content-Length': Buffer.byteLength(payload),
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type',
  });
  res.end(payload);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let raw = '';
    req.on('data', (chunk) => {
      raw += chunk;
      if (raw.length > 1024 * 1024) {
        reject(new Error('Payload too large'));
      }
    });
    req.on('end', () => {
      try {
        resolve(raw ? JSON.parse(raw) : {});
      } catch {
        reject(new Error('Invalid JSON'));
      }
    });
    req.on('error', reject);
  });
}

const server = http.createServer(async (req, res) => {
  if (req.method === 'OPTIONS') {
    res.writeHead(204, {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type',
    });
    return res.end();
  }

  const url = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
  const path = url.pathname;

  try {
    if (req.method === 'POST' && path === '/reset') {
      const body = await readJsonBody(req);
      const runId = body.run_id;
      if (typeof runId !== 'string' || !runId) {
        return sendJson(res, 400, { error: 'Missing or invalid run_id' });
      }
      logs.set(runId, []);
      return sendJson(res, 200, { ok: true });
    }

    if (req.method === 'POST' && path === '/append') {
      const body = await readJsonBody(req);
      const { run_id: runId, data } = body;
      if (typeof runId !== 'string' || !runId) {
        return sendJson(res, 400, { error: 'Missing or invalid run_id' });
      }
      if (typeof data !== 'string') {
        return sendJson(res, 400, { error: 'Missing or invalid data' });
      }
      let leaves = logs.get(runId);
      if (!leaves) {
        leaves = [];
        logs.set(runId, leaves);
      }
      const index = leaves.length;
      const leafBuf = hashLeaf(data);
      leaves.push(leafBuf);
      const rootBuf = computeRoot(leaves);
      return sendJson(res, 200, {
        index,
        leaf_hash: leafBuf.toString('hex'),
        root: rootBuf.toString('hex'),
      });
    }

    if (req.method === 'GET' && path === '/proof') {
      const runId = url.searchParams.get('run_id');
      const indexStr = url.searchParams.get('index');
      if (!runId) {
        return sendJson(res, 400, { error: 'Missing run_id' });
      }
      const leaves = logs.get(runId);
      if (!leaves) {
        return sendJson(res, 404, { error: 'Unknown run_id' });
      }
      if (indexStr === null || !/^\d+$/.test(indexStr)) {
        return sendJson(res, 400, { error: 'Invalid index' });
      }
      const index = Number(indexStr);
      if (index < 0 || index >= leaves.length) {
        return sendJson(res, 400, { error: 'Index out of range' });
      }
      const leafHash = leaves[index].toString('hex');
      const root = computeRoot(leaves).toString('hex');
      const auditPath = computeAuditPath(leaves, index).map((b) =>
        b.toString('hex')
      );
      return sendJson(res, 200, {
        leaf_hash: leafHash,
        root,
        audit_path: auditPath,
      });
    }

    if (req.method === 'GET' && path === '/attest') {
      const nonce = url.searchParams.get('nonce');
      if (nonce === null) {
        return sendJson(res, 400, { error: 'Missing nonce' });
      }
      return sendJson(res, 200, {
        proof: attestNonce(ATTEST_KEY, nonce),
      });
    }

    return sendJson(res, 404, { error: 'Not found' });
  } catch (err) {
    return sendJson(res, 400, { error: err.message || 'Bad request' });
  }
});

server.listen(PORT, () => {
  console.log(`Merkle Vault listening on http://localhost:${PORT}`);
});
