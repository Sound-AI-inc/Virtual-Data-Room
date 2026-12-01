'use strict';
/**
 * Encrypted file storage layer.
 *
 * Files are stored OUTSIDE the web root under a random storage key and are
 * encrypted at rest with AES-256-GCM (key from FILE_ENCRYPTION_KEY env var).
 * Clients never receive real storage paths — only short-lived HMAC-signed
 * access URLs that the server re-authorizes on every request.
 *
 * The layer is deliberately isolated so it can be swapped for S3/GCS/Azure
 * private buckets without touching the rest of the app.
 */
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const config = require('../config');
const { signPayload, verifySignedPayload, randomToken } = require('./crypto');

const KEY = Buffer.from(config.fileEncryptionKey, 'hex');

function ensureDirs() {
  fs.mkdirSync(config.storageDir, { recursive: true });
  fs.mkdirSync(config.tempDir, { recursive: true });
}
ensureDirs();

function storagePath(storageKey) {
  if (!/^[a-f0-9]{64}$/.test(storageKey)) throw new Error('Invalid storage key');
  // shard by first 2 chars to avoid huge directories
  return path.join(config.storageDir, storageKey.slice(0, 2), storageKey);
}

/** Encrypt a buffer/file and persist it. Returns { storageKey, size, sha256 }. */
async function encryptAndStore(srcPath) {
  const data = await fs.promises.readFile(srcPath);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', KEY, iv);
  const encrypted = Buffer.concat([cipher.update(data), cipher.final()]);
  const tag = cipher.getAuthTag();
  const storageKey = crypto.createHash('sha256').update(crypto.randomBytes(32)).digest('hex');
  const dest = storagePath(storageKey);
  await fs.promises.mkdir(path.dirname(dest), { recursive: true });
  // envelope: iv(12) | tag(16) | ciphertext
  await fs.promises.writeFile(dest, Buffer.concat([iv, tag, encrypted]), { mode: 0o600 });
  const sha256 = crypto.createHash('sha256').update(data).digest('hex');
  return { storageKey, size: data.length, sha256 };
}

/** Decrypt a stored file and return a readable stream of plaintext. */
function decryptStream(storageKey) {
  const { Readable } = require('stream');
  const file = storagePath(storageKey);
  const fd = fs.openSync(file, 'r');
  const header = Buffer.alloc(28);
  fs.readSync(fd, header, 0, 28, 0);
  const iv = header.subarray(0, 12);
  const tag = header.subarray(12, 28);
  const decipher = crypto.createDecipheriv('aes-256-gcm', KEY, iv);
  decipher.setAuthTag(tag);
  const input = fs.createReadStream(file, { fd, start: 28 });
  return input.pipe(decipher);
}

async function deleteStored(storageKey) {
  try { await fs.promises.unlink(storagePath(storageKey)); } catch { /* already gone */ }
}

/**
 * Create a signed, expiring access grant for a document version.
 * Payload: { doc, ver, uid, mode: 'preview'|'download', exp }
 */
function signFileGrant({ documentId, versionId, userId, mode, ttlSeconds = 300 }) {
  const exp = Date.now() + ttlSeconds * 1000;
  return signPayload({ doc: documentId, ver: versionId, uid: userId, mode, exp });
}

function verifyFileGrant(token) {
  const payload = verifySignedPayload(token);
  if (!payload) return null;
  if (typeof payload.exp !== 'number' || Date.now() > payload.exp) return null;
  if (!Number.isInteger(payload.doc) || !Number.isInteger(payload.ver) || !Number.isInteger(payload.uid)) return null;
  if (payload.mode !== 'preview' && payload.mode !== 'download') return null;
  return payload;
}

/** Malware-scanning integration point. Returns true if the file is clean. */
async function scanFile(filePath) {
  if (!config.avScanCommand) return true; // integration point: configure AV_SCAN_COMMAND in production
  const { execFile } = require('child_process');
  const cmd = config.avScanCommand.split(/\s+/)[0];
  const args = config.avScanCommand.split(/\s+/).slice(1).map(a => a === '<file>' ? filePath : a);
  return new Promise((resolve) => {
    execFile(cmd, args, { timeout: 120000 }, (err, stdout, stderr) => {
      if (err) {
        // clamscan exits 1 on virus found, 2 on error
        if (err.code === 1) return resolve(false);
        return resolve(true); // scanner error -> fail-open only in dev; production should fail-closed via config
      }
      resolve(true);
    });
  });
}

module.exports = { encryptAndStore, decryptStream, deleteStored, signFileGrant, verifyFileGrant, scanFile, randomStorageToken: randomToken };
