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
const { Readable } = require('stream');
const config = require('../config');
const db = require('../db');
const { signPayload, verifySignedPayload, randomToken } = require('./crypto');

const KEY = Buffer.from(config.fileEncryptionKey, 'hex');

function ensureDirs() {
  const dirs = config.storageBackend === 'filesystem' ? [config.storageDir, config.tempDir] : [config.tempDir];
  for (const dir of dirs) {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    fs.accessSync(dir, fs.constants.R_OK | fs.constants.W_OK | fs.constants.X_OK);
  }
}
ensureDirs();

function storagePath(storageKey) {
  if (!/^[a-f0-9]{64}$/.test(storageKey)) throw new Error('Invalid storage key');
  // shard by first 2 chars to avoid huge directories
  return path.join(config.storageDir, storageKey.slice(0, 2), storageKey);
}

/** Encrypt a buffer/file and persist it. Returns { storageKey, size, sha256 }. */
async function encryptAndStore(srcPath, conn = db) {
  const data = await fs.promises.readFile(srcPath);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', KEY, iv);
  const encrypted = Buffer.concat([cipher.update(data), cipher.final()]);
  const tag = cipher.getAuthTag();
  const storageKey = crypto.createHash('sha256').update(crypto.randomBytes(32)).digest('hex');
  // envelope: iv(12) | tag(16) | ciphertext
  const envelope = Buffer.concat([iv, tag, encrypted]);
  if (config.storageBackend === 'postgres') {
    await conn.query('INSERT INTO document_blobs (storage_key, envelope) VALUES (?, ?)', [storageKey, envelope]);
  } else {
    const dest = storagePath(storageKey);
    await fs.promises.mkdir(path.dirname(dest), { recursive: true, mode: 0o700 });
    await fs.promises.writeFile(dest, envelope, { mode: 0o600 });
  }
  const sha256 = crypto.createHash('sha256').update(data).digest('hex');
  return { storageKey, size: data.length, sha256 };
}

/** Decrypt a stored file and return a readable stream of plaintext. */
function createDecipher(header) {
  if (header.length < 28) throw new Error('Invalid encrypted document header.');
  const decipher = crypto.createDecipheriv('aes-256-gcm', KEY, header.subarray(0, 12));
  decipher.setAuthTag(header.subarray(12, 28));
  return decipher;
}

async function decryptStream(storageKey) {
  if (config.storageBackend === 'postgres') {
    const blob = await db.queryOne('SELECT envelope FROM document_blobs WHERE storage_key = ?', [storageKey]);
    // Existing filesystem documents remain readable when their volume is mounted.
    if (blob) {
      const decipher = createDecipher(blob.envelope);
      return Readable.from([decipher.update(blob.envelope.subarray(28)), decipher.final()]);
    }
  }
  const file = storagePath(storageKey);
  const handle = await fs.promises.open(file, 'r');
  try {
    const header = Buffer.alloc(28);
    const { bytesRead } = await handle.read(header, 0, header.length, 0);
    const decipher = createDecipher(header.subarray(0, bytesRead));
    const input = handle.createReadStream({ start: 28 });
    input.on('error', error => decipher.destroy(error));
    decipher.on('close', () => input.destroy());
    return input.pipe(decipher);
  } catch (error) {
    await handle.close();
    throw error;
  }
}

async function deleteStored(storageKey) {
  if (config.storageBackend === 'postgres') {
    const deleted = await db.queryOne('DELETE FROM document_blobs WHERE storage_key = ? RETURNING storage_key', [storageKey]);
    if (deleted) return;
  }
  try {
    await fs.promises.unlink(storagePath(storageKey));
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
  }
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
        if (config.isProd) console.error('[storage] Upload scanner failed:', err.code || err.name);
        return resolve(!config.isProd);
      }
      resolve(true);
    });
  });
}

module.exports = { encryptAndStore, decryptStream, deleteStored, signFileGrant, verifyFileGrant, scanFile, randomStorageToken: randomToken };
