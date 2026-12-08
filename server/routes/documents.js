'use strict';
const express = require('express');
const path = require('path');
const fs = require('fs');
const { pipeline } = require('stream/promises');
const { buffer } = require('stream/consumers');
const multer = require('multer');
const config = require('../config');
const db = require('../db');
const storage = require('../services/storage');
const { audit } = require('../services/audit');
const { requireAuth, requireAdmin } = require('../middleware/auth');
const { isAdmin, documentLevel, folderLevel, canView, canDownload, visibleDocuments, LEVELS } = require('../services/authz');
const { isNonEmptyString, isInt } = require('../middleware/security');
const watermark = require('../services/watermark');

const router = express.Router();
router.use(requireAuth);

const upload = multer({
  dest: config.tempDir,
  limits: { fileSize: config.maxUploadBytes, files: 1 },
});

const EXT_TO_MIME = {
  '.pdf': 'application/pdf',
  '.doc': 'application/msword',
  '.docx': 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  '.xls': 'application/vnd.ms-excel',
  '.xlsx': 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
  '.ppt': 'application/vnd.ms-powerpoint',
  '.pptx': 'application/vnd.openxmlformats-officedocument.presentationml.presentation',
  '.csv': 'text/csv',
  '.txt': 'text/plain',
  '.png': 'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.gif': 'image/gif', '.webp': 'image/webp',
};

function validateFile(file) {
  const ext = path.extname(file.originalname || '').toLowerCase();
  const mime = EXT_TO_MIME[ext];
  if (!mime) return { ok: false, error: `File type "${ext || 'unknown'}" is not allowed.` };
  // cross-check declared content type when available
  if (file.mimetype && !config.allowedMimeTypes.includes(file.mimetype) && file.mimetype !== 'application/octet-stream') {
    return { ok: false, error: `Content type "${file.mimetype}" is not allowed.` };
  }
  return { ok: true, mime, ext };
}

async function getDocOr404(id) {
  return db.queryOne(`SELECT * FROM documents WHERE id = ? AND deleted_at IS NULL`, [+id]);
}

/* ------------------------------- listing ------------------------------- */
router.get('/', async (req, res) => {
  const { folderId, tag, q, limit = 200 } = req.query;
  let docs = await visibleDocuments(req.user, {
    folderId: folderId ? +folderId : null,
    tag: tag || null,
    q: q || null,
  });
  docs = docs.slice(0, Math.max(1, Math.min(+limit || 200, 500)));
  const ids = docs.map(doc => doc.id);
  const tags = ids.length ? await db.query(
    `SELECT t.name, COUNT(*) AS count FROM document_tags dt JOIN tags t ON t.id = dt.tag_id
     WHERE dt.document_id IN (${ids.map(() => '?').join(', ')}) GROUP BY t.name ORDER BY t.name`, ids) : [];
  res.json({ documents: docs, tags });
});

router.get('/recent', async (req, res) => {
  const docs = await visibleDocuments(req.user, {});
  res.json({ documents: docs.slice(0, 10) });
});

/* ------------------------------- upload ------------------------------- */
router.post('/upload', requireAdmin, (req, res) => {
  upload.single('file')(req, res, async (err) => {
    if (err) {
      if (err.code === 'LIMIT_FILE_SIZE') return res.status(413).json({ error: `File exceeds the ${Math.round(config.maxUploadBytes / 1024 / 1024)} MB limit.` });
      return res.status(400).json({ error: 'Upload failed: ' + err.message });
    }
    let storageKey, versionWritten;
    try {
      const { name, description, note, tags } = req.body || {};
      const folderId = parseInt(req.body.folderId, 10);
      const documentId = req.body.documentId ? parseInt(req.body.documentId, 10) : null;
      if (!req.file) return res.status(400).json({ error: 'No file provided.' });
      if (!isInt(folderId)) return res.status(400).json({ error: 'folderId is required.' });
      const folder = await db.queryOne(`SELECT * FROM folders WHERE id = ? AND deleted_at IS NULL`, [folderId]);
      if (!folder) return res.status(404).json({ error: 'Folder not found.' });

      const v = validateFile(req.file);
      if (!v.ok) return res.status(400).json({ error: v.error });

      // Malware-scanning integration point
      const clean = await storage.scanFile(req.file.path);
      if (!clean) {
        await audit(req, req.user, 'upload_rejected', { targetType: 'document', result: 'failure', details: { reason: 'malware_scan', file: req.file.originalname } });
        return res.status(422).json({ error: 'File failed the malware scan and was rejected.' });
      }

      const docName = isNonEmptyString(name, 300) ? name.trim() : path.basename(req.file.originalname);
      const isNew = !isInt(documentId);
      const persist = async conn => {
        let doc, versionNumber = 1;
        if (!isNew) {
          const lock = db.isPg() ? ' FOR UPDATE' : '';
          doc = await conn.queryOne('SELECT * FROM documents WHERE id = ? AND deleted_at IS NULL' + lock, [documentId]);
          if (!doc) throw Object.assign(new Error('Document not found.'), { status: 404 });
          if (doc.folder_id !== folderId) {
            throw Object.assign(new Error('Document belongs to a different folder.'), { status: 400 });
          }
          const { max } = await conn.queryOne('SELECT MAX(version_number) AS max FROM document_versions WHERE document_id = ?', [doc.id]);
          versionNumber = (max || 0) + 1;
        }
        const stored = await storage.encryptAndStore(req.file.path, conn);
        storageKey = stored.storageKey;
        const { size, sha256 } = stored;

        if (isNew) {
          doc = await conn.queryOne(
            `INSERT INTO documents (folder_id, name, description, mime_type, size_bytes, uploaded_by, original_name)
             VALUES (?, ?, ?, ?, ?, ?, ?) RETURNING *`,
            [folderId, docName, String(description || '').slice(0, 2000), v.mime, size, req.user.id, req.file.originalname]);
        }

        const version = await conn.queryOne(
          `INSERT INTO document_versions (document_id, version_number, storage_key, size_bytes, checksum_sha256, uploaded_by, note)
           VALUES (?, ?, ?, ?, ?, ?, ?) RETURNING id`,
          [doc.id, versionNumber, storageKey, size, sha256, req.user.id, String(note || '').slice(0, 500)]);
        versionWritten = !db.isPg();
        await conn.query(
          'UPDATE documents SET current_version_id = ?, size_bytes = ?, updated_at = ? WHERE id = ?',
          [version.id, size, new Date().toISOString(), doc.id]);

        if (tags) {
          const tagList = String(tags).split(',').map(t => t.trim().toLowerCase()).filter(Boolean).slice(0, 20);
          for (const t of tagList) {
            await conn.query('INSERT INTO tags (name) VALUES (?) ON CONFLICT(name) DO NOTHING', [t]);
            const tag = await conn.queryOne('SELECT id FROM tags WHERE name = ?', [t]);
            await conn.query('INSERT INTO document_tags (document_id, tag_id) VALUES (?, ?) ON CONFLICT DO NOTHING', [doc.id, tag.id]);
          }
        }
        return { doc, versionNumber, size, sha256 };
      };
      const { doc, versionNumber, size, sha256 } = db.isPg() ? await db.tx(persist) : await persist(db);
      versionWritten = true;

      await audit(req, req.user, isNew ? 'document_uploaded' : 'document_version_created', {
        targetType: 'document', targetId: doc.id, targetName: doc.name,
        details: { version: versionNumber, size, sha256, file: req.file.originalname, folder: folder.name },
      });
      const fresh = await getDocOr404(doc.id);
      res.status(201).json({ document: { ...fresh, effective: 'full', current_version: versionNumber } });
    } catch (e) {
      // A lost PostgreSQL connection can leave the commit outcome unknown.
      // Preserve volume files so a committed version still has its content.
      if (storageKey && !versionWritten && !db.isPg()) {
        await storage.deleteStored(storageKey).catch(error => console.error('[upload] Storage cleanup failed:', error.code));
      }
      if (e.status === 404 || e.status === 400) return res.status(e.status).json({ error: e.message });
      console.error('[upload]', e);
      res.status(500).json({ error: 'Upload failed.' });
    } finally {
      if (req.file) fs.unlink(req.file.path, () => {});
    }
  });
});

/* ------------------------------ metadata ------------------------------ */
router.patch('/:id', requireAdmin, async (req, res) => {
  const doc = await getDocOr404(req.params.id);
  if (!doc) return res.status(404).json({ error: 'Document not found.' });
  const { name, description, status, tags } = req.body || {};
  if (name !== undefined && !isNonEmptyString(name, 300)) return res.status(400).json({ error: 'Invalid name.' });
  if (status !== undefined && !['active', 'archived'].includes(status)) return res.status(400).json({ error: 'Invalid status.' });
  await db.query(`UPDATE documents SET name = COALESCE(?, name), description = COALESCE(?, description), status = COALESCE(?, status), updated_at = ? WHERE id = ?`,
    [name ? name.trim() : null, typeof description === 'string' ? description.slice(0, 2000) : null, status || null, new Date().toISOString(), doc.id]);
  if (tags !== undefined) {
    await db.query(`DELETE FROM document_tags WHERE document_id = ?`, [doc.id]);
    for (const t of String(tags).split(',').map(s => s.trim().toLowerCase()).filter(Boolean).slice(0, 20)) {
      await db.query(`INSERT INTO tags (name) VALUES (?) ON CONFLICT(name) DO NOTHING`, [t]);
      const tag = await db.queryOne(`SELECT id FROM tags WHERE name = ?`, [t]);
      if (tag) await db.query(`INSERT INTO document_tags (document_id, tag_id) VALUES (?, ?)`, [doc.id, tag.id]);
    }
  }
  await audit(req, req.user, 'document_updated', { targetType: 'document', targetId: doc.id, targetName: doc.name });
  res.json({ document: await getDocOr404(doc.id) });
});

router.delete('/:id', requireAdmin, async (req, res) => {
  const doc = await db.queryOne('SELECT * FROM documents WHERE id = ?', [+req.params.id]);
  if (!doc) return res.status(404).json({ error: 'Document not found.' });
  const versions = await db.query(`SELECT * FROM document_versions WHERE document_id = ?`, [doc.id]);
  await db.query(`UPDATE documents SET deleted_at = ? WHERE id = ?`, [new Date().toISOString(), doc.id]);
  for (const v of versions) await storage.deleteStored(v.storage_key);
  await audit(req, req.user, 'document_deleted', { targetType: 'document', targetId: doc.id, targetName: doc.name, details: { versions: versions.length } });
  res.json({ ok: true });
});

/* ------------------------------ versions ------------------------------ */
router.get('/:id/versions', async (req, res) => {
  const doc = await getDocOr404(req.params.id);
  if (!doc) return res.status(404).json({ error: 'Document not found.' });
  const level = await documentLevel(req.user, doc);
  if (!canView(level)) {
    await audit(req, req.user, 'access_denied', { targetType: 'document', targetId: doc.id, targetName: doc.name, result: 'denied' });
    return res.status(403).json({ error: 'No access to this document.' });
  }
  const versions = await db.query(
    `SELECT v.*, u.email AS uploaded_by_email FROM document_versions v LEFT JOIN users u ON u.id = v.uploaded_by
     WHERE v.document_id = ? ORDER BY v.version_number DESC`, [doc.id]);
  res.json({ document: { ...doc, effective: level }, versions });
});

/* --------------------- signed preview / download --------------------- */
async function authorizeFileAccess(req, res, mode, id = req.params.id) {
  const doc = await getDocOr404(id);
  if (!doc) { res.status(404).json({ error: 'Document not found.' }); return null; }
  const level = await documentLevel(req.user, doc);
  const need = mode === 'download' ? LEVELS.download : LEVELS.view;
  if (LEVELS[level] < need) {
    await audit(req, req.user, mode === 'download' ? 'download_denied' : 'preview_denied', { targetType: 'document', targetId: doc.id, targetName: doc.name, result: 'denied' });
    res.status(403).json({ error: 'You do not have permission to access this document.' });
    return null;
  }
  const versionId = req.query.version ? +req.query.version : doc.current_version_id;
  const version = await db.queryOne(`SELECT * FROM document_versions WHERE id = ? AND document_id = ?`, [versionId, doc.id]);
  if (!version) { res.status(404).json({ error: 'Version not found.' }); return null; }
  return { doc, version, level };
}

/* Issue a short-lived signed grant (never exposes storage path). */
router.post('/:id/preview-url', async (req, res) => {
  const ctx = await authorizeFileAccess(req, res, 'preview');
  if (!ctx) return;
  const { doc, version } = ctx;
  const token = storage.signFileGrant({ documentId: doc.id, versionId: version.id, userId: req.user.id, mode: 'preview', ttlSeconds: 600 });
  await audit(req, req.user, 'document_preview', { targetType: 'document', targetId: doc.id, targetName: doc.name, details: { version: version.version_number } });
  const cfg = await watermark.getWatermarkConfig();
  res.json({
    url: `/api/documents/file/${doc.id}/${version.id}/preview?token=${encodeURIComponent(token)}`,
    expiresIn: 600,
    mime: doc.mime_type,
    name: doc.name,
    version: version.version_number,
    canDownload: canDownload(ctx.level),
    watermarkLines: cfg.enabled ? watermark.watermarkLines(cfg, req.user) : [],
  });
});

router.post('/:id/download-url', async (req, res) => {
  const ctx = await authorizeFileAccess(req, res, 'download');
  if (!ctx) return;
  const { doc, version } = ctx;
  const token = storage.signFileGrant({ documentId: doc.id, versionId: version.id, userId: req.user.id, mode: 'download', ttlSeconds: 300 });
  await audit(req, req.user, 'document_download_granted', { targetType: 'document', targetId: doc.id, targetName: doc.name, details: { version: version.version_number } });
  res.json({ url: `/api/documents/file/${doc.id}/${version.id}/download?token=${encodeURIComponent(token)}`, expiresIn: 300 });
});

/* ------------------------- file serving (guarded) ------------------------- */
router.get('/file/:docId/:versionId/:mode', async (req, res) => {
  const { docId, versionId, mode } = req.params;
  const grant = storage.verifyFileGrant(req.query.token);
  if (!grant || grant.doc !== +docId || grant.ver !== +versionId || grant.mode !== mode) {
    await audit(req, req.user, 'file_access_denied', { targetType: 'document', targetId: +docId, result: 'denied', details: { reason: 'bad_signature' } });
    return res.status(403).json({ error: 'Invalid or expired access link.' });
  }
  // Re-authorize against the live session — the grant alone is not enough.
  if (!req.user || req.user.id !== grant.uid) return res.status(401).json({ error: 'Authentication required.' });
  const ctx = await authorizeFileAccess(req, res, mode, +docId);
  if (!ctx) return;
  const { doc, version } = ctx;
  const cfg = await watermark.getWatermarkConfig();

  res.setHeader('Content-Disposition', `${mode === 'download' ? 'attachment' : 'inline'}; filename="${encodeURIComponent(doc.name.replace(/\.[^.]+$/, '') + '-v' + version.version_number + path.extname(doc.name))}"`);
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Cache-Control', 'no-store');

  if (mode === 'preview') {
    await audit(req, req.user, 'document_preview', { targetType: 'document', targetId: doc.id, targetName: doc.name, details: { version: version.version_number } });
    res.setHeader('Content-Type', doc.mime_type);
    return pipeline(await storage.decryptStream(version.storage_key), res);
  }

  // download — audit + optional server-side watermark for PDFs
  await audit(req, req.user, 'document_downloaded', { targetType: 'document', targetId: doc.id, targetName: doc.name, details: { version: version.version_number, watermarked: cfg.enabled && doc.mime_type === 'application/pdf' } });
  if (cfg.enabled && doc.mime_type === 'application/pdf') {
    const plaintext = await buffer(await storage.decryptStream(version.storage_key));
    try {
      const stamped = await watermark.stampPdf(plaintext, watermark.watermarkLines(cfg, req.user), cfg.opacity);
      res.setHeader('Content-Type', 'application/pdf');
      res.setHeader('Content-Length', stamped.length);
      return res.end(stamped);
    } catch (e) {
      console.error('[watermark]', e.message);
      // fall through to raw download rather than blocking the investor
    }
  }
  res.setHeader('Content-Type', doc.mime_type || 'application/octet-stream');
  await pipeline(await storage.decryptStream(version.storage_key), res);
});

module.exports = router;
