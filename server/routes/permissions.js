'use strict';
const express = require('express');
const db = require('../db');
const { audit } = require('../services/audit');
const { requireAuth, requireAdmin } = require('../middleware/auth');
const { isPermLevel, isInt } = require('../middleware/security');

const router = express.Router();
router.use(requireAuth, requireAdmin);

/* Grant or update a permission. Exactly one of folderId / documentId. */
router.post('/', async (req, res) => {
  const { userId, folderId = null, documentId = null, level } = req.body || {};
  if (!isInt(userId)) return res.status(400).json({ error: 'Valid userId is required.' });
  if (!isPermLevel(level)) return res.status(400).json({ error: 'Level must be view, download or full.' });
  if ((folderId ? 1 : 0) + (documentId ? 1 : 0) !== 1) {
    return res.status(400).json({ error: 'Provide exactly one of folderId or documentId.' });
  }
  const user = await db.queryOne(`SELECT * FROM users WHERE id = ?`, [userId]);
  if (!user) return res.status(404).json({ error: 'User not found.' });
  if (user.role === 'SUPER_ADMIN') return res.status(400).json({ error: 'Super Admin already has full access; no grant needed.' });
  let targetName = null, targetType = null, targetId = null;
  if (folderId) {
    const f = await db.queryOne(`SELECT * FROM folders WHERE id = ? AND deleted_at IS NULL`, [+folderId]);
    if (!f) return res.status(404).json({ error: 'Folder not found.' });
    targetName = f.name; targetType = 'folder'; targetId = f.id;
  } else {
    const d = await db.queryOne(`SELECT * FROM documents WHERE id = ? AND deleted_at IS NULL`, [+documentId]);
    if (!d) return res.status(404).json({ error: 'Document not found.' });
    targetName = d.name; targetType = 'document'; targetId = d.id;
  }
  await db.query(
    `INSERT INTO permissions (user_id, folder_id, document_id, level, granted_by) VALUES (?, ?, ?, ?, ?)
     ON CONFLICT(user_id, COALESCE(folder_id,0), COALESCE(document_id,0))
     DO UPDATE SET level = excluded.level, granted_by = excluded.granted_by, updated_at = CURRENT_TIMESTAMP`,
    [userId, folderId ? +folderId : null, documentId ? +documentId : null, level, req.user.id]);
  await audit(req, req.user, 'permission_changed', {
    targetType, targetId, targetName,
    details: { grantee: user.email, level, scope: folderId ? 'folder' : 'document' },
  });
  const perms = await db.query(`SELECT * FROM permissions WHERE user_id = ?`, [userId]);
  res.json({ ok: true, permissions: perms });
});

/* Revoke a permission (back to deny-by-default) */
router.delete('/:id', async (req, res) => {
  const perm = await db.queryOne(`SELECT p.*, u.email AS grantee FROM permissions p JOIN users u ON u.id = p.user_id WHERE p.id = ?`, [+req.params.id]);
  if (!perm) return res.status(404).json({ error: 'Permission not found.' });
  await db.query(`DELETE FROM permissions WHERE id = ?`, [perm.id]);
  await audit(req, req.user, 'permission_revoked', {
    targetType: perm.folder_id ? 'folder' : 'document',
    targetId: perm.folder_id || perm.document_id,
    details: { grantee: perm.grantee, level: perm.level },
  });
  res.json({ ok: true });
});

/* All permissions for a user */
router.get('/user/:userId', async (req, res) => {
  const perms = await db.query(
    `SELECT p.*, f.name AS folder_name, f.path AS folder_path, d.name AS document_name, d.folder_id AS document_folder_id
     FROM permissions p
     LEFT JOIN folders f ON f.id = p.folder_id
     LEFT JOIN documents d ON d.id = p.document_id
     WHERE p.user_id = ? ORDER BY p.created_at DESC`, [+req.params.userId]);
  res.json({ permissions: perms });
});

/* Matrix: users x folders (for the admin permissions view) */
router.get('/matrix', async (req, res) => {
  const folders = await db.query(`SELECT id, name, path, parent_id FROM folders WHERE deleted_at IS NULL ORDER BY path`);
  const users = await db.query(`SELECT id, email, full_name, organization, role, status FROM users WHERE role IN ('INVESTOR','VIEWER') ORDER BY email`);
  const perms = await db.query(`SELECT user_id, folder_id, document_id, level FROM permissions`);
  res.json({ folders, users, permissions: perms });
});

module.exports = router;
