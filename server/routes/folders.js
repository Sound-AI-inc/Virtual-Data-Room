'use strict';
const express = require('express');
const db = require('../db');
const { audit } = require('../services/audit');
const { requireAuth, requireAdmin } = require('../middleware/auth');
const { visibleFolders, folderLevel, canManage, isAdmin } = require('../services/authz');
const { isNonEmptyString } = require('../middleware/security');

const router = express.Router();
router.use(requireAuth);

function buildPath(parentPath, name) {
  const slug = name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 80) || 'folder';
  return (parentPath ? parentPath + '/' : '') + slug;
}

/* Tree visible to the current user (admins: everything) */
router.get('/tree', async (req, res) => {
  const folders = await visibleFolders(req.user);
  res.json({ folders });
});

router.get('/', async (req, res) => {
  const { parentId } = req.query;
  let folders;
  if (isAdmin(req.user)) {
    folders = parentId !== undefined
      ? await db.query(`SELECT * FROM folders WHERE deleted_at IS NULL AND ${parentId === 'null' ? 'parent_id IS NULL' : 'parent_id = ?'} ORDER BY name`, parentId === 'null' ? [] : [+parentId])
      : await db.query(`SELECT * FROM folders WHERE deleted_at IS NULL ORDER BY path, name`);
  } else {
    const all = await visibleFolders(req.user);
    folders = parentId !== undefined
      ? all.filter(f => String(f.parent_id || 'null') === String(parentId))
      : all.filter(f => f.parent_id === null);
  }
  res.json({ folders });
});

router.post('/', requireAdmin, async (req, res) => {
  const { name, parentId = null, description = '' } = req.body || {};
  if (!isNonEmptyString(name, 200)) return res.status(400).json({ error: 'Folder name is required.' });
  let parent = null;
  if (parentId !== null && parentId !== undefined) {
    parent = await db.queryOne(`SELECT * FROM folders WHERE id = ? AND deleted_at IS NULL`, [+parentId]);
    if (!parent) return res.status(404).json({ error: 'Parent folder not found.' });
  }
  const path = buildPath(parent ? parent.path : '', name.trim());
  const dup = await db.queryOne(`SELECT id FROM folders WHERE COALESCE(parent_id,0) = COALESCE(?,0) AND LOWER(name) = LOWER(?) AND deleted_at IS NULL`,
    [parent ? parent.id : null, name.trim()]);
  if (dup) return res.status(409).json({ error: 'A folder with this name already exists here.' });
  const result = await db.query(
    `INSERT INTO folders (name, parent_id, path, description, created_by) VALUES (?, ?, ?, ?, ?)`,
    [name.trim(), parent ? parent.id : null, path, String(description || '').slice(0, 1000), req.user.id]);
  const folder = await db.queryOne(`SELECT * FROM folders WHERE id = ?`, [result.lastID]);
  await audit(req, req.user, 'folder_created', { targetType: 'folder', targetId: folder.id, targetName: folder.name, details: { path: folder.path } });
  res.status(201).json({ folder });
});

router.patch('/:id', requireAdmin, async (req, res) => {
  const folder = await db.queryOne(`SELECT * FROM folders WHERE id = ? AND deleted_at IS NULL`, [+req.params.id]);
  if (!folder) return res.status(404).json({ error: 'Folder not found.' });
  const { name, description } = req.body || {};
  if (name !== undefined && !isNonEmptyString(name, 200)) return res.status(400).json({ error: 'Invalid name.' });
  if (name && name.trim() !== folder.name) {
    const dup = await db.queryOne(`SELECT id FROM folders WHERE COALESCE(parent_id,0) = COALESCE(?,0) AND LOWER(name) = LOWER(?) AND id <> ? AND deleted_at IS NULL`,
      [folder.parent_id, name.trim(), folder.id]);
    if (dup) return res.status(409).json({ error: 'A folder with this name already exists here.' });
  }
  await db.query(`UPDATE folders SET name = COALESCE(?, name), description = COALESCE(?, description), updated_at = ? WHERE id = ?`,
    [name ? name.trim() : null, typeof description === 'string' ? description.slice(0, 1000) : null, new Date().toISOString(), folder.id]);
  await audit(req, req.user, 'folder_updated', { targetType: 'folder', targetId: folder.id, targetName: folder.name });
  const fresh = await db.queryOne(`SELECT * FROM folders WHERE id = ?`, [folder.id]);
  res.json({ folder: fresh });
});

router.delete('/:id', requireAdmin, async (req, res) => {
  const folder = await db.queryOne(`SELECT * FROM folders WHERE id = ? AND deleted_at IS NULL`, [+req.params.id]);
  if (!folder) return res.status(404).json({ error: 'Folder not found.' });
  // soft-delete the folder subtree and its documents
  const ids = [folder.id];
  let changed = true;
  while (changed) {
    changed = false;
    const children = await db.query(`SELECT id FROM folders WHERE parent_id IN (${ids.map(() => '?').join(',')}) AND deleted_at IS NULL`, ids);
    for (const c of children) if (!ids.includes(c.id)) { ids.push(c.id); changed = true; }
  }
  const now = new Date().toISOString();
  await db.query(`UPDATE folders SET deleted_at = ? WHERE id IN (${ids.map(() => '?').join(',')})`, [now, ...ids]);
  await db.query(`UPDATE documents SET deleted_at = ? WHERE folder_id IN (${ids.map(() => '?').join(',')}) AND deleted_at IS NULL`, [now, ...ids]);
  await audit(req, req.user, 'folder_deleted', { targetType: 'folder', targetId: folder.id, targetName: folder.name, details: { subtree: ids } });
  res.json({ ok: true });
});

/* Effective permission of current user on a folder (for UI + enforcement) */
router.get('/:id/access', async (req, res) => {
  const folder = await db.queryOne(`SELECT * FROM folders WHERE id = ? AND deleted_at IS NULL`, [+req.params.id]);
  if (!folder) return res.status(404).json({ error: 'Folder not found.' });
  const level = await folderLevel(req.user, folder.id);
  if (level === 'none') {
    await audit(req, req.user, 'access_denied', { targetType: 'folder', targetId: folder.id, targetName: folder.name, result: 'denied' });
    return res.status(403).json({ error: 'No access to this folder.' });
  }
  res.json({ level, canManage: canManage(level) });
});

module.exports = router;
