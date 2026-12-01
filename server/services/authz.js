'use strict';
/**
 * Authorization engine — the core of the VDR's "deny by default" model.
 *
 * Resolution rules:
 *  - SUPER_ADMIN / ADMIN bypass all checks (admins manage the room).
 *  - Everyone else gets the MOST SPECIFIC grant:
 *      document-level grant > folder-level grant > inherited folder grant
 *  - No grant at all => DENY. Access to one folder never implies access to
 *    another folder or document.
 *  - Expired access (access_expires_at in the past) => DENY and auto-suspend.
 *
 * Every check here is server-side; the frontend only mirrors the result.
 */
const db = require('../db');

const LEVELS = { none: 0, view: 1, download: 2, full: 3 };

function isAdmin(user) {
  return !!user && (user.role === 'SUPER_ADMIN' || user.role === 'ADMIN');
}

/** Check time-window access for a user. Returns { ok, reason }. */
function checkAccessWindow(user, now = new Date()) {
  if (!user) return { ok: false, reason: 'unauthenticated' };
  if (user.status === 'suspended') return { ok: false, reason: 'suspended' };
  if (user.status !== 'active') return { ok: false, reason: 'not-active' };
  const iso = now.toISOString();
  if (user.access_starts_at && user.access_starts_at > iso) return { ok: false, reason: 'not-yet-active' };
  if (user.access_expires_at && user.access_expires_at <= iso) return { ok: false, reason: 'expired' };
  return { ok: true };
}

/** Effective permission level for a user on a folder. */
async function folderLevel(user, folderId) {
  if (!user) return 'none';
  if (isAdmin(user)) return 'full';
  const w = checkAccessWindow(user);
  if (!w.ok) return 'none';
  const row = await db.queryOne(
    `SELECT level FROM permissions WHERE user_id = ? AND folder_id = ?`,
    [user.id, folderId]
  );
  return row ? row.level : 'none';
}

/** Effective permission level for a user on a document (doc grant wins over folder grant). */
async function documentLevel(user, doc) {
  if (!user) return 'none';
  if (isAdmin(user)) return 'full';
  const w = checkAccessWindow(user);
  if (!w.ok) return 'none';
  const docGrant = await db.queryOne(
    `SELECT level FROM permissions WHERE user_id = ? AND document_id = ?`,
    [user.id, doc.id]
  );
  if (docGrant) return docGrant.level;
  // walk up the folder chain — only an explicit grant on an ancestor folder counts
  let folderId = doc.folder_id;
  while (folderId) {
    const grant = await db.queryOne(
      `SELECT level FROM permissions WHERE user_id = ? AND folder_id = ?`,
      [user.id, folderId]
    );
    if (grant) return grant.level;
    const parent = await db.queryOne(`SELECT parent_id FROM folders WHERE id = ?`, [folderId]);
    folderId = parent ? parent.parent_id : null;
  }
  return 'none';
}

function canView(level) { return LEVELS[level] >= LEVELS.view; }
function canDownload(level) { return LEVELS[level] >= LEVELS.download; }
function canManage(level) { return level === 'full'; }

/** Folders visible to a user (those with any grant on the folder or an ancestor). */
async function visibleFolders(user) {
  if (!user) return [];
  if (isAdmin(user)) {
    return db.query(`SELECT * FROM folders WHERE deleted_at IS NULL ORDER BY path, name`);
  }
  const w = checkAccessWindow(user);
  if (!w.ok) return [];
  const grants = await db.query(
    `SELECT DISTINCT f.* FROM folders f
     JOIN permissions p ON p.folder_id = f.id
     WHERE p.user_id = ? AND f.deleted_at IS NULL`,
    [user.id]
  );
  // also include descendants of granted folders
  const ids = new Set(grants.map(g => g.id));
  let changed = true;
  while (changed) {
    changed = false;
    const rows = await db.query(
      `SELECT id, parent_id FROM folders WHERE deleted_at IS NULL AND parent_id IS NOT NULL`
    );
    for (const r of rows) {
      if (ids.has(r.parent_id) && !ids.has(r.id)) { ids.add(r.id); changed = true; }
    }
  }
  if (!ids.size) return [];
  return db.query(
    `SELECT * FROM folders WHERE deleted_at IS NULL AND id IN (${[...ids].map(() => '?').join(',')}) ORDER BY path, name`,
    [...ids]
  );
}

/** Documents visible to a user with their effective level. */
async function visibleDocuments(user, { folderId = null, tag = null, q = null } = {}) {
  if (!user) return [];
  const where = ['d.deleted_at IS NULL'];
  const params = [];
  if (folderId) { where.push('d.folder_id = ?'); params.push(folderId); }
  if (q) {
    where.push(`(LOWER(d.name) LIKE ? OR LOWER(d.description) LIKE ? OR LOWER(d.original_name) LIKE ?)`);
    params.push(`%${q.toLowerCase()}%`, `%${q.toLowerCase()}%`, `%${q.toLowerCase()}%`);
  }
  let sql = `SELECT d.*, v.version_number AS current_version, v.id AS current_version_id, v.size_bytes AS current_size, v.checksum_sha256 AS current_checksum
             FROM documents d
             LEFT JOIN document_versions v ON v.id = d.current_version_id
             WHERE ${where.join(' AND ')} ORDER BY d.updated_at DESC`;
  let docs = await db.query(sql, params);
  if (isAdmin(user)) return docs.map(d => ({ ...d, effective: 'full' }));
  const w = checkAccessWindow(user);
  if (!w.ok) return [];
  if (tag) {
    docs = await db.query(
      `SELECT d.*, v.version_number AS current_version, v.id AS current_version_id, v.size_bytes AS current_size, v.checksum_sha256 AS current_checksum
       FROM documents d
       JOIN document_tags dt ON dt.document_id = d.id
       JOIN tags t ON t.id = dt.tag_id
       LEFT JOIN document_versions v ON v.id = d.current_version_id
       WHERE d.deleted_at IS NULL AND LOWER(t.name) = LOWER(?)` + (folderId ? ' AND d.folder_id = ?' : '') + (q ? ' AND (LOWER(d.name) LIKE ? OR LOWER(d.description) LIKE ?)' : '') + ' ORDER BY d.updated_at DESC',
      [...( [tag] ), ...(folderId ? [folderId] : []), ...(q ? [`%${q.toLowerCase()}%`, `%${q.toLowerCase()}%`] : [])]
    );
  }
  const out = [];
  for (const d of docs) {
    const level = await documentLevel(user, d);
    if (level !== 'none') out.push({ ...d, effective: level });
  }
  return out;
}

/** Search across names/folders/metadata/tags, restricted to what the user may see. */
async function search(user, q) {
  const needle = `%${String(q || '').toLowerCase()}%`;
  if (!q || !String(q).trim()) return { folders: [], documents: [] };
  if (isAdmin(user)) {
    const folders = await db.query(
      `SELECT * FROM folders WHERE deleted_at IS NULL AND LOWER(name) LIKE ? ORDER BY path LIMIT 100`, [needle]);
    const documents = await db.query(
      `SELECT d.*, v.version_number AS current_version FROM documents d
       LEFT JOIN document_versions v ON v.id = d.current_version_id
       LEFT JOIN document_tags dt ON dt.document_id = d.id
       LEFT JOIN tags t ON t.id = dt.tag_id
       WHERE d.deleted_at IS NULL AND (
         LOWER(d.name) LIKE ? OR LOWER(d.description) LIKE ? OR LOWER(t.name) LIKE ?)
       GROUP BY d.id, v.version_number ORDER BY d.updated_at DESC LIMIT 200`,
      [needle, needle, needle]);
    return { folders, documents: documents.map(d => ({ ...d, effective: 'full' })) };
  }
  const folders = await visibleFolders(user);
  const matchedFolders = folders.filter(f => f.name.toLowerCase().includes(String(q).toLowerCase()));
  const allVisible = await visibleDocuments(user, { q });
  const tags = await db.query(
    `SELECT DISTINCT d.id FROM documents d
     JOIN document_tags dt ON dt.document_id = d.id
     JOIN tags t ON t.id = dt.tag_id
     WHERE LOWER(t.name) LIKE ? AND d.deleted_at IS NULL`, [needle]);
  const tagIds = new Set(tags.map(t => t.id));
  const documents = allVisible.filter(d =>
    d.name.toLowerCase().includes(String(q).toLowerCase()) ||
    (d.description || '').toLowerCase().includes(String(q).toLowerCase()) ||
    tagIds.has(d.id));
  return { folders: matchedFolders, documents };
}

module.exports = { LEVELS, isAdmin, checkAccessWindow, folderLevel, documentLevel, canView, canDownload, canManage, visibleFolders, visibleDocuments, search };
