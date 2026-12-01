'use strict';
const express = require('express');
const db = require('../db');
const { requireAuth } = require('../middleware/auth');
const { visibleFolders, visibleDocuments, isAdmin, checkAccessWindow, search } = require('../services/authz');

const router = express.Router();
router.use(requireAuth);

router.get('/', async (req, res) => {
  const user = req.user;
  const folders = await visibleFolders(user);
  const recent = (await visibleDocuments(user, {})).slice(0, 10);
  const where = isAdmin(user) ? '' : ' AND user_id = ' + user.id;
  const activity = await db.query(
    `SELECT * FROM audit_logs WHERE 1=1 ${where} ORDER BY ts DESC, id DESC LIMIT 20`);
  const window = checkAccessWindow(user);
  res.json({
    user,
    folders,
    recentDocuments: recent,
    recentActivity: activity,
    access: {
      startsAt: user.access_starts_at, expiresAt: user.access_expires_at,
      windowOk: window.ok, reason: window.reason || null,
    },
  });
});

/* Global search — results are always filtered by the caller's permissions */
router.get('/search', async (req, res) => {
  const q = String(req.query.q || '').trim();
  if (!q) return res.json({ folders: [], documents: [] });
  res.json(await search(req.user, q));
});

module.exports = router;
