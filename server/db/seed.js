'use strict';
const { randomBytes } = require('crypto');
const config = require('../config');
const { hashPassword, verifyPassword, validatePasswordPolicy } = require('../services/crypto');

const DEFAULT_FOLDERS = [
  ['01 — Corporate', [
    'Company Overview', 'Corporate Documents', 'Organizational Information',
  ]],
  ['02 — Fundraising', [
    'Fundraising Materials', 'Investor Materials', 'Financing Documents',
  ]],
  ['03 — Legal', [
    'Corporate & Legal', 'Agreements', 'IP / Ownership', 'Regulatory',
  ]],
  ['04 — Product', [
    'Product Overview', 'Product Documentation', 'Product Roadmap', 'Technical Documentation',
  ]],
  ['05 — Technology', [
    'Architecture', 'Engineering', 'Infrastructure', 'Security',
  ]],
  ['06 — Market & Competition', [
    'Market Research', 'Competitive Analysis', 'Industry Materials',
  ]],
  ['07 — Financial', [
    'Financial Statements', 'Financial Model', 'Budget', 'Forecasts',
  ]],
  ['08 — Commercial', [
    'Customers', 'Pipeline', 'Partnerships', 'Commercial Documentation',
  ]],
  ['09 — Team', [
    'Management', 'Team', 'Hiring',
  ]],
  ['10 — Other / Additional Due Diligence', []],
];

const DEFAULT_TAGS = ['confidential', 'legal', 'financial', 'technical', 'product', 'commercial', 'investor', 'corporate', 'restricted'];

function slug(name) {
  return name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 80) || 'folder';
}

async function seedSuperAdmin(db) {
  const email = config.superAdminEmail;
  const managed = config.managedSuperAdminPassword;
  const password = managed || config.initialAdminPassword;
  const existing = await db.queryOne(
    'SELECT id, password_hash, role, status, must_change_password FROM users WHERE email = ?', [email]);

  if (config.isProd && !existing && !password) {
    throw new Error('Set VDR_SUPER_ADMIN_PASSWORD or VDR_INITIAL_ADMIN_PASSWORD to initialize the Super Admin.');
  }
  if (password && (managed || (config.isProd && (!existing || existing.must_change_password)))) {
    if (validatePasswordPolicy(password).length) {
      const variable = managed ? 'VDR_SUPER_ADMIN_PASSWORD' : 'VDR_INITIAL_ADMIN_PASSWORD';
      throw new Error(variable + ' must meet the application password policy.');
    }
  }

  const now = new Date().toISOString();
  if (!existing) {
    if (!password) console.warn('[seed] No Super Admin password configured for local development.');
    await db.query(
      `INSERT INTO users (email, password_hash, full_name, organization, role, status, must_change_password, created_at, updated_at)
       VALUES (?, ?, 'SoundAI Super Admin', 'SoundAI Inc.', 'SUPER_ADMIN', 'active', ?, ?, ?)`,
      [email, hashPassword(password || randomBytes(32).toString('hex')), !managed, now, now]);
    await db.query(
      `INSERT INTO audit_logs (user_email, action, target_type, target_name, result)
       VALUES (?, 'super_admin_created', 'user', ?, 'success')`,
      [email, email]);
    return;
  }

  if (managed) {
    const passwordMatches = verifyPassword(managed, existing.password_hash);
    if (passwordMatches && !existing.must_change_password && existing.role === 'SUPER_ADMIN' && existing.status === 'active') return;
    await db.query(
      `UPDATE users SET password_hash = ?, must_change_password = FALSE, role = 'SUPER_ADMIN',
       status = 'active', updated_at = ? WHERE id = ?`,
      [passwordMatches ? existing.password_hash : hashPassword(managed), now, existing.id]);
    await db.query('DELETE FROM sessions WHERE user_id = ?', [existing.id]);
    await db.query('DELETE FROM password_resets WHERE user_id = ?', [existing.id]);
    await db.query(
      `INSERT INTO audit_logs (user_id, user_email, action, target_type, target_id, result)
       VALUES (?, ?, 'super_admin_credentials_synced', 'user', ?, 'success')`,
      [existing.id, email, existing.id]);
    return;
  }

  if (password && existing.must_change_password && !verifyPassword(password, existing.password_hash)) {
    await db.query('UPDATE users SET password_hash = ?, updated_at = ? WHERE email = ? AND must_change_password = TRUE',
      [hashPassword(password), now, email]);
  }
}

async function seed(db) {
  await seedSuperAdmin(db);

  // 2. Default folder structure
  for (const [topName, children] of DEFAULT_FOLDERS) {
    let top = await db.queryOne(`SELECT * FROM folders WHERE parent_id IS NULL AND LOWER(name) = LOWER(?) AND deleted_at IS NULL`, [topName]);
    if (!top) {
      top = await db.queryOne(`INSERT INTO folders (name, parent_id, path) VALUES (?, NULL, ?) RETURNING *`, [topName, slug(topName)]);
      console.log('[seed] folder: ' + topName);
    }
    for (const childName of children) {
      const exists = await db.queryOne(`SELECT id FROM folders WHERE parent_id = ? AND LOWER(name) = LOWER(?) AND deleted_at IS NULL`, [top.id, childName]);
      if (!exists) {
        await db.query(`INSERT INTO folders (name, parent_id, path) VALUES (?, ?, ?)`, [childName, top.id, top.path + '/' + slug(childName)]);
        console.log('[seed]   └─ ' + childName);
      }
    }
  }

  // 3. Default tags
  for (const t of DEFAULT_TAGS) {
    await db.query(`INSERT INTO tags (name) VALUES (?) ON CONFLICT(name) DO NOTHING`, [t]);
  }

  // 4. Default settings
  const defaults = {
    watermark: JSON.stringify({
      enabled: true, text: config.watermarkText,
      includeInvestor: true, includeEmail: true, includeTimestamp: true, opacity: 0.18,
    }),
    security_notice: JSON.stringify({ banner: 'CONFIDENTIAL — Authorized access only. All activity is monitored and logged.' }),
  };
  for (const [k, v] of Object.entries(defaults)) {
    await db.query(`INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO NOTHING`, [k, v]);
  }

  console.log('[seed] done.');
}

module.exports = { seed };
