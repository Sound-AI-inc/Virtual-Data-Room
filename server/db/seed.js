'use strict';
/**
 * First-deployment seeding (idempotent):
 *  1. Super Admin account `soundai.inc@gmail.com` — password comes ONLY from
 *     the VDR_INITIAL_ADMIN_PASSWORD environment variable / deployment secret.
 *     It is never written to code, migrations or git. The account is created
 *     with must_change_password=1 so the first login forces a password change.
 *  2. Default VDR folder structure.
 *  3. Default document tags.
 *  4. Default security / watermark settings.
 * No demo investors are created.
 */
const config = require('../config');
const { hashPassword, validatePasswordPolicy } = require('../services/crypto');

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

async function seed(db) {
  // 1. Super admin
  const adminEmail = 'soundai.inc@gmail.com';
  const existing = await db.queryOne(`SELECT id, must_change_password FROM users WHERE email = ?`, [adminEmail]);
  if (config.isProd && !existing && !config.initialAdminPassword) {
    throw new Error('Set VDR_INITIAL_ADMIN_PASSWORD before initializing the Super Admin.');
  }
  if (config.isProd && config.initialAdminPassword && (!existing || existing.must_change_password)) {
    if (validatePasswordPolicy(config.initialAdminPassword).length) {
      throw new Error('VDR_INITIAL_ADMIN_PASSWORD must meet the application password policy.');
    }
  }
  if (!existing) {
    if (!config.initialAdminPassword) {
      console.warn('[seed] VDR_INITIAL_ADMIN_PASSWORD is not set — creating Super Admin with a random unusable password.');
      console.warn('[seed] Set the password via the VDR_INITIAL_ADMIN_PASSWORD deployment secret and restart, or use the password-reset flow.');
    }
    const password = config.initialAdminPassword || require('crypto').randomBytes(32).toString('hex');
    const now = new Date().toISOString();
    await db.query(
      `INSERT INTO users (email, password_hash, full_name, organization, role, status, must_change_password, created_at, updated_at)
       VALUES (?, ?, 'SoundAI Super Admin', 'SoundAI Inc.', 'SUPER_ADMIN', 'active', TRUE, ?, ?)`,
      [adminEmail, hashPassword(password), now, now]);
    await db.query(
      `INSERT INTO audit_logs (user_email, action, target_type, target_name, result, details)
       VALUES (?, 'super_admin_created', 'user', ?, 'success', ?)`,
      [adminEmail, adminEmail, JSON.stringify({ note: 'created at first deployment; password from VDR_INITIAL_ADMIN_PASSWORD secret; forced change on first login' })]);
    console.log('[seed] Super Admin created: ' + adminEmail + ' (must change password on first login)');
  } else if (config.initialAdminPassword && existing.must_change_password) {
    // allow rotating the initial password via the secret while the forced-change is still pending
    await db.query(`UPDATE users SET password_hash = ?, updated_at = ? WHERE email = ? AND must_change_password = TRUE`,
      [hashPassword(config.initialAdminPassword), new Date().toISOString(), adminEmail]);
    console.log('[seed] Super Admin initial password refreshed from VDR_INITIAL_ADMIN_PASSWORD');
  }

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
