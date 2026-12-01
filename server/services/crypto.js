'use strict';
/** Password hashing (scrypt) and token utilities. No native deps. */
const crypto = require('crypto');
const config = require('../config');

const SCRYPT = { N: 16384, r: 8, p: 1, keylen: 64 };

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, SCRYPT.keylen, SCRYPT);
  return `scrypt$${SCRYPT.N}$${SCRYPT.r}$${SCRYPT.p}$${salt}$${hash.toString('hex')}`;
}

function verifyPassword(password, stored) {
  try {
    const [scheme, N, r, p, salt, hex] = String(stored).split('$');
    if (scheme !== 'scrypt') return false;
    const hash = crypto.scryptSync(password, salt, SCRYPT.keylen, { N: +N, r: +r, p: +p });
    const expected = Buffer.from(hex, 'hex');
    return expected.length === hash.length && crypto.timingSafeEqual(hash, expected);
  } catch {
    return false;
  }
}

function randomToken(bytes = 32) {
  return crypto.randomBytes(bytes).toString('base64url');
}

function hashToken(token) {
  return crypto.createHash('sha256').update(token).digest('hex');
}

function signPayload(payload) {
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = crypto.createHmac('sha256', config.urlSigningSecret).update(body).digest('base64url');
  return `${body}.${sig}`;
}

function verifySignedPayload(signed) {
  try {
    const [body, sig] = String(signed).split('.');
    const expect = crypto.createHmac('sha256', config.urlSigningSecret).update(body).digest('base64url');
    const a = Buffer.from(sig || '');
    const b = Buffer.from(expect);
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
    return JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
  } catch {
    return null;
  }
}

function validatePasswordPolicy(password) {
  const errs = [];
  if (typeof password !== 'string' || password.length < config.passwordMinLength)
    errs.push(`Password must be at least ${config.passwordMinLength} characters.`);
  if (password && !/[a-z]/.test(password)) errs.push('Password must contain a lowercase letter.');
  if (password && !/[A-Z]/.test(password)) errs.push('Password must contain an uppercase letter.');
  if (password && !/[0-9]/.test(password)) errs.push('Password must contain a digit.');
  if (password && !/[^A-Za-z0-9]/.test(password)) errs.push('Password must contain a symbol.');
  if (password && /\s/.test(password)) errs.push('Password must not contain spaces.');
  return errs;
}

module.exports = { hashPassword, verifyPassword, randomToken, hashToken, signPayload, verifySignedPayload, validatePasswordPolicy };
