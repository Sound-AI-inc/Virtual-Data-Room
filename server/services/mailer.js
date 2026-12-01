'use strict';
/**
 * Mailer. In production set SMTP_URL (nodemailer-compatible). In development,
 * messages are written to the on-disk outbox (storage/mail) so links can be
 * retrieved locally. Never logs full tokens to the application log.
 */
const fs = require('fs');
const path = require('path');
const config = require('../config');

async function send({ to, subject, text, html }) {
  if (config.smtpUrl) {
    try {
      const nodemailer = require('nodemailer');
      const transport = nodemailer.createTransport(config.smtpUrl);
      await transport.sendMail({ from: config.mailFrom, to, subject, text, html });
      return { delivered: true };
    } catch (e) {
      console.error('[mailer] SMTP delivery failed:', e.code || e.name);
      return { delivered: false };
    }
  }
  if (config.isProd && config.storageBackend === 'postgres') {
    console.error('[mailer] Configure SMTP_URL to send email with PostgreSQL file storage.');
    return { delivered: false };
  }
  fs.mkdirSync(config.mailOutboxDir, { recursive: true });
  const file = path.join(config.mailOutboxDir, `${Date.now()}-${to.replace(/[^a-z0-9]/gi, '_')}.txt`);
  await fs.promises.writeFile(file, `From: ${config.mailFrom}\nTo: ${to}\nSubject: ${subject}\n\n${text}`, { mode: 0o600 });
  return { delivered: true, outbox: file };
}

module.exports = { send };
