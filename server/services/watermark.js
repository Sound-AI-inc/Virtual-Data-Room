'use strict';
/**
 * Document watermarking.
 *  - PDF downloads are stamped server-side with pdf-lib.
 *  - Previews are watermarked in the browser (per-page overlay) using the
 *    signed preview grant, so the raw file is never exposed.
 * Watermark text/config is admin-controlled via the settings table.
 */
const { PDFDocument, StandardFonts, rgb, degrees } = require('pdf-lib');
const db = require('../db');

const DEFAULTS = {
  enabled: true,
  text: 'CONFIDENTIAL — SOUND AI',
  includeInvestor: true,
  includeEmail: true,
  includeTimestamp: true,
  opacity: 0.18,
};

async function getWatermarkConfig() {
  const row = await db.queryOne(`SELECT value FROM settings WHERE key = 'watermark'`);
  if (!row) return { ...DEFAULTS };
  try { return { ...DEFAULTS, ...JSON.parse(row.value) }; } catch { return { ...DEFAULTS }; }
}

async function setWatermarkConfig(cfg, userId) {
  const merged = { ...DEFAULTS, ...cfg };
  await db.query(
    `INSERT INTO settings (key, value, updated_by) VALUES ('watermark', ?, ?)
     ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = CURRENT_TIMESTAMP, updated_by = excluded.updated_by`,
    [JSON.stringify(merged), userId]
  );
  return merged;
}

function watermarkLines(cfg, user) {
  const lines = [];
  if (cfg.enabled) lines.push(cfg.text || DEFAULTS.text);
  if (cfg.includeInvestor && user && user.full_name) lines.push(user.full_name);
  if (cfg.includeEmail && user && user.email) lines.push(user.email);
  if (cfg.includeTimestamp) lines.push(new Date().toISOString());
  return lines;
}

/** Stamp a PDF buffer with diagonal watermark text. Returns new PDF buffer. */
async function stampPdf(inputBuffer, lines, opacity = 0.18) {
  const pdfDoc = await PDFDocument.load(inputBuffer, { ignoreEncryption: true });
  const font = await pdfDoc.embedFont(StandardFonts.HelveticaBold);
  const pages = pdfDoc.getPages();
  for (const page of pages) {
    const { width, height } = page.getSize();
    const fontSize = Math.max(10, Math.min(22, width / 42));
    let y = height * 0.62;
    for (const line of lines) {
      const textWidth = font.widthOfTextAtSize(line, fontSize);
      page.drawText(line, {
        x: (width - textWidth) / 2,
        y,
        size: fontSize,
        font,
        color: rgb(1, 0.235, 0.51),   /* Signal Pink #FF3C82 */
        opacity,
        rotate: degrees(-30),
      });
      y -= fontSize * 1.6;
    }
    // footer strip
    page.drawText(lines[0] || '', {
      x: 24, y: 18, size: 9, font, color: rgb(0.55, 0.55, 0.55), opacity: 0.9,
    });
  }
  return Buffer.from(await pdfDoc.save());
}

module.exports = { getWatermarkConfig, setWatermarkConfig, watermarkLines, stampPdf };
