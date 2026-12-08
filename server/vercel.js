'use strict';

let app;

module.exports = (req, res) => {
  try {
    if (!app) {
      process.env.VDR_SERVERLESS = '1';
      app = require('./index');
    }
  } catch (error) {
    console.error('[startup] VDR handler unavailable:', error.code || error.message);
    res.statusCode = 503;
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store');
    res.end(JSON.stringify({ ok: false, error: 'The data room is temporarily unavailable.' }));
    return;
  }
  return app(req, res);
};
