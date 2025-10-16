// server.js — stable build: Express + better-sqlite3
import express from 'express';
import cors from 'cors';
import cookieParser from 'cookie-parser';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import path from 'path';
import { fileURLToPath } from 'url';
import fetch from 'node-fetch';
import Database from 'better-sqlite3';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
app.use(express.json({ limit: '2mb' }));
app.use(cookieParser());
app.use(cors({ origin: true, credentials: true }));
app.use(express.static(path.join(__dirname, 'public')));

const JWT_SECRET = process.env.JWT_SECRET || 'dev-secret-change-me';
const OPENAI_BASE_URL = 'https://api.openai.com/v1/chat/completions';

// DB init
const db = new Database(path.join(__dirname, 'data.sqlite'));
db.pragma('journal_mode = WAL');
db.exec(`
  CREATE TABLE IF NOT EXISTS settings (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    admin_password_hash TEXT NOT NULL,
    openai_api_key TEXT,
    link_type TEXT CHECK (link_type IN ('whatsapp','line','kakao')) DEFAULT 'whatsapp',
    old_link TEXT DEFAULT '',
    new_link TEXT DEFAULT '',
    rotate_24h_enabled INTEGER DEFAULT 0
  );
  CREATE TABLE IF NOT EXISTS user_clicks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id TEXT NOT NULL,
    last_click_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS tickers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    symbol TEXT NOT NULL,
    name TEXT NOT NULL
  );
`);
const row = db.prepare(`SELECT COUNT(*) as c FROM settings WHERE id=1`).get() || { c: 0 };
if (row.c === 0) {
  const hash = await bcrypt.hash('admin123', 10);
  db.prepare(`
    INSERT INTO settings (id, admin_password_hash, link_type, old_link, new_link, rotate_24h_enabled)
    VALUES (1, ?, 'whatsapp', '', '', 0)
  `).run(hash);
  console.log('Initialized settings with default admin password: admin123');
}

// Helpers
const dbGet = (sql, ...params) => db.prepare(sql).get(...params);
const dbAll = (sql, ...params) => db.prepare(sql).all(...params);
const dbRun = (sql, ...params) => db.prepare(sql).run(...params);

function requireAdmin(req, res, next) {
  const token = req.cookies?.admin_token;
  if (!token) return res.status(401).json({ error: 'Unauthorized' });
  try {
    const payload = jwt.verify(token, JWT_SECRET);
    if (payload.role !== 'admin') throw new Error('invalid role');
    req.admin = payload.sub;
    next();
  } catch {
    return res.status(401).json({ error: 'Unauthorized' });
  }
}

// Admin
app.post('/api/admin/login', (req, res) => {
  const { password } = req.body || {};
  const s = dbGet(`SELECT * FROM settings WHERE id=1`);
  const ok = bcrypt.compareSync(password || '', s.admin_password_hash);
  if (!ok) return res.status(401).json({ error: 'Invalid password' });
  const token = jwt.sign({ sub: 'admin', role: 'admin' }, JWT_SECRET, { expiresIn: '7d' });
  res.cookie('admin_token', token, {
    httpOnly: true, sameSite: 'lax',
    secure: process.env.NODE_ENV === 'production',
    maxAge: 7 * 24 * 3600 * 1000
  });
  res.json({ success: true });
});
app.post('/api/admin/logout', requireAdmin, (req, res) => {
  res.clearCookie('admin_token');
  res.json({ success: true });
});
app.get('/api/admin/settings', requireAdmin, (req, res) => {
  const s = dbGet(`SELECT link_type, old_link, new_link, rotate_24h_enabled, openai_api_key IS NOT NULL AS has_api_key FROM settings WHERE id=1`);
  res.json({
    linkType: s.link_type,
    oldLink: s.old_link,
    newLink: s.new_link,
    rotate24hEnabled: !!s.rotate_24h_enabled,
    hasApiKey: !!s.has_api_key
  });
});
app.post('/api/admin/settings', requireAdmin, (req, res) => {
  const { linkType, oldLink, newLink, rotate24hEnabled } = req.body || {};
  if (!['whatsapp','line','kakao'].includes(linkType)) {
    return res.status(400).json({ error: 'Invalid linkType' });
  }
  dbRun(
    `UPDATE settings SET link_type=?, old_link=?, new_link=?, rotate_24h_enabled=? WHERE id=1`,
    linkType, oldLink || '', newLink || '', rotate24hEnabled ? 1 : 0
  );
  res.json({ success: true });
});
app.post('/api/admin/change-password', requireAdmin, async (req, res) => {
  const { currentPassword, newPassword } = req.body || {};
  const s = dbGet(`SELECT * FROM settings WHERE id=1`);
  const ok = await bcrypt.compare(currentPassword || '', s.admin_password_hash);
  if (!ok) return res.status(400).json({ error: 'Current password incorrect' });
  if (!newPassword || newPassword.length < 8) {
    return res.status(400).json({ error: 'New password must be at least 8 characters' });
  }
  const hash = await bcrypt.hash(newPassword, 10);
  dbRun(`UPDATE settings SET admin_password_hash=? WHERE id=1`, hash);
  res.json({ success: true });
});
app.post('/api/admin/openai-key', requireAdmin, (req, res) => {
  const { apiKey } = req.body || {};
  if (!apiKey || !apiKey.startsWith('sk-')) return res.status(400).json({ error: 'Invalid API key' });
  dbRun(`UPDATE settings SET openai_api_key=? WHERE id=1`, apiKey);
  res.json({ success: true });
});

// Search
app.get('/api/tickers', (req, res) => {
  const q = (req.query.q || '').toString().trim().toUpperCase();
  if (!q) return res.json([]);
  const rows = dbAll(
    `SELECT symbol, name FROM tickers
     WHERE symbol LIKE ? OR UPPER(name) LIKE ?
     ORDER BY symbol LIMIT 20`,
    `%${q}%`, `%${q}%`
  );
  res.json(rows);
});

// Click + redirect logic
app.post('/api/click', (req, res) => {
  let { userId } = req.body || {};
  if (!userId || typeof userId !== 'string') {
    return res.status(400).json({ error: 'userId required' });
  }
  const s = dbGet(`SELECT link_type, old_link, new_link, rotate_24h_enabled FROM settings WHERE id=1`);
  const now = Date.now();
  const rec = dbGet(`SELECT * FROM user_clicks WHERE user_id=?`, userId);

  let redirectUrl = '';
  if (!rec) {
    redirectUrl = s.old_link || '';
    dbRun(`INSERT INTO user_clicks (user_id, last_click_at) VALUES (?, ?)`, userId, now);
  } else {
    const diff = now - rec.last_click_at;
    const within24h = diff < 24 * 3600 * 1000;
    if (within24h) {
      redirectUrl = s.old_link || '';
      dbRun(`UPDATE user_clicks SET last_click_at=? WHERE id=?`, now, rec.id);
    } else {
      if (s.rotate_24h_enabled) {
        redirectUrl = s.new_link || '';
      } else {
        redirectUrl = '';
      }
      dbRun(`UPDATE user_clicks SET last_click_at=? WHERE id=?`, now, rec.id);
    }
  }
  res.json({ redirectUrl });
});

// Analysis via OpenAI
app.post('/api/analyze', async (req, res) => {
  const { tickerOrName } = req.body || {};
  if (!tickerOrName || typeof tickerOrName !== 'string') {
    return res.status(400).json({ error: 'tickerOrName required' });
  }
  const s = dbGet(`SELECT openai_api_key FROM settings WHERE id=1`);
  if (!s || !s.openai_api_key) {
    return res.status(500).json({ error: 'OpenAI API key not configured' });
  }
  const prompt = `
You are an equity research assistant. Provide a concise diagnosis and investment analysis for the US stock: "${tickerOrName}".
Structure:
- Company overview
- Business model and key segments
- Recent fundamentals (revenue growth, margins, balance sheet signals) — if unknown, infer cautiously and state uncertainty
- Competitive landscape
- Valuation snapshot (multiples range; be explicit about assumptions and uncertainty)
- Catalysts and risks
- Time horizon view (3–12 months) with base/bull/bear scenarios
- Investment stance: Buy/Hold/Sell with confidence level
Keep it under 220 words. Avoid fabricating precise figures; use ranges and qualifiers when data is uncertain.
  `.trim();
  try {
    const resp = await fetch(OPENAI_BASE_URL, {
      method: 'POST',
      headers: { 'Authorization': `Bearer ${s.openai_api_key}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        model: 'gpt-4o-mini',
        messages: [
          { role: 'system', content: 'You are a concise, cautious equity research analyst.' },
          { role: 'user', content: prompt }
        ],
        temperature: 0.5
      })
    });
    if (!resp.ok) {
      const text = await resp.text();
      return res.status(500).json({ error: 'OpenAI API error', details: text.slice(0, 400) });
    }
    const data = await resp.json();
    const content = data.choices?.[0]?.message?.content || 'No content';
    res.json({ analysis: content });
  } catch (e) {
    res.status(500).json({ error: 'Request failed', details: e.message });
  }
});

app.get('/admin', (req, res) => res.sendFile(path.join(__dirname, 'public', 'admin.html')));
app.get('/api/health', (req, res) => res.json({ ok: true }));

// Seed tickers (optional)
app.post('/api/dev/seed-tickers', (req, res) => {
  const { items } = req.body || {};
  if (!Array.isArray(items)) return res.status(400).json({ error: 'items array required' });
  const insert = db.prepare(`INSERT INTO tickers (symbol, name) VALUES (?, ?)`);
  const tx = db.transaction((arr) => {
    for (const it of arr) {
      if (it.symbol && it.name) insert.run(it.symbol.toUpperCase(), it.name);
    }
  });
  try {
    tx(items);
    res.json({ success: true });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log('Server listening on http://localhost:' + PORT));
