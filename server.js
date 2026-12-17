require('dotenv').config();
const express = require('express');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const Database = require('better-sqlite3');

const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '64kb' }));
app.use(express.static(path.join(__dirname, 'public')));

const PORT = Number(process.env.PORT || 3000);
const IS_PROD = process.env.NODE_ENV === 'production';
const DEPOSIT_PREFIX = (process.env.DEPOSIT_PREFIX || 'NAP').toUpperCase();
const COOKIE_NAME = 'smm_sid';
const TERMINAL_STATUSES = ['completed', 'partial', 'canceled', 'failed'];

const db = new Database(process.env.DB_PATH || './smm.db');
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');
db.exec(fs.readFileSync(path.join(__dirname, 'schema.sql'), 'utf8'));

// ====== BẢO MẬT MẬT KHẨU & PHIÊN ĐĂNG NHẬP ======
function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${hash}`;
}

function verifyPassword(password, stored) {
  const [salt, keyHex] = String(stored || '').split(':');
  if (!salt || !keyHex) return false;
  const derived = crypto.scryptSync(password, salt, 64);
  const keyBuf = Buffer.from(keyHex, 'hex');
  return derived.length === keyBuf.length && crypto.timingSafeEqual(derived, keyBuf);
}

function sha256(val) {
  return crypto.createHash('sha256').update(String(val)).digest('hex');
}

function safeEqualText(a, b) {
  const ba = Buffer.from(String(a || ''));
  const bb = Buffer.from(String(b || ''));
  return ba.length > 0 && ba.length === bb.length && crypto.timingSafeEqual(ba, bb);
}

function parseCookies(header = '') {
  const cookies = {};
  header.split(';').forEach((part) => {
    const idx = part.indexOf('=');
    if (idx === -1) return;
    const key = part.slice(0, idx).trim();
    const raw = part.slice(idx + 1).trim();
    try {
      cookies[key] = decodeURIComponent(raw);
    } catch {
      cookies[key] = raw;
    }
  });
  return cookies;
}

function setSessionCookie(res, token) {
  const flags = [
    `${COOKIE_NAME}=${encodeURIComponent(token)}`,
    'HttpOnly',
    'SameSite=Lax',
    'Path=/',
    'Max-Age=604800',
  ];
  if (IS_PROD) flags.push('Secure');
  res.setHeader('Set-Cookie', flags.join('; '));
}

function clearSessionCookie(res) {
  const flags = [`${COOKIE_NAME}=`, 'HttpOnly', 'SameSite=Lax', 'Path=/', 'Max-Age=0'];
  if (IS_PROD) flags.push('Secure');
  res.setHeader('Set-Cookie', flags.join('; '));
}

function createSession(res, userId) {
  const token = crypto.randomBytes(32).toString('hex');
  db.prepare(
    `INSERT INTO sessions (token_hash, user_id, expires_at)
     VALUES (?, ?, datetime('now', '+7 days'))`
  ).run(sha256(token), userId);
  setSessionCookie(res, token);
}

function requireAuth(req, res, next) {
  const token = parseCookies(req.headers.cookie)[COOKIE_NAME];
  if (!token) return res.status(401).json({ error: 'Vui lòng đăng nhập.' });
  const row = db
    .prepare(
      `SELECT u.id, u.username, u.role, u.balance
       FROM sessions s
       JOIN users u ON u.id = s.user_id
       WHERE s.token_hash = ? AND s.expires_at > datetime('now')`
    )
    .get(sha256(token));
  if (!row) return res.status(401).json({ error: 'Phiên đăng nhập hết hạn.' });
  req.user = row;
  next();
}

function requireAdmin(req, res, next) {
  requireAuth(req, res, () => {
    if (req.user.role !== 'admin') {
      return res.status(403).json({ error: 'Không có quyền admin.' });
    }
    next();
  });
}

// Khởi tạo admin từ .env nếu chưa tồn tại
if (process.env.ADMIN_USERNAME && process.env.ADMIN_PASSWORD) {
  const existing = db.prepare('SELECT id FROM users WHERE username = ?').get(process.env.ADMIN_USERNAME);
  if (!existing) {
    db.prepare('INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)').run(
      process.env.ADMIN_USERNAME.trim().toLowerCase(),
      hashPassword(process.env.ADMIN_PASSWORD),
      'admin'
    );
    console.log('Đã khởi tạo tài khoản admin từ .env');
  }
}

// ====== ĐẤU NỐI API v2 SITE MẸ ======
async function callProvider(params) {
  const apiUrl = process.env.PROVIDER_API_URL;
  const apiKey = process.env.PROVIDER_API_KEY;
  if (!apiUrl || !apiKey) {
    return { ok: false, ambiguous: false, error: 'Chưa cấu hình API site mẹ trong .env' };
  }

  const body = new URLSearchParams({ key: apiKey, ...params });
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 15000);

  try {
    const res = await fetch(apiUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body,
      signal: ctrl.signal,
    });
    const text = await res.text();
    if (!res.ok) {
      return { ok: false, ambiguous: res.status >= 500, error: `HTTP ${res.status}` };
    }
    let data;
    try {
      data = JSON.parse(text);
    } catch {
      return { ok: false, ambiguous: true, error: 'Phản hồi không phải JSON hợp lệ' };
    }
    if (data && data.error) {
      return { ok: false, ambiguous: false, error: String(data.error) };
    }
    return { ok: true, data };
  } catch (err) {
    return { ok: false, ambiguous: true, error: err.message };
  } finally {
    clearTimeout(timer);
  }
}

// ====== TRANSACTION ĐẶT ĐƠN & HOÀN TIỀN AN TOÀN ======
const reserveOrderTx = db.transaction((userId, serviceId, link, quantity) => {
  const service = db
    .prepare('SELECT * FROM services WHERE id = ? AND active = 1')
    .get(serviceId);
  if (!service) return { error: 'Dịch vụ không tồn tại hoặc đã tắt.', status: 404 };
  if (quantity < service.min_qty || quantity > service.max_qty) {
    return {
      error: `Số lượng phải từ ${service.min_qty} đến ${service.max_qty}.`,
      status: 400,
    };
  }

  const charge = Math.ceil((quantity * service.price_per_1000) / 1000);
  const debit = db
    .prepare('UPDATE users SET balance = balance - ? WHERE id = ? AND balance >= ?')
    .run(charge, userId, charge);
  if (debit.changes !== 1) {
    return { error: 'Số dư không đủ.', status: 400 };
  }

  const ins = db
    .prepare(
      `INSERT INTO orders (user_id, service_id, link, quantity, charge, status)
       VALUES (?, ?, ?, ?, ?, 'submitting')`
    )
    .run(userId, service.id, link, quantity, charge);

  db.prepare(
    'INSERT INTO ledger (user_id, order_id, amount, reason) VALUES (?, ?, ?, ?)'
  ).run(userId, ins.lastInsertRowid, -charge, 'order_debit');

  return { orderId: ins.lastInsertRowid, service, charge };
});

const settleRefundTx = db.transaction((orderId, targetStatus, refundAmount, reason, remains = null, allowedCurrent = null) => {
  const order = db.prepare('SELECT * FROM orders WHERE id = ?').get(orderId);
  if (!order) return false;

  if (allowedCurrent) {
    if (!allowedCurrent.includes(order.status)) return false;
  } else if (TERMINAL_STATUSES.includes(order.status)) {
    return false;
  }

  const maxRefundable = Math.max(0, order.charge - order.refunded_amount);
  const actualRefund = Math.min(Math.max(0, refundAmount), maxRefundable);

  const placeholders = allowedCurrent
    ? `status IN (${allowedCurrent.map(() => '?').join(',')})`
    : `status NOT IN (${TERMINAL_STATUSES.map(() => '?').join(',')})`;
  const params = allowedCurrent ? allowedCurrent : TERMINAL_STATUSES;

  const upd = db
    .prepare(
      `UPDATE orders
       SET status = ?, refunded_amount = refunded_amount + ?, remains = COALESCE(?, remains),
           last_error = ?, updated_at = datetime('now')
       WHERE id = ? AND ${placeholders}`
    )
    .run(targetStatus, actualRefund, remains, reason || null, orderId, ...params);

  if (upd.changes !== 1) return false;

  if (actualRefund > 0) {
    db.prepare('UPDATE users SET balance = balance + ? WHERE id = ?').run(actualRefund, order.user_id);
    db.prepare(
      'INSERT INTO ledger (user_id, order_id, amount, reason) VALUES (?, ?, ?, ?)'
    ).run(order.user_id, orderId, actualRefund, reason || 'order_refund');
  }
  return true;
});

// ====== API AUTH ======
app.post('/api/auth/register', (req, res) => {
  const username = String(req.body.username || '').trim().toLowerCase();
  const password = String(req.body.password || '');
  if (!/^[a-z0-9_]{3,24}$/.test(username)) {
    return res.status(400).json({ error: 'Username 3-24 ký tự (a-z, 0-9, _).' });
  }
  if (password.length < 6) {
    return res.status(400).json({ error: 'Mật khẩu tối thiểu 6 ký tự.' });
  }
  try {
    const ins = db
      .prepare('INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)')
      .run(username, hashPassword(password), 'user');
    createSession(res, ins.lastInsertRowid);
    res.status(201).json({ ok: true });
  } catch (err) {
    if (err.code === 'SQLITE_CONSTRAINT_UNIQUE') {
      return res.status(409).json({ error: 'Username đã tồn tại.' });
    }
    res.status(500).json({ error: 'Lỗi hệ thống.' });
  }
});

app.post('/api/auth/login', (req, res) => {
  const username = String(req.body.username || '').trim().toLowerCase();
  const password = String(req.body.password || '');
  const user = db.prepare('SELECT * FROM users WHERE username = ?').get(username);
  if (!user || !verifyPassword(password, user.password_hash)) {
    return res.status(401).json({ error: 'Sai tài khoản hoặc mật khẩu.' });
  }
  createSession(res, user.id);
  res.json({ ok: true });
});

app.post('/api/auth/logout', (req, res) => {
  const token = parseCookies(req.headers.cookie)[COOKIE_NAME];
  if (token) db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(sha256(token));
  clearSessionCookie(res);
  res.json({ ok: true });
});

app.get('/api/me', requireAuth, (req, res) => {
  res.json({
    ...req.user,
    deposit_syntax: `${DEPOSIT_PREFIX}${req.user.id}`,
  });
});

// ====== API DỊCH VỤ & ĐƠN HÀNG ======
app.get('/api/services', (req, res) => {
  const rows = db
    .prepare(
      `SELECT id, platform, name, price_per_1000, min_qty, max_qty, note
       FROM services WHERE active = 1 ORDER BY platform, id`
    )
    .all();
  res.json(rows);
});

app.get('/api/orders', requireAuth, (req, res) => {
  const rows = db
    .prepare(
      `SELECT o.id, s.platform, s.name AS service_name, o.link, o.quantity, o.charge,
              o.refunded_amount, o.remains, o.status, o.created_at
       FROM orders o
       JOIN services s ON s.id = o.service_id
       WHERE o.user_id = ?
       ORDER BY o.id DESC
       LIMIT 100`
    )
    .all(req.user.id);
  res.json(rows);
});

app.post('/api/orders', requireAuth, async (req, res) => {
  const serviceId = parseInt(req.body.service_id, 10);
  const quantity = parseInt(req.body.quantity, 10);
  const link = String(req.body.link || '').trim();

  if (!Number.isInteger(serviceId) || serviceId <= 0) {
    return res.status(400).json({ error: 'Dịch vụ không hợp lệ.' });
  }
  if (!Number.isInteger(quantity) || quantity <= 0) {
    return res.status(400).json({ error: 'Số lượng phải là số nguyên dương.' });
  }
  try {
    const u = new URL(link);
    if (!['http:', 'https:'].includes(u.protocol)) throw new Error('bad');
  } catch {
    return res.status(400).json({ error: 'Link phải bắt đầu bằng http:// hoặc https://.' });
  }

  // Pha 1: Trừ tiền nguyên tử trong DB trước khi gọi mạng
  const reserved = reserveOrderTx.immediate(req.user.id, serviceId, link, quantity);
  if (reserved.error) return res.status(reserved.status).json({ error: reserved.error });

  // Pha 2: Đẩy đơn sang site mẹ
  const apiRes = await callProvider({
    action: 'add',
    service: String(reserved.service.provider_service_id),
    link,
    quantity: String(quantity),
  });

  if (apiRes.ok && apiRes.data && apiRes.data.order) {
    db.prepare(
      `UPDATE orders SET provider_order_id = ?, status = 'pending', updated_at = datetime('now')
       WHERE id = ?`
    ).run(String(apiRes.data.order), reserved.orderId);
    return res.status(201).json({
      id: reserved.orderId,
      status: 'pending',
      charge: reserved.charge,
    });
  }

  if (!apiRes.ok && !apiRes.ambiguous) {
    settleRefundTx.immediate(
      reserved.orderId,
      'failed',
      reserved.charge,
      `Site mẹ từ chối: ${apiRes.error}`,
      null,
      ['submitting']
    );
    return res.status(502).json({ error: 'Site mẹ từ chối đơn. Đã tự hoàn tiền về ví.' });
  }

  // Trạng thái mơ hồ (timeout/5xx): giữ needs_review để admin đối soát, tránh hoàn đúp
  db.prepare(
    `UPDATE orders SET status = 'needs_review', last_error = ?, updated_at = datetime('now')
     WHERE id = ?`
  ).run(apiRes.error || 'Thiếu mã đơn từ site mẹ', reserved.orderId);
  return res.status(202).json({
    id: reserved.orderId,
    status: 'needs_review',
    message: 'Đơn đang chờ admin đối soát kết nối site mẹ.',
  });
});

// ====== WEBHOOK NẠP TIỀN TỰ ĐỘNG (IDEMPOTENT) ======
const processDepositTx = db.transaction((providerTxId, userId, amount, content) => {
  const user = db.prepare('SELECT id FROM users WHERE id = ?').get(userId);
  if (!user) return { ok: false, reason: 'Không tìm thấy user.' };

  try {
    db.prepare(
      `INSERT INTO transactions (provider_tx_id, user_id, amount, content)
       VALUES (?, ?, ?, ?)`
    ).run(providerTxId, userId, amount, content);
  } catch (err) {
    if (err.code === 'SQLITE_CONSTRAINT_UNIQUE') return { ok: true, duplicate: true };
    throw err;
  }

  db.prepare('UPDATE users SET balance = balance + ? WHERE id = ?').run(amount, userId);
  db.prepare('INSERT INTO ledger (user_id, amount, reason) VALUES (?, ?, ?)').run(
    userId,
    amount,
    `deposit:${providerTxId}`
  );
  return { ok: true, duplicate: false };
});

app.post('/api/webhooks/bank', (req, res) => {
  const secret = process.env.WEBHOOK_SECRET;
  if (!secret || !safeEqualText(req.headers['x-webhook-secret'], secret)) {
    return res.status(401).json({ error: 'Unauthorized webhook' });
  }

  // Ánh xạ lại tên trường JSON theo dịch vụ trung gian ngân hàng bạn dùng
  const txId = String(req.body.tx_id || '').trim();
  const amount = Number(req.body.amount);
  const content = String(req.body.content || '').trim();

  if (!txId || !Number.isInteger(amount) || amount <= 0) {
    return res.status(400).json({ error: 'Dữ liệu giao dịch không hợp lệ.' });
  }

  const re = new RegExp(`${DEPOSIT_PREFIX}(\\d+)`, 'i');
  const match = content.match(re);
  if (!match) {
    return res.json({ ok: true, ignored: true, reason: 'Không khớp cú pháp nạp tiền.' });
  }

  const userId = parseInt(match[1], 10);
  const result = processDepositTx.immediate(txId, userId, amount, content);
  res.json(result);
});

// ====== API ADMIN ======
app.post('/api/admin/services', requireAdmin, (req, res) => {
  const { platform, name, provider_service_id, price_per_1000, min_qty, max_qty, note } = req.body;
  const price = parseInt(price_per_1000, 10);
  const minQ = parseInt(min_qty, 10);
  const maxQ = parseInt(max_qty, 10);
  if (!platform || !name || !provider_service_id || price <= 0 || minQ <= 0 || maxQ < minQ) {
    return res.status(400).json({ error: 'Thông tin dịch vụ không hợp lệ.' });
  }
  const ins = db
    .prepare(
      `INSERT INTO services (platform, name, provider_service_id, price_per_1000, min_qty, max_qty, note)
       VALUES (?, ?, ?, ?, ?, ?, ?)`
    )
    .run(String(platform), String(name), String(provider_service_id), price, minQ, maxQ, String(note || ''));
  res.status(201).json({ id: ins.lastInsertRowid });
});

app.get('/api/admin/orders', requireAdmin, (req, res) => {
  const rows = db
    .prepare(
      `SELECT o.*, u.username, s.name AS service_name
       FROM orders o
       JOIN users u ON u.id = o.user_id
       JOIN services s ON s.id = o.service_id
       ORDER BY o.id DESC LIMIT 200`
    )
    .all();
  res.json(rows);
});

app.post('/api/admin/orders/:id/refund', requireAdmin, (req, res) => {
  const orderId = parseInt(req.params.id, 10);
  const order = db.prepare('SELECT * FROM orders WHERE id = ?').get(orderId);
  if (!order) return res.status(404).json({ error: 'Không tìm thấy đơn.' });
  const ok = settleRefundTx.immediate(orderId, 'canceled', order.charge, 'admin_manual_refund', null, ['needs_review']);
  if (!ok) return res.status(409).json({ error: 'Chỉ hoàn thủ công đơn đang ở trạng thái needs_review.' });
  res.json({ ok: true });
});

app.post('/api/admin/users/:id/adjust-balance', requireAdmin, (req, res) => {
  const userId = parseInt(req.params.id, 10);
  const delta = parseInt(req.body.delta, 10);
  const reason = String(req.body.reason || 'admin_adjust');
  if (!Number.isInteger(delta) || delta === 0) {
    return res.status(400).json({ error: 'Số tiền điều chỉnh không hợp lệ.' });
  }
  try {
    const upd = db.transaction(() => {
      const r = db.prepare('UPDATE users SET balance = balance + ? WHERE id = ?').run(delta, userId);
      if (r.changes !== 1) return false;
      db.prepare('INSERT INTO ledger (user_id, amount, reason) VALUES (?, ?, ?)').run(userId, delta, reason);
      return true;
    }).immediate();
    if (!upd) return res.status(404).json({ error: 'Không tìm thấy user.' });
    res.json({ ok: true });
  } catch {
    res.status(400).json({ error: 'Không thể làm âm số dư.' });
  }
});

app.get('/api/admin/provider-balance', requireAdmin, async (req, res) => {
  const apiRes = await callProvider({ action: 'balance' });
  if (!apiRes.ok) return res.status(502).json({ error: apiRes.error });
  res.json(apiRes.data);
});

// ====== CRON ĐỒNG BỘ TRẠNG THÁI ĐƠN ======
let isSyncing = false;
async function syncOrders() {
  if (isSyncing) return;
  isSyncing = true;
  try {
    const orders = db
      .prepare(
        `SELECT id, provider_order_id, quantity, charge, refunded_amount, status
         FROM orders
         WHERE status IN ('pending', 'in_progress', 'processing') AND provider_order_id IS NOT NULL
         LIMIT 50`
      )
      .all();

    for (const order of orders) {
      const res = await callProvider({ action: 'status', order: order.provider_order_id });
      if (!res.ok || !res.data || !res.data.status) continue;

      const rawStatus = String(res.data.status).toLowerCase();
      const remainsRaw = parseInt(res.data.remains, 10);
      const remains = Number.isFinite(remainsRaw)
        ? Math.max(0, Math.min(order.quantity, remainsRaw))
        : null;

      if (rawStatus === 'completed') {
        db.prepare(
          `UPDATE orders SET status = 'completed', remains = 0, updated_at = datetime('now')
           WHERE id = ? AND status NOT IN ('completed','partial','canceled','failed')`
        ).run(order.id);
      } else if (rawStatus === 'canceled' || rawStatus === 'cancelled' || rawStatus === 'refunded') {
        settleRefundTx.immediate(order.id, 'canceled', order.charge, 'provider_canceled', remains);
      } else if (rawStatus === 'partial') {
        const refund = remains !== null ? Math.floor((order.charge * remains) / order.quantity) : 0;
        settleRefundTx.immediate(order.id, 'partial', refund, 'provider_partial', remains);
      } else if (rawStatus === 'in progress') {
        db.prepare(`UPDATE orders SET status = 'in_progress', remains = ?, updated_at = datetime('now') WHERE id = ?`).run(remains, order.id);
      } else if (rawStatus === 'processing') {
        db.prepare(`UPDATE orders SET status = 'processing', remains = ?, updated_at = datetime('now') WHERE id = ?`).run(remains, order.id);
      }
    }
  } catch (err) {
    console.error('Lỗi syncOrders:', err.message);
  } finally {
    isSyncing = false;
  }
}

const syncMs = Number(process.env.SYNC_INTERVAL_MS || 60000);
if (syncMs >= 10000) setInterval(syncOrders, syncMs);

app.listen(PORT, () => console.log(`SMM Panel chạy tại http://localhost:${PORT}`));
