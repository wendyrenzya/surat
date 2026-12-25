import { Hono, type Context } from 'hono';
import PostalMime from 'postal-mime';

type Bindings = {
  DB: D1Database;
  ATTACHMENTS: R2Bucket;
  ASSETS: Fetcher;
  BREVO_API_KEY: string;
};

type User = { email: string; is_admin: boolean };
type AppEnv = { Bindings: Bindings; Variables: { user: User } };
type AppContext = Context<AppEnv>;

const app = new Hono<AppEnv>();

const SESSION_TTL_MS = 30 * 24 * 60 * 60 * 1000; // 30 hari
const PBKDF2_ITERATIONS = 100_000;

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes).map((b) => b.toString(16).padStart(2, '0')).join('');
}

function hexToBytes(hex: string): Uint8Array {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(hex.substr(i * 2, 2), 16);
  return bytes;
}

async function hashPassword(password: string, saltHex?: string): Promise<{ salt: string; hash: string }> {
  const salt = saltHex ? hexToBytes(saltHex) : crypto.getRandomValues(new Uint8Array(16));
  const keyMaterial = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, [
    'deriveBits',
  ]);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt: salt as BufferSource, iterations: PBKDF2_ITERATIONS, hash: 'SHA-256' },
    keyMaterial,
    256
  );
  return { salt: bytesToHex(salt), hash: bytesToHex(new Uint8Array(bits)) };
}

function timingSafeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

async function verifyPassword(password: string, saltHex: string, expectedHashHex: string): Promise<boolean> {
  const { hash } = await hashPassword(password, saltHex);
  return timingSafeEqual(hash, expectedHashHex);
}

function normalizeEmail(email: string): string {
  return email.trim().toLowerCase();
}

function escapeHtml(s: string): string {
  const map: Record<string, string> = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
  return s.replace(/[&<>"']/g, (m) => map[m]);
}

function buildSignatureHtml(signature: string, showLogo: boolean, origin: string): string {
  const parts: string[] = [];
  if (signature.trim()) {
    parts.push(
      `<div style="margin-top:16px;padding-top:12px;border-top:1px solid #e2e8f0;font-family:-apple-system,Segoe UI,Roboto,sans-serif;font-size:13px;color:#0b1c37;white-space:pre-wrap;">${escapeHtml(signature)}</div>`
    );
  }
  if (showLogo) {
    parts.push(`<img src="${origin}/logo-signature.png" alt="Logo" style="height:32px;margin-top:8px;border:0;display:block;">`);
  }
  return parts.join('');
}

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

// --- Auth: session token (D1) per user, dikirim via header Authorization atau ?token= ---
app.use('/api/*', async (c, next) => {
  if (c.req.path === '/api/login') return next();

  const auth = c.req.header('Authorization');
  const bearer = auth?.startsWith('Bearer ') ? auth.slice(7) : undefined;
  // link <a href> (mis. download attachment) tidak bisa kirim header, jadi terima token via query juga
  const token = bearer || c.req.query('token');
  if (!token) return c.json({ error: 'unauthorized' }, 401);

  const session = await c.env.DB.prepare('SELECT email, expires_at FROM sessions WHERE token = ?')
    .bind(token)
    .first<{ email: string; expires_at: number }>();
  if (!session || session.expires_at < Date.now()) {
    return c.json({ error: 'unauthorized' }, 401);
  }

  const user = await c.env.DB.prepare('SELECT email, is_admin FROM users WHERE email = ?')
    .bind(session.email)
    .first<{ email: string; is_admin: number }>();
  if (!user) return c.json({ error: 'unauthorized' }, 401);

  c.set('user', { email: user.email, is_admin: !!user.is_admin });
  await next();
});

function requireAdmin(c: AppContext): Response | null {
  const user = c.get('user') as User;
  if (!user.is_admin) return c.json({ error: 'forbidden' }, 403);
  return null;
}

// --- Login ---
app.post('/api/login', async (c) => {
  const body = await c.req.json<{ email?: string; password?: string }>();
  if (!body.email || !body.password) {
    return c.json({ error: 'email dan password wajib diisi' }, 400);
  }
  const email = normalizeEmail(body.email);

  const user = await c.env.DB.prepare('SELECT email, password_hash, salt, is_admin FROM users WHERE email = ?')
    .bind(email)
    .first<{ email: string; password_hash: string; salt: string; is_admin: number }>();
  if (!user || !(await verifyPassword(body.password, user.salt, user.password_hash))) {
    return c.json({ error: 'email atau password salah' }, 401);
  }

  const token = bytesToHex(crypto.getRandomValues(new Uint8Array(32)));
  await c.env.DB.prepare('INSERT INTO sessions (token, email, expires_at) VALUES (?, ?, ?)')
    .bind(token, user.email, Date.now() + SESSION_TTL_MS)
    .run();

  return c.json({ token, email: user.email, is_admin: !!user.is_admin });
});

app.post('/api/logout', async (c) => {
  const auth = c.req.header('Authorization');
  const token = auth?.startsWith('Bearer ') ? auth.slice(7) : undefined;
  if (token) await c.env.DB.prepare('DELETE FROM sessions WHERE token = ?').bind(token).run();
  return c.json({ ok: true });
});

app.get('/api/me', async (c) => {
  const user = c.get('user') as User;
  return c.json(user);
});

// --- Ganti password sendiri ---
app.put('/api/me/password', async (c) => {
  const user = c.get('user') as User;
  const body = await c.req.json<{ current_password?: string; new_password?: string }>();
  if (!body.current_password || !body.new_password) {
    return c.json({ error: 'password lama dan baru wajib diisi' }, 400);
  }
  if (body.new_password.length < 8) {
    return c.json({ error: 'password baru minimal 8 karakter' }, 400);
  }

  const row = await c.env.DB.prepare('SELECT password_hash, salt FROM users WHERE email = ?')
    .bind(user.email)
    .first<{ password_hash: string; salt: string }>();
  if (!row || !(await verifyPassword(body.current_password, row.salt, row.password_hash))) {
    return c.json({ error: 'password lama salah' }, 401);
  }

  const { salt, hash } = await hashPassword(body.new_password);
  await c.env.DB.prepare('UPDATE users SET password_hash = ?, salt = ? WHERE email = ?')
    .bind(hash, salt, user.email)
    .run();

  return c.json({ ok: true });
});

// --- Tanda tangan email, per user ---
app.get('/api/me/signature', async (c) => {
  const user = c.get('user') as User;
  const row = await c.env.DB.prepare('SELECT signature, signature_show_logo FROM users WHERE email = ?')
    .bind(user.email)
    .first<{ signature: string; signature_show_logo: number }>();
  return c.json({ signature: row?.signature || '', show_logo: row ? !!row.signature_show_logo : true });
});

app.put('/api/me/signature', async (c) => {
  const user = c.get('user') as User;
  const body = await c.req.json<{ signature?: string; show_logo?: boolean }>();
  const signature = (body.signature || '').slice(0, 2000);
  await c.env.DB.prepare('UPDATE users SET signature = ?, signature_show_logo = ? WHERE email = ?')
    .bind(signature, body.show_logo === false ? 0 : 1, user.email)
    .run();
  return c.json({ ok: true });
});

// --- Admin: kelola user (khusus is_admin) ---
app.get('/api/admin/users', async (c) => {
  const forbidden = requireAdmin(c);
  if (forbidden) return forbidden;

  const { results } = await c.env.DB.prepare(
    'SELECT email, is_admin, created_at FROM users ORDER BY created_at ASC'
  ).all();
  return c.json(results);
});

app.post('/api/admin/users', async (c) => {
  const forbidden = requireAdmin(c);
  if (forbidden) return forbidden;

  const body = await c.req.json<{ email?: string; password?: string; is_admin?: boolean }>();
  if (!body.email || !body.password) {
    return c.json({ error: 'email dan password wajib diisi' }, 400);
  }
  const email = normalizeEmail(body.email);
  if (!EMAIL_RE.test(email)) return c.json({ error: 'email tidak valid' }, 400);
  if (body.password.length < 8) return c.json({ error: 'password minimal 8 karakter' }, 400);

  const existing = await c.env.DB.prepare('SELECT email FROM users WHERE email = ?').bind(email).first();
  if (existing) return c.json({ error: 'user sudah ada' }, 409);

  const { salt, hash } = await hashPassword(body.password);
  await c.env.DB.prepare(
    'INSERT INTO users (email, password_hash, salt, is_admin, created_at) VALUES (?, ?, ?, ?, ?)'
  ).bind(email, hash, salt, body.is_admin ? 1 : 0, Date.now()).run();

  return c.json({ ok: true });
});

app.delete('/api/admin/users/:email', async (c) => {
  const forbidden = requireAdmin(c);
  if (forbidden) return forbidden;

  const target = normalizeEmail(c.req.param('email'));
  const requester = c.get('user') as User;
  if (target === requester.email) {
    return c.json({ error: 'tidak bisa hapus akun sendiri' }, 400);
  }

  await c.env.DB.prepare('DELETE FROM sessions WHERE email = ?').bind(target).run();
  const res = await c.env.DB.prepare('DELETE FROM users WHERE email = ?').bind(target).run();
  if (res.meta.changes === 0) return c.json({ error: 'user tidak ditemukan' }, 404);

  return c.json({ ok: true });
});

app.put('/api/admin/users/:email/password', async (c) => {
  const forbidden = requireAdmin(c);
  if (forbidden) return forbidden;

  const target = normalizeEmail(c.req.param('email'));
  const body = await c.req.json<{ password?: string }>();
  if (!body.password || body.password.length < 8) {
    return c.json({ error: 'password minimal 8 karakter' }, 400);
  }

  const { salt, hash } = await hashPassword(body.password);
  const res = await c.env.DB.prepare('UPDATE users SET password_hash = ?, salt = ? WHERE email = ?')
    .bind(hash, salt, target)
    .run();
  if (res.meta.changes === 0) return c.json({ error: 'user tidak ditemukan' }, 404);

  await c.env.DB.prepare('DELETE FROM sessions WHERE email = ?').bind(target).run();
  return c.json({ ok: true });
});

// --- List email per folder, khusus milik user yang login ---
app.get('/api/emails', async (c) => {
  const user = c.get('user') as User;
  const folder = c.req.query('folder') || 'inbox';
  const addressColumn = folder === 'sent' ? 'from_address' : 'to_address';

  const { results } = await c.env.DB.prepare(
    `SELECT id, from_address, from_name, to_address, subject, is_read, received_at,
            (SELECT COUNT(*) FROM attachments a WHERE a.email_id = emails.id) AS attachment_count
     FROM emails WHERE folder = ? AND ${addressColumn} = ? ORDER BY received_at DESC LIMIT 200`
  ).bind(folder, user.email).all();
  return c.json(results);
});

// --- Address book: orang yang pernah kirim ke, atau pernah dikirimi, oleh user ini ---
app.get('/api/contacts', async (c) => {
  const user = c.get('user') as User;

  const { results: inboxRows } = await c.env.DB.prepare(
    `SELECT from_address, from_name, MAX(received_at) as last FROM emails
     WHERE folder = 'inbox' AND to_address = ? GROUP BY from_address`
  ).bind(user.email).all<{ from_address: string; from_name: string; last: number }>();

  const { results: sentRows } = await c.env.DB.prepare(
    `SELECT to_address, MAX(received_at) as last FROM emails
     WHERE folder = 'sent' AND from_address = ? GROUP BY to_address`
  ).bind(user.email).all<{ to_address: string; last: number }>();

  const contacts = new Map<string, { email: string; name: string; last: number }>();
  for (const r of inboxRows) {
    const email = normalizeEmail(r.from_address || '');
    if (!email || email === user.email) continue;
    const prev = contacts.get(email);
    if (!prev || r.last > prev.last) contacts.set(email, { email, name: r.from_name || '', last: r.last });
  }
  for (const r of sentRows) {
    for (const raw of (r.to_address || '').split(',')) {
      const email = normalizeEmail(raw);
      if (!email || email === user.email) continue;
      const prev = contacts.get(email);
      if (!prev || r.last > prev.last) contacts.set(email, { email, name: prev?.name || '', last: r.last });
    }
  }

  const list = [...contacts.values()].sort((a, b) => b.last - a.last).slice(0, 200);
  return c.json(list);
});

async function loadOwnedEmail(c: AppContext, id: string) {
  const user = c.get('user') as User;
  const email = await c.env.DB.prepare('SELECT * FROM emails WHERE id = ?').bind(id).first<{
    to_address: string;
    from_address: string;
  }>();
  if (!email) return null;
  if (email.to_address !== user.email && email.from_address !== user.email) return null;
  return email;
}

// --- Detail satu email + daftar attachment ---
app.get('/api/emails/:id', async (c) => {
  const id = c.req.param('id');
  const email = await loadOwnedEmail(c, id);
  if (!email) return c.json({ error: 'not found' }, 404);

  await c.env.DB.prepare('UPDATE emails SET is_read = 1 WHERE id = ?').bind(id).run();

  const { results: attachments } = await c.env.DB.prepare(
    'SELECT id, filename, content_type, size FROM attachments WHERE email_id = ?'
  ).bind(id).all();

  return c.json({ ...email, attachments });
});

// --- Hapus email + attachment terkait ---
app.delete('/api/emails/:id', async (c) => {
  const id = c.req.param('id');
  const email = await loadOwnedEmail(c, id);
  if (!email) return c.json({ error: 'not found' }, 404);

  const { results: attachments } = await c.env.DB.prepare(
    'SELECT r2_key FROM attachments WHERE email_id = ?'
  ).bind(id).all<{ r2_key: string }>();

  for (const a of attachments) {
    await c.env.ATTACHMENTS.delete(a.r2_key);
  }
  await c.env.DB.prepare('DELETE FROM attachments WHERE email_id = ?').bind(id).run();
  await c.env.DB.prepare('DELETE FROM emails WHERE id = ?').bind(id).run();

  return c.json({ ok: true });
});

// --- Download attachment dari R2 ---
app.get('/api/attachments/:id', async (c) => {
  const id = c.req.param('id');
  const user = c.get('user') as User;
  const att = await c.env.DB.prepare(
    `SELECT a.*, e.to_address, e.from_address FROM attachments a
     JOIN emails e ON e.id = a.email_id WHERE a.id = ?`
  ).bind(id).first<{
    r2_key: string;
    filename: string;
    content_type: string;
    to_address: string;
    from_address: string;
  }>();
  if (!att || (att.to_address !== user.email && att.from_address !== user.email)) {
    return c.json({ error: 'not found' }, 404);
  }

  const obj = await c.env.ATTACHMENTS.get(att.r2_key);
  if (!obj) return c.json({ error: 'file missing on storage' }, 404);

  const safeFilename = att.filename.replace(/[\r\n"]/g, '_');
  return new Response(obj.body, {
    headers: {
      'Content-Type': att.content_type || 'application/octet-stream',
      'Content-Disposition': `attachment; filename="${safeFilename}"`,
    },
  });
});

// --- Link publik lampiran keluar (id acak sulit ditebak), dipakai Brevo untuk mengambil file ---
app.get('/f/:id/:name', async (c) => {
  const id = c.req.param('id');
  if (!/^[0-9a-f-]{36}$/.test(id)) return c.json({ error: 'not found' }, 404);
  const name = c.req.param('name');
  const obj = await c.env.ATTACHMENTS.get(`outbound/${id}/${name}`);
  if (!obj) return c.json({ error: 'not found' }, 404);
  return new Response(obj.body, {
    headers: {
      'Content-Type': obj.httpMetadata?.contentType || 'application/octet-stream',
      'Content-Disposition': `attachment; filename="${name.replace(/[\r\n"]/g, '_')}"`,
    },
  });
});

// --- Kirim email lewat Brevo, selalu atas nama user yang login ---
app.post('/api/send', async (c) => {
  const user = c.get('user') as User;
  let body: { to: string; subject: string; text?: string; from_name?: string };
  let files: File[] = [];
  if ((c.req.header('content-type') || '').includes('multipart/form-data')) {
    const fd = await c.req.formData();
    body = {
      to: String(fd.get('to') || ''),
      subject: String(fd.get('subject') || ''),
      text: String(fd.get('text') || ''),
      from_name: fd.get('from_name') ? String(fd.get('from_name')) : undefined,
    };
    files = (fd.getAll('files') as unknown as (string | File)[]).filter((f): f is File => typeof f !== 'string' && f.size > 0);
  } else {
    body = await c.req.json();
  }

  if (!body.to || !body.subject) {
    return c.json({ error: 'kepada dan subjek wajib diisi' }, 400);
  }

  const recipients = body.to
    .split(/[,;]/)
    .map((s) => s.trim())
    .filter(Boolean);
  if (recipients.length === 0 || !recipients.every((r) => EMAIL_RE.test(r))) {
    return c.json({ error: 'alamat "kepada" tidak valid' }, 400);
  }

  const sig = await c.env.DB.prepare('SELECT signature, signature_show_logo FROM users WHERE email = ?')
    .bind(user.email)
    .first<{ signature: string; signature_show_logo: number }>();
  const signature = sig?.signature || '';
  const showLogo = sig ? !!sig.signature_show_logo : true;
  const origin = new URL(c.req.url).origin;

  // lampiran: simpan ke R2, Brevo mengambilnya lewat link /f/<id>/<nama>
  const attachmentsOut: { url: string; name: string }[] = [];
  const savedFiles: { id: string; name: string; type: string; size: number; key: string }[] = [];
  for (const f of files) {
    const id = crypto.randomUUID();
    const safe = f.name.replace(/[^\w.\-]+/g, '_') || 'file';
    const key = `outbound/${id}/${safe}`;
    await c.env.ATTACHMENTS.put(key, await f.arrayBuffer(), { httpMetadata: { contentType: f.type } });
    attachmentsOut.push({ url: `${origin}/f/${id}/${encodeURIComponent(safe)}`, name: safe });
    savedFiles.push({ id, name: safe, type: f.type, size: f.size, key });
  }

  const bodyText = body.text || '';
  const textContent = signature ? `${bodyText}\n\n${signature}` : bodyText;
  const bodyHtml =
    `<div style="white-space:pre-wrap;font-family:-apple-system,Segoe UI,Roboto,sans-serif;font-size:14px;color:#0b1c37;">${escapeHtml(bodyText)}</div>` +
    buildSignatureHtml(signature, showLogo, origin);

  const res = await fetch('https://api.brevo.com/v3/smtp/email', {
    method: 'POST',
    headers: {
      'api-key': c.env.BREVO_API_KEY,
      'Content-Type': 'application/json',
      Accept: 'application/json',
    },
    body: JSON.stringify({
      sender: { name: body.from_name || user.email, email: user.email },
      to: recipients.map((email) => ({ email })),
      subject: body.subject,
      textContent,
      htmlContent: bodyHtml,
      ...(attachmentsOut.length ? { attachment: attachmentsOut } : {}),
    }),
  });

  if (!res.ok) {
    const detail = await res.text();
    return c.json({ error: 'gagal kirim', detail }, 502);
  }

  const data = await res.json<{ messageId: string }>();

  // simpan salinan ke folder "sent"
  const sentId = crypto.randomUUID();
  await c.env.DB.prepare(
    `INSERT INTO emails (id, folder, from_address, from_name, to_address, subject, body_text, body_html, is_read, received_at)
     VALUES (?, 'sent', ?, ?, ?, ?, ?, ?, 1, ?)`
  ).bind(
    sentId,
    user.email,
    body.from_name || user.email,
    recipients.join(', '),
    body.subject,
    textContent,
    bodyHtml,
    Date.now()
  ).run();

  for (const f of savedFiles) {
    await c.env.DB.prepare(
      'INSERT INTO attachments (id, email_id, filename, content_type, size, r2_key) VALUES (?, ?, ?, ?, ?, ?)'
    ).bind(f.id, sentId, f.name, f.type, f.size, f.key).run();
  }

  return c.json({ ok: true, messageId: data.messageId });
});

export default {
  fetch: app.fetch,

  // --- Dipanggil Cloudflare Email Routing saat ada email masuk ---
  async email(message: ForwardableEmailMessage, env: Bindings) {
    const raw = await new Response(message.raw).arrayBuffer();
    const parsed = await PostalMime.parse(raw);

    const emailId = crypto.randomUUID();

    await env.DB.prepare(
      `INSERT INTO emails (id, folder, from_address, from_name, to_address, subject, body_text, body_html, is_read, received_at, raw_size)
       VALUES (?, 'inbox', ?, ?, ?, ?, ?, ?, 0, ?, ?)`
    ).bind(
      emailId,
      message.from,
      parsed.from?.name || '',
      normalizeEmail(message.to),
      parsed.subject || '(tanpa subjek)',
      parsed.text || '',
      parsed.html || '',
      Date.now(),
      raw.byteLength
    ).run();

    for (const att of parsed.attachments || []) {
      const attId = crypto.randomUUID();
      const safeName = att.filename || 'attachment';
      const key = `${emailId}/${attId}-${safeName}`;
      const content = att.content as ArrayBuffer;

      await env.ATTACHMENTS.put(key, content);

      await env.DB.prepare(
        `INSERT INTO attachments (id, email_id, filename, content_type, size, r2_key)
         VALUES (?, ?, ?, ?, ?, ?)`
      ).bind(attId, emailId, safeName, att.mimeType || 'application/octet-stream', content.byteLength, key).run();
    }
  },
};
