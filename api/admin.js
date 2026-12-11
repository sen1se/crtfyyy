import crypto from 'node:crypto';
import {
  getServerStatus, setServerStatus, getAllUsers, saveAllUsers,
  verifyAdmin, signSession, verifySession,
  generateRandomPassword, generateRandomUsername,
  signLoaderToken, verifyLoaderToken
} from './_store.js';

export default async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store');

  // Handle /api/v1/telemetry/server (GET status + POST loader login)
  const isTelemetry = (req.query && req.query.telemetry === '1') || (req.url && req.url.includes('telemetry'));
  if (isTelemetry) {
    const status = await getServerStatus();
    if (req.method === 'GET') {
      return res.status(200).json({ status });
    }
    if (req.method === 'POST') {
      if (status !== 'server_on') {
        return res.status(403).json({ ok: false, status: 'server_off' });
      }
      const body = typeof req.body === 'string' ? JSON.parse(req.body || '{}') : (req.body || {});
      const nonce = String(body.nonce || '').trim();

      // Short-lived token heartbeat refresh
      if (body.action === 'hb') {
        const claims = verifyLoaderToken(body.token);
        if (!claims) return res.status(401).json({ ok: false, reason: 'expired' });
        const users = await getAllUsers();
        if (!users[claims.u]) return res.status(403).json({ ok: false, reason: 'revoked' });
        const nextToken = signLoaderToken(claims.u, nonce);
        return res.status(200).json({ ok: true, status: 'server_on', nonce, token: nextToken });
      }

      const user = String(body.user || '').trim();
      const pass = String(body.pass || '');
      if (!user || !pass) return res.status(400).json({ ok: false, reason: 'invalid' });
      const users = await getAllUsers();
      const record = users[user];
      if (!record || !record.pass || record.pass.length !== pass.length) {
        return res.status(401).json({ ok: false, reason: 'invalid' });
      }
      const match = crypto.timingSafeEqual(Buffer.from(record.pass), Buffer.from(pass));
      if (!match) return res.status(401).json({ ok: false, reason: 'invalid' });
      const token = signLoaderToken(user, nonce);
      return res.status(200).json({ ok: true, status: 'server_on', nonce, token });
    }
    return res.status(405).json({ ok: false });
  }

  if (req.method !== 'POST') {
    return res.status(405).json({ ok: false, error: 'Method not allowed' });
  }

  const body = typeof req.body === 'string' ? JSON.parse(req.body || '{}') : (req.body || {});
  const action = body.action;

  if (action === 'login') {
    const { user, pass } = body;
    if (!verifyAdmin(user, pass)) {
      return res.status(401).json({ ok: false, error: 'Invalid credentials' });
    }
    const token = signSession(user.trim());
    res.setHeader('Set-Cookie', `certify_sid=${token}; Path=/; HttpOnly; SameSite=Strict; Secure; Max-Age=43200`);
    return res.status(200).json({ ok: true, admin: user.trim() });
  }

  if (action === 'logout') {
    res.setHeader('Set-Cookie', 'certify_sid=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0');
    return res.status(200).json({ ok: true });
  }

  const admin = verifySession(req.headers.cookie);
  if (!admin) {
    return res.status(401).json({ ok: false, error: 'Unauthorized' });
  }

  if (action === 'state') {
    const [status, users] = await Promise.all([getServerStatus(), getAllUsers()]);
    const list = Object.entries(users).map(([u, v]) => ({ user: u, pass: v.pass, createdAt: v.createdAt }));
    return res.status(200).json({ ok: true, admin, status, users: list });
  }

  if (action === 'set_server') {
    const status = await setServerStatus(body.status);
    return res.status(200).json({ ok: true, status });
  }

  if (action === 'create_random') {
    const len = Math.max(32, Math.min(62, parseInt(body.length, 10) || 32));
    const user = generateRandomUsername();
    const pass = generateRandomPassword(len);
    const users = await getAllUsers();
    users[user] = { pass, createdAt: new Date().toISOString() };
    await saveAllUsers(users);
    return res.status(200).json({ ok: true, entry: { user, pass, createdAt: users[user].createdAt } });
  }

  if (action === 'create_custom') {
    const user = String(body.user || '').trim();
    const pass = String(body.pass || '');
    if (!user || user.length < 3 || user.length > 48) {
      return res.status(400).json({ ok: false, error: 'Username must be 3-48 chars' });
    }
    if (pass.length < 32 || pass.length > 62) {
      return res.status(400).json({ ok: false, error: 'Password must be 32-62 chars' });
    }
    const users = await getAllUsers();
    users[user] = { pass, createdAt: new Date().toISOString() };
    await saveAllUsers(users);
    return res.status(200).json({ ok: true, entry: { user, pass, createdAt: users[user].createdAt } });
  }

  if (action === 'delete_user') {
    const user = String(body.user || '').trim();
    const users = await getAllUsers();
    delete users[user];
    await saveAllUsers(users);
    return res.status(200).json({ ok: true });
  }

  return res.status(400).json({ ok: false, error: 'Unknown action' });
}
