import crypto from 'node:crypto';
import {
  getServerStatus, setServerStatus, getAllUsers, saveAllUsers,
  verifyAdmin, signSession, verifySession,
  generateRandomPassword, generateRandomUsername, generateAuthCode,
  signLoaderToken, verifyLoaderToken,
  signActionToken, verifyActionToken,
  checkDiscordGuildRole, sendWebhook
} from './_store.js';

function getClientIp(req) {
  const fwd = req.headers['x-forwarded-for'];
  if (typeof fwd === 'string' && fwd.length > 0) {
    return fwd.split(',')[0].trim();
  }
  return req.headers['x-real-ip'] || req.socket?.remoteAddress || 'unknown';
}

function getBaseUrl(req) {
  const host = req.headers.host || 'crtfylol.vercel.app';
  const proto = host.includes('localhost') ? 'http' : 'https';
  return `${proto}://${host}`;
}

function buildActionLinks(baseUrl, authCode) {
  const resetSig = signActionToken('wh_reset', authCode);
  const closeSig = signActionToken('wh_close', authCode);
  const qCode = encodeURIComponent(authCode);
  const resetUrl = `${baseUrl}/api/admin?action=wh_reset&code=${qCode}&sig=${resetSig}`;
  const closeUrl = `${baseUrl}/api/admin?action=wh_close&code=${qCode}&sig=${closeSig}`;
  return `[Reset HWID](${resetUrl})  |  [Close Loader](${closeUrl})`;
}

function findUserByKeyOrCode(users, keyOrCode) {
  if (!keyOrCode) return null;
  const q = String(keyOrCode).trim();
  if (users[q]) return { username: q, record: users[q] };
  for (const [u, rec] of Object.entries(users)) {
    if (rec && rec.authCode && rec.authCode.toLowerCase() === q.toLowerCase()) {
      return { username: u, record: rec };
    }
  }
  return null;
}

export default async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store');
  const baseUrl = getBaseUrl(req);

  // Signed one-click webhook actions (GET /api/admin?action=wh_reset|wh_close&code=...&sig=...)
  if (req.method === 'GET' && req.query && (req.query.action === 'wh_reset' || req.query.action === 'wh_close')) {
    const act = String(req.query.action);
    const code = String(req.query.code || '').trim();
    const sig = String(req.query.sig || '').trim();
    if (!verifyActionToken(act, code, sig)) {
      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      return res.status(403).send('<h2>Invalid or unauthorized action signature.</h2>');
    }
    const users = await getAllUsers();
    const found = findUserByKeyOrCode(users, code);
    if (!found) {
      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      return res.status(404).send(`<h2>User not found for code: ${code}</h2>`);
    }
    const { username, record } = found;
    if (act === 'wh_reset') {
      record.hwid = null;
      await saveAllUsers(users);
      await sendWebhook({
        title: 'HWID Reset (Webhook Action)',
        color: 0x2dd4bf,
        discordId: record.lastDiscordId || '',
        fields: [
          { name: 'User', value: `\`${username}\``, inline: true },
          { name: 'Auth Code', value: `\`${record.authCode}\``, inline: true },
          { name: 'Status', value: 'Volume ID cleared. User can log in on a new PC.', inline: false }
        ]
      });
      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      return res.status(200).send(`<h2>HWID Reset Complete</h2><p>User <b>${username}</b> (${record.authCode}) HWID has been cleared.</p>`);
    }
    if (act === 'wh_close') {
      record.forceClose = true;
      await saveAllUsers(users);
      await sendWebhook({
        title: 'Remote Loader Close Queued',
        color: 0xf87171,
        discordId: record.lastDiscordId || '',
        fields: [
          { name: 'User', value: `\`${username}\``, inline: true },
          { name: 'Auth Code', value: `\`${record.authCode}\``, inline: true },
          { name: 'Status', value: 'Loader will terminate on next 20s session check.', inline: false }
        ]
      });
      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      return res.status(200).send(`<h2>Close Signal Sent</h2><p>Loader for <b>${username}</b> (${record.authCode}) will close within 20 seconds.</p>`);
    }
  }

  // Handle /api/v1/telemetry/server (GET status + POST loader login/hb/product_loaded)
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
      const ip = getClientIp(req);
      const pcName = String(body.pcName || 'Unknown').slice(0, 64);
      const hwid = String(body.hwid || '').trim().slice(0, 64);
      const discordId = String(body.discordId || '').trim().slice(0, 32);

      // 20s session heartbeat check
      if (body.action === 'hb') {
        const claims = verifyLoaderToken(body.token);
        if (!claims) return res.status(401).json({ ok: false, reason: 'expired' });
        const users = await getAllUsers();
        const record = users[claims.u];
        if (!record) return res.status(403).json({ ok: false, reason: 'revoked' });

        if (record.forceClose) {
          record.forceClose = false;
          await saveAllUsers(users);
          await sendWebhook({
            title: 'Loader Remotely Closed',
            color: 0xf87171,
            discordId: discordId || record.lastDiscordId || '',
            fields: [
              { name: 'User', value: `\`${claims.u}\``, inline: true },
              { name: 'Auth Code', value: `\`${record.authCode || 'N/A'}\``, inline: true },
              { name: 'PC Name', value: `\`${pcName}\``, inline: true },
              { name: 'IP', value: `\`${ip}\``, inline: true },
              { name: 'Reason', value: 'Admin triggered remote close button', inline: false }
            ]
          });
          return res.status(403).json({ ok: false, reason: 'remote_close' });
        }

        if (record.hwid && hwid && record.hwid !== hwid) {
          await sendWebhook({
            title: 'Session Terminated — HWID Changed',
            color: 0xf87171,
            discordId: discordId || record.lastDiscordId || '',
            fields: [
              { name: 'User', value: `\`${claims.u}\``, inline: true },
              { name: 'Auth Code', value: `\`${record.authCode || 'N/A'}\``, inline: true },
              { name: 'Expected HWID', value: `\`${record.hwid}\``, inline: true },
              { name: 'Current HWID', value: `\`${hwid}\``, inline: true }
            ]
          });
          return res.status(403).json({ ok: false, reason: 'hwid_mismatch' });
        }

        const effectiveDiscordId = discordId || record.lastDiscordId || '';
        const dgCheck = await checkDiscordGuildRole(effectiveDiscordId);
        if (!dgCheck.ok) {
          await sendWebhook({
            title: 'Loader Auto-Closed — Discord Check Failed',
            color: 0xf87171,
            discordId: effectiveDiscordId,
            fields: [
              { name: 'User', value: `\`${claims.u}\``, inline: true },
              { name: 'Auth Code', value: `\`${record.authCode || 'N/A'}\``, inline: true },
              { name: 'PC Name', value: `\`${pcName}\``, inline: true },
              { name: 'IP', value: `\`${ip}\``, inline: true },
              { name: 'Reason', value: dgCheck.reason, inline: false }
            ]
          });
          return res.status(403).json({ ok: false, reason: 'discord_check_failed' });
        }

        const nextToken = signLoaderToken(claims.u, nonce);
        return res.status(200).json({ ok: true, status: 'server_on', nonce, token: nextToken });
      }

      // Product loaded telemetry
      if (body.action === 'product_loaded') {
        const claims = verifyLoaderToken(body.token);
        if (!claims) return res.status(401).json({ ok: false, reason: 'expired' });
        const users = await getAllUsers();
        const record = users[claims.u];
        if (!record) return res.status(403).json({ ok: false, reason: 'revoked' });

        const product = String(body.product || 'Certify External / Oneclick').slice(0, 96);
        record.lastProduct = product;
        record.lastSeen = new Date().toISOString();
        await saveAllUsers(users);

        const effectiveDiscordId = discordId || record.lastDiscordId || '';
        await sendWebhook({
          title: 'Product Loaded',
          color: 0x2dd4bf,
          discordId: effectiveDiscordId,
          description: buildActionLinks(baseUrl, record.authCode),
          fields: [
            { name: 'User', value: `\`${claims.u}\``, inline: true },
            { name: 'Auth Code', value: `\`${record.authCode}\``, inline: true },
            { name: 'Product', value: `\`${product}\``, inline: true },
            { name: 'PC Name', value: `\`${pcName}\``, inline: true },
            { name: 'IP Address', value: `\`${ip}\``, inline: true },
            { name: 'Volume ID (HWID)', value: `\`${hwid || record.hwid || 'N/A'}\``, inline: true },
            { name: 'Discord', value: effectiveDiscordId ? `<@${effectiveDiscordId}> (\`${effectiveDiscordId}\`)` : '`Not detected`', inline: false }
          ]
        });
        return res.status(200).json({ ok: true });
      }

      // User login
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

      if (!record.authCode) {
        record.authCode = generateAuthCode();
      }

      // Discord server & role verification
      const dgCheck = await checkDiscordGuildRole(discordId);
      if (!dgCheck.ok) {
        await sendWebhook({
          title: 'Login Blocked — Discord Server / Role Check Failed',
          color: 0xf87171,
          discordId,
          fields: [
            { name: 'User', value: `\`${user}\``, inline: true },
            { name: 'Auth Code', value: `\`${record.authCode}\``, inline: true },
            { name: 'PC Name', value: `\`${pcName}\``, inline: true },
            { name: 'IP Address', value: `\`${ip}\``, inline: true },
            { name: 'Reason', value: dgCheck.reason, inline: false }
          ]
        });
        return res.status(403).json({ ok: false, reason: 'discord_check_failed' });
      }

      // Volume ID HWID binding & verification
      if (!record.hwid && hwid) {
        record.hwid = hwid;
      } else if (record.hwid && hwid && record.hwid !== hwid) {
        await sendWebhook({
          title: 'Login Blocked — HWID Mismatch',
          color: 0xf59e0b,
          discordId,
          description: buildActionLinks(baseUrl, record.authCode),
          fields: [
            { name: 'User', value: `\`${user}\``, inline: true },
            { name: 'Auth Code', value: `\`${record.authCode}\``, inline: true },
            { name: 'Registered Volume ID', value: `\`${record.hwid}\``, inline: true },
            { name: 'Attempted Volume ID', value: `\`${hwid}\``, inline: true },
            { name: 'PC Name', value: `\`${pcName}\``, inline: true },
            { name: 'IP Address', value: `\`${ip}\``, inline: true },
            { name: 'Discord', value: discordId ? `<@${discordId}> (\`${discordId}\`)` : '`Not detected`', inline: false }
          ]
        });
        return res.status(403).json({ ok: false, reason: 'hwid_mismatch' });
      }

      record.lastIp = ip;
      record.lastPc = pcName;
      record.lastDiscordId = discordId;
      record.forceClose = false;
      record.lastLogin = new Date().toISOString();
      await saveAllUsers(users);

      await sendWebhook({
        title: 'User Logged In',
        color: 0x8b5cf6,
        discordId,
        description: buildActionLinks(baseUrl, record.authCode),
        fields: [
          { name: 'User', value: `\`${user}\``, inline: true },
          { name: 'Auth Code', value: `\`${record.authCode}\``, inline: true },
          { name: 'IP Address', value: `\`${ip}\``, inline: true },
          { name: 'PC Name', value: `\`${pcName}\``, inline: true },
          { name: 'Volume ID (HWID)', value: `\`${record.hwid || 'N/A'}\``, inline: true },
          { name: 'Discord', value: discordId ? `<@${discordId}> (\`${discordId}\`)` : '`Not detected`', inline: false }
        ]
      });

      const token = signLoaderToken(user, nonce);
      return res.status(200).json({ ok: true, status: 'server_on', nonce, token, authCode: record.authCode });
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
    let mutated = false;
    const list = Object.entries(users).map(([u, v]) => {
      if (!v.authCode) {
        v.authCode = generateAuthCode();
        mutated = true;
      }
      return {
        user: u,
        pass: v.pass,
        authCode: v.authCode,
        hwid: v.hwid || null,
        lastIp: v.lastIp || null,
        lastPc: v.lastPc || null,
        lastDiscordId: v.lastDiscordId || null,
        lastProduct: v.lastProduct || null,
        createdAt: v.createdAt
      };
    });
    if (mutated) await saveAllUsers(users);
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
    const authCode = generateAuthCode();
    const users = await getAllUsers();
    users[user] = { pass, authCode, hwid: null, forceClose: false, createdAt: new Date().toISOString() };
    await saveAllUsers(users);
    return res.status(200).json({ ok: true, entry: { user, pass, authCode, createdAt: users[user].createdAt } });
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
    const authCode = generateAuthCode();
    const users = await getAllUsers();
    users[user] = { pass, authCode, hwid: null, forceClose: false, createdAt: new Date().toISOString() };
    await saveAllUsers(users);
    return res.status(200).json({ ok: true, entry: { user, pass, authCode, createdAt: users[user].createdAt } });
  }

  if (action === 'reset_hwid') {
    const target = String(body.code || body.user || '').trim();
    const users = await getAllUsers();
    const found = findUserByKeyOrCode(users, target);
    if (!found) {
      return res.status(404).json({ ok: false, error: 'User or Auth Code not found' });
    }
    found.record.hwid = null;
    await saveAllUsers(users);
    await sendWebhook({
      title: 'HWID Reset (Panel)',
      color: 0x2dd4bf,
      discordId: found.record.lastDiscordId || '',
      fields: [
        { name: 'Admin', value: `\`${admin}\``, inline: true },
        { name: 'User', value: `\`${found.username}\``, inline: true },
        { name: 'Auth Code', value: `\`${found.record.authCode}\``, inline: true }
      ]
    });
    return res.status(200).json({ ok: true, user: found.username, authCode: found.record.authCode });
  }

  if (action === 'close_loader') {
    const target = String(body.code || body.user || '').trim();
    const users = await getAllUsers();
    const found = findUserByKeyOrCode(users, target);
    if (!found) {
      return res.status(404).json({ ok: false, error: 'User or Auth Code not found' });
    }
    found.record.forceClose = true;
    await saveAllUsers(users);
    return res.status(200).json({ ok: true, user: found.username, authCode: found.record.authCode });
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
