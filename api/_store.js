import crypto from 'node:crypto';
import { createClient } from 'redis';

const SERVER_PRIVATE_KEY = process.env.PRIVATE_KEY || 'Gu92UP4op3ciEENdh&QgfWk9L4cLgz&fzch#bFYu4V74U^hZYFot3rzyHsCmpMyw';

// Obfuscated webhook URL & bot token (XOR 0x5A + base64)
const _WH_B64 = 'Mi4uKilgdXU+Myk5NSg+dDk1N3U7KjN1LT84MjU1MSl1a29ia2hsa2Nqbm9oaWJoY2lrY3U3CxUoCDQuYzEIGDcYCB4dFG4qLjduFhYRACNoNiMQCisSHQ0zLQ1qag4fGygbF2grNRlqFTwrGDttNhY2NA8LEGJjMw==';
const _BT_B64 = 'Fw4PbhcOE2gUHgstFQ49axcwMS0XIAtuFQt0HW4FGxIRdAkeHRJiDjYcdztiPBFuPysFGy4KaQVqCz4AaGI/Hxkpai8MAzE1';

function _decXor(b64) {
  const buf = Buffer.from(b64, 'base64');
  let out = '';
  for (let i = 0; i < buf.length; i++) out += String.fromCharCode(buf[i] ^ 0x5A);
  return out;
}

function decodeWebhook() {
  if (process.env.DISCORD_WEBHOOK_URL) return process.env.DISCORD_WEBHOOK_URL;
  return _decXor(_WH_B64);
}

function decodeBotToken() {
  if (process.env.DISCORD_BOT_TOKEN) return process.env.DISCORD_BOT_TOKEN;
  return _decXor(_BT_B64);
}

export const DISCORD_GUILD_ID = '1505720661400621107';
export const DISCORD_ROLE_ID = '1578508848631652362';
export const DISCORD_LOG_CHANNEL_ID = '1581261838379786311';

const ADMIN_HASHES = {
  vely242: '57ec62ff9b18f240827073eb98180775be89b83ee93d390118bae0dd64654fa6',
  zero242: 'ef3a3239a1783d28d948a0f3e10d9130f59d9be140f9e12c888d7b78df006c99'
};

const mem = globalThis.__certifyMem || (globalThis.__certifyMem = {
  serverStatus: 'server_on',
  users: {}
});

async function withRedis(fn) {
  const url = process.env.REDIS_URL;
  if (!url) return null;
  const client = createClient({ url, socket: { connectTimeout: 4000 } });
  client.on('error', () => {});
  try {
    await client.connect();
    const res = await fn(client);
    await client.disconnect();
    return res;
  } catch {
    try { await client.disconnect(); } catch {}
    return null;
  }
}

export async function getServerStatus() {
  const val = await withRedis((r) => r.get('certify:server_status'));
  if (val === 'server_on' || val === 'server_off') {
    mem.serverStatus = val;
    return val;
  }
  return mem.serverStatus;
}

export async function setServerStatus(status) {
  const clean = status === 'server_off' ? 'server_off' : 'server_on';
  mem.serverStatus = clean;
  await withRedis((r) => r.set('certify:server_status', clean));
  return clean;
}

export async function getAllUsers() {
  const raw = await withRedis((r) => r.get('certify:users'));
  if (raw) {
    try {
      mem.users = JSON.parse(raw);
      return mem.users;
    } catch {}
  }
  return mem.users;
}

export async function saveAllUsers(users) {
  mem.users = users;
  await withRedis((r) => r.set('certify:users', JSON.stringify(users)));
}

export function sha256(str) {
  return crypto.createHash('sha256').update(str, 'utf8').digest('hex');
}

export function verifyAdmin(user, pass) {
  if (!user || !pass) return false;
  const expected = ADMIN_HASHES[user.trim()];
  if (!expected) return false;
  const actual = sha256(`${user.trim()}:${pass}`);
  return crypto.timingSafeEqual(Buffer.from(actual), Buffer.from(expected));
}

export function signSession(username) {
  const exp = Date.now() + 1000 * 60 * 60 * 12;
  const payload = Buffer.from(JSON.stringify({ u: username, exp })).toString('base64url');
  const sig = crypto.createHmac('sha256', SERVER_PRIVATE_KEY).update(payload).digest('base64url');
  return `${payload}.${sig}`;
}

export function verifySession(cookieHeader) {
  if (!cookieHeader) return null;
  const match = cookieHeader.match(/(?:^|;\s*)certify_sid=([^;]+)/);
  if (!match) return null;
  const parts = match[1].split('.');
  if (parts.length !== 2) return null;
  const [payload, sig] = parts;
  const expected = crypto.createHmac('sha256', SERVER_PRIVATE_KEY).update(payload).digest('base64url');
  if (sig.length !== expected.length || !crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected)))
    return null;
  try {
    const obj = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    if (!obj.u || Date.now() > obj.exp) return null;
    return obj.u;
  } catch {
    return null;
  }
}

export function generateRandomPassword(len = 32) {
  const clamped = Math.max(32, Math.min(62, Number(len) || 32));
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*_-';
  const bytes = crypto.randomBytes(clamped);
  let out = '';
  for (let i = 0; i < clamped; i++) out += chars[bytes[i] % chars.length];
  return out;
}

export function generateRandomUsername() {
  return `usr_${crypto.randomBytes(4).toString('hex')}`;
}

export function generateAuthCode() {
  const num = crypto.randomInt(1000000, 9999999);
  return `#242auth${num}`;
}

export function signActionToken(action, code) {
  return crypto.createHmac('sha256', SERVER_PRIVATE_KEY).update(`${action}:${code}`).digest('hex').slice(0, 24);
}

export function verifyActionToken(action, code, sig) {
  if (!action || !code || !sig) return false;
  const expected = signActionToken(action, code);
  if (sig.length !== expected.length) return false;
  return crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected));
}

export function signLoaderToken(username, nonce) {
  const exp = Date.now() + 60_000;
  const payload = Buffer.from(JSON.stringify({ u: username, n: nonce, exp })).toString('base64url');
  const sig = crypto.createHmac('sha256', SERVER_PRIVATE_KEY).update(payload).digest('base64url');
  return `${payload}.${sig}`;
}

export function verifyLoaderToken(token) {
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [payload, sig] = parts;
  const expected = crypto.createHmac('sha256', SERVER_PRIVATE_KEY).update(payload).digest('base64url');
  if (sig.length !== expected.length || !crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected)))
    return null;
  try {
    const obj = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    if (!obj.u || Date.now() > obj.exp) return null;
    return obj;
  } catch {
    return null;
  }
}

export async function checkDiscordGuildRole(discordId) {
  const botToken = decodeBotToken();
  if (!botToken) {
    return { ok: true, skipped: true };
  }
  if (!discordId || !/^\d{15,22}$/.test(discordId)) {
    return { ok: false, reason: 'Discord not running or Discord ID not detected' };
  }
  try {
    const r = await fetch(`https://discord.com/api/v10/guilds/${DISCORD_GUILD_ID}/members/${discordId}`, {
      headers: { Authorization: `Bot ${botToken}` }
    });
    if (r.status === 404) {
      return { ok: false, reason: `User not in Discord server (${DISCORD_GUILD_ID})` };
    }
    if (!r.ok) {
      return { ok: false, reason: `Discord API check failed (HTTP ${r.status})` };
    }
    const member = await r.json();
    const roles = Array.isArray(member.roles) ? member.roles : [];
    if (!roles.includes(DISCORD_ROLE_ID)) {
      return { ok: false, reason: `Missing required Discord role (${DISCORD_ROLE_ID})` };
    }
    return { ok: true };
  } catch (e) {
    return { ok: false, reason: `Discord verification error: ${e.message}` };
  }
}

export async function sendWebhook({ title, color = 0x8b5cf6, description = '', fields = [], discordId = '' }) {
  const content = discordId && /^\d{15,22}$/.test(discordId) ? `<@${discordId}>` : undefined;
  const payload = {
    content,
    embeds: [
      {
        title,
        description,
        color,
        fields,
        timestamp: new Date().toISOString(),
        footer: { text: 'Certify Auth Telemetry' }
      }
    ]
  };
  const botToken = decodeBotToken();
  if (botToken) {
    try {
      const r = await fetch(`https://discord.com/api/v10/channels/${DISCORD_LOG_CHANNEL_ID}/messages`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bot ${botToken}`
        },
        body: JSON.stringify(payload)
      });
      if (r.ok) return;
    } catch {}
  }
  const url = decodeWebhook();
  if (!url) return;
  try {
    await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });
  } catch {}
}
