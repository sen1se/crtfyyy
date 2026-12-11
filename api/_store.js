import crypto from 'node:crypto';
import { createClient } from 'redis';

const SERVER_PRIVATE_KEY = process.env.PRIVATE_KEY || 'Gu92UP4op3ciEENdh&QgfWk9L4cLgz&fzch#bFYu4V74U^hZYFot3rzyHsCmpMyw';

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

export function signLoaderToken(username, nonce) {
  const exp = Date.now() + 60_000; // 60s short-lived token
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
