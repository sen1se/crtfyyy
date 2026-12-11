import crypto from 'node:crypto';
import { getServerStatus, getAllUsers } from './_store.js';

export default async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store');

  const status = await getServerStatus();

  if (req.method === 'GET') {
    return res.status(200).json({ status });
  }

  if (req.method === 'POST') {
    if (status !== 'server_on') {
      return res.status(403).json({ ok: false, status: 'server_off' });
    }
    const body = typeof req.body === 'string' ? JSON.parse(req.body || '{}') : (req.body || {});
    const user = String(body.user || '').trim();
    const pass = String(body.pass || '');
    if (!user || !pass) {
      return res.status(400).json({ ok: false, reason: 'invalid' });
    }
    const users = await getAllUsers();
    const record = users[user];
    if (!record || !record.pass || record.pass.length !== pass.length) {
      return res.status(401).json({ ok: false, reason: 'invalid' });
    }
    const match = crypto.timingSafeEqual(Buffer.from(record.pass), Buffer.from(pass));
    if (!match) {
      return res.status(401).json({ ok: false, reason: 'invalid' });
    }
    return res.status(200).json({ ok: true, status: 'server_on' });
  }

  return res.status(405).json({ ok: false });
}
