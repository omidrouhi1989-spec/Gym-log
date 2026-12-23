// Gym Log rest-alert service: schedules a Web Push to the phone when a rest timer ends.
// One Durable Object holds the VAPID keys and one pending timer per device.
const APP_URL = 'https://omidrouhi1989-spec.github.io/Gym-log/';
const CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET,POST,PUT,OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, Authorization',
};
const json = (o, status = 200) => new Response(JSON.stringify(o), { status, headers: { 'Content-Type': 'application/json', ...CORS } });
const b64u = buf => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const enc = s => new TextEncoder().encode(s);
const sha = async s => b64u(await crypto.subtle.digest('SHA-256', enc(s)));

export default {
  async fetch(req, env) {
    if (req.method === 'OPTIONS') return new Response(null, { headers: CORS });
    const stub = env.TIMERS.get(env.TIMERS.idFromName('main'));
    return stub.fetch(req);
  },
};

export class Timers {
  constructor(state) { this.s = state.storage; }

  async fetch(req) {
    const path = new URL(req.url).pathname;
    try {
      if (path === '/key') return json({ key: (await this.vapid()).pub });
      if (path.startsWith('/sync')) return await this.sync(req, path);
      if (req.method !== 'POST') return json({ ok: true, service: 'gym-log-push' });
      const body = await req.json();
      const endpoint = body.sub && body.sub.endpoint;
      if (!endpoint || !/^https:\/\//.test(endpoint)) return json({ error: 'bad subscription' }, 400);
      const timers = (await this.s.get('timers')) || {};
      if (path === '/schedule') {
        const at = Math.max(Date.now(), Math.min(+body.at || 0, Date.now() + 3600e3));
        timers[endpoint] = { sub: body.sub, at };
      } else if (path === '/cancel') {
        delete timers[endpoint];
      } else if (path === '/test') {
        timers[endpoint] = { sub: body.sub, at: Date.now() + 3000 };
      } else return json({ error: 'not found' }, 404);
      await this.s.put('timers', timers);
      await this.arm(timers);
      return json({ ok: true });
    } catch (e) {
      return json({ error: String(e) }, 500);
    }
  }

  // Online backup of the app's data. Each device registers once and gets a random key;
  // only someone holding that key can read or write its data.
  async sync(req, path) {
    if (path === '/sync/register' && req.method === 'POST') {
      const key = b64u(crypto.getRandomValues(new Uint8Array(24)));
      await this.s.put('sync:' + await sha(key), { updated: 0, data: null });
      return json({ key });
    }
    if (path !== '/sync') return json({ error: 'not found' }, 404);
    const auth = (req.headers.get('Authorization') || '').replace(/^Bearer\s+/i, '');
    if (auth.length < 20) return json({ error: 'missing key' }, 401);
    const id = 'sync:' + await sha(auth);
    const rec = await this.s.get(id);
    if (!rec) return json({ error: 'unknown key' }, 403);
    if (req.method === 'GET') return json(rec);
    if (req.method === 'PUT') {
      const text = await req.text();
      if (text.length > 1.5e6) return json({ error: 'too large' }, 413);
      const data = JSON.parse(text);
      await this.s.put(id, { updated: Date.now(), data });
      return json({ ok: true, updated: Date.now() });
    }
    return json({ error: 'method not allowed' }, 405);
  }

  async arm(timers) {
    const ats = Object.values(timers).map(t => t.at);
    if (ats.length) await this.s.setAlarm(Math.min(...ats));
    else await this.s.deleteAlarm();
  }

  async alarm() {
    const timers = (await this.s.get('timers')) || {};
    const now = Date.now() + 250;
    for (const [endpoint, t] of Object.entries(timers)) {
      if (t.at > now) continue;
      delete timers[endpoint];
      try { await this.send(endpoint); } catch (e) { console.log('push failed', e); }
    }
    await this.s.put('timers', timers);
    await this.arm(timers);
  }

  async vapid() {
    let k = await this.s.get('vapid');
    if (!k) {
      const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
      k = { priv: await crypto.subtle.exportKey('jwk', pair.privateKey), pub: b64u(await crypto.subtle.exportKey('raw', pair.publicKey)) };
      await this.s.put('vapid', k);
    }
    return k;
  }

  // Payload-less push: only VAPID auth is needed, no encryption. The service worker shows the alert.
  async send(endpoint) {
    const k = await this.vapid();
    const key = await crypto.subtle.importKey('jwk', k.priv, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
    const head = b64u(enc(JSON.stringify({ typ: 'JWT', alg: 'ES256' })));
    const claims = b64u(enc(JSON.stringify({ aud: new URL(endpoint).origin, exp: Math.floor(Date.now() / 1000) + 12 * 3600, sub: APP_URL })));
    const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, enc(head + '.' + claims));
    const jwt = head + '.' + claims + '.' + b64u(sig);
    const res = await fetch(endpoint, {
      method: 'POST',
      headers: { Authorization: `vapid t=${jwt}, k=${k.pub}`, TTL: '60', Urgency: 'high', 'Content-Length': '0' },
    });
    console.log('push', res.status, await res.text());
  }
}
