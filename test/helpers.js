'use strict';
// Test helpers for sidecars wired with servio-sidecar-kit: fake upstream + OAuth login.
// Copied into each sidecar as test/helpers.js (test-only; not part of the runtime kit).
const http = require('http');
const crypto = require('crypto');

const PASSWORD = 'correct horse battery';
const b64url = (b) => b.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

/** Fake upstream HTTP API: routes = (method, url, body) => [status, json] | undefined (→ 200 {}). */
function fakeUpstream(routes) {
  const seen = [];
  const srv = http.createServer((req, res) => {
    let raw = '';
    req.on('data', (d) => { raw += d; });
    req.on('end', () => {
      let body = raw;
      try { body = raw ? JSON.parse(raw) : null; } catch (_e) { /* form or text */ }
      seen.push({ method: req.method, url: req.url, body, headers: req.headers });
      const out = (routes && routes(req.method, req.url, body)) || [200, {}];
      res.writeHead(out[0], { 'content-type': 'application/json' });
      res.end(JSON.stringify(out[1]));
    });
  });
  return new Promise((resolve) => srv.listen(0, '127.0.0.1', () => resolve({ srv, url: `http://127.0.0.1:${srv.address().port}`, seen })));
}

function testUsers(kit) {
  return {
    owner: { id: 'owner', username: 'owner', password_hash: kit.hashPassword(PASSWORD), scopes: ['read', 'write', 'delete', 'admin'], blocked: false },
    reader: { id: 'reader', username: 'reader', password_hash: kit.hashPassword(PASSWORD), scopes: ['read'], blocked: false },
  };
}

function listen(app) {
  return new Promise((resolve) => {
    const srv = app.listen(0, '127.0.0.1', () => resolve({ srv, base: `http://127.0.0.1:${srv.address().port}` }));
  });
}

async function form(base, path, fields, headers = {}) {
  return fetch(base + path, { method: 'POST', redirect: 'manual', headers: { 'content-type': 'application/x-www-form-urlencoded', ...headers }, body: new URLSearchParams(fields).toString() });
}

/** OOB authorization-code + PKCE flow through the real consent form → access token. */
async function token(base, { user = 'owner', scope = 'read write delete admin' } = {}) {
  const P = '/api/ai-connect';
  const verifier = b64url(crypto.randomBytes(32));
  const challenge = b64url(crypto.createHash('sha256').update(verifier).digest());
  const q = { response_type: 'code', client_id: 'claude', scope, code_challenge: challenge, code_challenge_method: 'S256' };
  const page = await fetch(`${base}${P}/oauth/authorize?${new URLSearchParams(q)}`);
  const html = await page.text();
  const cookie = (page.headers.get('set-cookie') || '').split(';')[0];
  const csrf = /name="csrf_token" value="([^"]+)"/.exec(html)[1];
  const r = await form(base, `${P}/oauth/authorize`, { ...q, csrf_token: csrf, username: user, password: PASSWORD, decision: 'approve' }, { cookie });
  const code = /<pre>([^<]+)<\/pre>/.exec(await r.text())[1];
  const t = await form(base, `${P}/oauth/token`, { grant_type: 'authorization_code', code, client_id: 'claude', code_verifier: verifier });
  return (await t.json()).access_token;
}

function call(base, tool, tok, body = {}) {
  return fetch(`${base}/api/ai-connect/v1/tools/${tool}`, { method: 'POST', headers: { 'content-type': 'application/json', ...(tok ? { authorization: `Bearer ${tok}` } : {}) }, body: JSON.stringify(body) });
}

module.exports = { PASSWORD, fakeUpstream, testUsers, listen, token, call, form };
