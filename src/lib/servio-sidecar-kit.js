'use strict';
/**
 * servio-sidecar-kit — shared inbound auth for standalone Servio sidecars.
 *
 * SOURCE OF TRUTH: /workspace/plugins-manager/templates/servio-sidecar-kit/servio-sidecar-kit.js
 * Sidecars VENDOR a byte-identical copy at src/lib/servio-sidecar-kit.js
 * (node templates/servio-sidecar-kit/sync.js <plugin-dir>… ; --check verifies).
 * Do not edit a vendored copy — edit the source, bump KIT_VERSION, re-sync.
 *
 * What it adds to an Express app (Servio SPEC 1.2.0):
 *   GET  {prefix}/manifest              public manifest (auth + confirmation objects, per-tool scope/risk)
 *   GET  {prefix}/oauth/authorize       consent + sign-in screen (PKCE S256 only, exact redirect_uri match)
 *   POST {prefix}/oauth/authorize       approve / deny (CSRF token bound to a browser cookie + password)
 *   POST {prefix}/oauth/token           authorization_code / refresh_token (RFC 6749 §5.2 errors, 400/401)
 *   POST {prefix}/oauth/revoke          RFC 7009 — revokes the whole access/refresh pair
 *   POST {prefix}/v1/tools/:name        Bearer token, per-user rate limit, scope check, user confirmation
 *   GET  {prefix}/confirm/:id           confirmation page (preview only — never approves on GET)
 *   POST {prefix}/confirm/:id           the USER approves / rejects (CSRF + password; Bearer refused)
 *   GET  {prefix}/confirmations/:id     status_url (Bearer; reports, never executes)
 *   legacy: GET /api/aiconnect-manifest, POST /api/aiconnect-tools/:name (same checks as v1/tools)
 *   GET  /ai-connect/ (+ / , /ai-connect)  goldnat prompt generator page (kit 1.2.0): sign in → button
 *   POST /ai-connect/                   login | generate | revoke | logout — CSRF bound to an HttpOnly
 *                                       SameSite=Strict cookie; generate mints an access/refresh pair for
 *                                       client "goldnat" within the user's scope ceiling and shows the
 *                                       copy-ready prompt ONCE (same format as the hosted cores' /ai-connect/)
 *
 * Users: the sidecar has no user database of its own, so the operator defines who may connect
 * an agent: SERVIO_USERS_FILE (JSON list) or SERVIO_ADMIN_USER + SERVIO_ADMIN_PASSWORD_HASH.
 * Each user has a scope ceiling (tokens never exceed it) and can be blocked. Password hashes:
 *   node src/lib/servio-sidecar-kit.js hash-password   (reads the password from stdin)
 * No user configured → nobody can authorize → every tool call is 401 (fail closed).
 *
 * Tool definition fields read by the kit: name, description, input_schema, required_scope
 * ('read'|'write'|'delete'|'admin'), requires_capability (optional), and `confirmation`
 * (optional) = { risk: 'destructive'|'financial', summary: { en: 'Delete post {post_id}', he: '…' },
 * required?: (params) => boolean }  — a tool with `confirmation` runs only after the USER confirms
 * (202 confirmation_required, user-confirm-v1). An agent-supplied `confirm: true` is ignored.
 * Optional `validate(params)` throws ({code:'validation_error'|'forbidden'}) before any confirmation is queued.
 *
 * Capability-Aware Manifest v1 (#803, kit 1.1.0): pass `hasCapability: async (key) => boolean` to
 * createServio. A tool whose `requires_capability` is not available (the upstream app / module is
 * not installed) is left out of the manifest entirely and answers 424 `capability_missing` when
 * called — checked again right before execution (also after a user confirmation). Results are
 * cached for `capabilityTtl` seconds (default 60); a failing check counts as "not available".
 */
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const KIT_VERSION = '1.2.0';
const OOB = 'urn:ietf:wg:oauth:2.0:oob';
const SCOPES = {
  read: 'Read data',
  write: 'Create and modify data',
  delete: 'Delete data',
  admin: 'Administrative actions',
};
// Pre-registered agents (SPEC §1.3 + Goldnat first-party). OOB only — other redirect URIs are
// registered by the operator in SERVIO_CLIENTS_FILE, never by an authorization request (§5.7.2).
const DEFAULT_CLIENTS = {
  'webmcp-master': 'WebMCP Master (Goldnat)',
  goldnat: 'Goldnat',
  claude: 'Claude (Anthropic)',
  chatgpt: 'ChatGPT (OpenAI)',
  gemini: 'Gemini (Google)',
  grok: 'Grok (xAI)',
  copilot: 'Copilot (Microsoft)',
  perplexity: 'Perplexity',
  'meta-ai': 'Meta AI',
  deepseek: 'DeepSeek',
};
const ALIASES = { 'claude-ai': 'claude', claude_client: 'claude', 'chatgpt-ai': 'chatgpt', openai: 'chatgpt', 'gemini-ai': 'gemini', gemini_ai: 'gemini', meta: 'meta-ai', meta_ai: 'meta-ai' };

const GOLDNAT_CLIENTS = ['goldnat', 'webmcp-master'];
const TTL = { code: 600, access: 3600, refresh: 30 * 86400, confirm: 900, csrf: 1800, duplicateWindow: 120 };
const RATE = { perMinute: 50, perHour: 1000 };
// prompt generator page (kit 1.2.0): failed sign-ins per user name / prompts per user
const GEN_LIMIT = { loginFails: 10, loginWindow: 900, prompts: 10, promptWindow: 3600 };

// ── small helpers ──────────────────────────────────────────────────────────────
const now = () => Math.floor(Date.now() / 1000);
const sha256 = (s) => crypto.createHash('sha256').update(String(s)).digest('hex');
const b64url = (buf) => buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const randomToken = (prefix, bytes) => prefix + b64url(crypto.randomBytes(bytes));
function safeEqual(a, b) {
  const x = Buffer.from(String(a)); const y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}
function canonicalJson(v) {
  if (Array.isArray(v)) return '[' + v.map(canonicalJson).join(',') + ']';
  if (v && typeof v === 'object') {
    return '{' + Object.keys(v).sort().map((k) => JSON.stringify(k) + ':' + canonicalJson(v[k])).join(',') + '}';
  }
  return JSON.stringify(v === undefined ? null : v);
}
function esc(s) {
  return String(s == null ? '' : s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}
function parseCookies(header) {
  const out = {};
  String(header || '').split(';').forEach((p) => {
    const i = p.indexOf('=');
    if (i > 0) out[p.slice(0, i).trim()] = decodeURIComponent(p.slice(i + 1).trim());
  });
  return out;
}
function parseScope(s) {
  return [...new Set(String(s || '').split(/[\s,+]+/).filter(Boolean))];
}
function fill(template, params) {
  return String(template || '').replace(/\{(\w+)\}/g, (_m, k) => {
    const v = params && params[k];
    if (v === undefined || v === null) return '?';
    return typeof v === 'object' ? JSON.stringify(v).slice(0, 80) : String(v).slice(0, 120);
  }).slice(0, 255);
}

// ── passwords (scrypt) ─────────────────────────────────────────────────────────
function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const hash = crypto.scryptSync(String(password), salt, 64, { N: 16384, r: 8, p: 1 });
  return `scrypt$${salt.toString('base64')}$${hash.toString('base64')}`;
}
function verifyPassword(password, stored) {
  const parts = String(stored || '').split('$');
  if (parts.length !== 3 || parts[0] !== 'scrypt') return false;
  const salt = Buffer.from(parts[1], 'base64');
  const want = Buffer.from(parts[2], 'base64');
  const got = crypto.scryptSync(String(password || ''), salt, want.length, { N: 16384, r: 8, p: 1 });
  return want.length > 0 && crypto.timingSafeEqual(got, want);
}

// ── persistent state (JSON file, 0600, token values stored only as SHA-256) ─────
class Store {
  constructor(dir) {
    this.dir = dir;
    this.file = dir ? path.join(dir, 'state.json') : null;
    this.auditFile = dir ? path.join(dir, 'audit.log') : null;
    this.data = { codes: {}, tokens: {}, confirmations: {} };
    if (this.file) {
      fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
      try { this.data = { ...this.data, ...JSON.parse(fs.readFileSync(this.file, 'utf8')) }; } catch (_e) { /* fresh */ }
    }
  }
  save() {
    const t = now();
    for (const [k, c] of Object.entries(this.data.codes)) if (c.exp < t - 3600) delete this.data.codes[k];
    for (const [k, r] of Object.entries(this.data.tokens)) if (r.exp < t) delete this.data.tokens[k];
    for (const [k, c] of Object.entries(this.data.confirmations)) if (c.exp < t - 30 * 86400) delete this.data.confirmations[k];
    if (!this.file) return;
    const tmp = `${this.file}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(this.data), { mode: 0o600 });
    fs.renameSync(tmp, this.file);
  }
  audit(event, fields) {
    if (!this.auditFile) return;
    const line = JSON.stringify({ at: new Date().toISOString(), event, ...fields }) + '\n';
    try { fs.appendFileSync(this.auditFile, line, { mode: 0o600 }); } catch (_e) { /* audit must not break a request */ }
  }
}

// ── configuration ──────────────────────────────────────────────────────────────
function loadUsers(env) {
  const users = {};
  const add = (u) => {
    if (!u || !u.username || !u.password_hash) return;
    const scopes = parseScope(Array.isArray(u.scopes) ? u.scopes.join(' ') : (u.scopes || 'read'))
      .filter((s) => SCOPES[s]);
    users[u.username] = { id: String(u.id || u.username), username: u.username, password_hash: u.password_hash, scopes, blocked: !!u.blocked };
  };
  if (env.SERVIO_USERS_FILE) {
    const list = JSON.parse(fs.readFileSync(env.SERVIO_USERS_FILE, 'utf8'));
    (Array.isArray(list) ? list : list.users || []).forEach(add);
  }
  if (env.SERVIO_ADMIN_USER && env.SERVIO_ADMIN_PASSWORD_HASH) {
    add({ username: env.SERVIO_ADMIN_USER, password_hash: env.SERVIO_ADMIN_PASSWORD_HASH, scopes: env.SERVIO_ADMIN_SCOPES || 'read write delete admin' });
  }
  return users;
}
function loadClients(env) {
  const clients = {};
  for (const [id, name] of Object.entries(DEFAULT_CLIENTS)) clients[id] = { id, name, redirect_uris: [OOB], native: false };
  if (env.SERVIO_CLIENTS_FILE) {
    const extra = JSON.parse(fs.readFileSync(env.SERVIO_CLIENTS_FILE, 'utf8'));
    for (const [id, c] of Object.entries(extra || {})) {
      clients[id] = { id, name: c.name || id, redirect_uris: Array.isArray(c.redirect_uris) ? c.redirect_uris.map(String) : [OOB], native: !!c.native };
    }
  }
  return clients;
}

/** Exact match (SPEC §5.7.1); only a registered loopback URI of a native client may differ in the port. */
function validateRedirectUri(client, requested) {
  if (!client) return null;
  const uri = requested === undefined || requested === null || requested === '' ? OOB : String(requested);
  if (client.redirect_uris.includes(uri)) return uri;
  if (!client.native) return null;
  let req;
  try { req = new URL(uri); } catch (_e) { return null; }
  const loop = (h) => h === '127.0.0.1' || h === '[::1]' || h === 'localhost';
  if (req.protocol !== 'http:' || !loop(req.hostname)) return null;
  for (const r of client.redirect_uris) {
    let reg;
    try { reg = new URL(r); } catch (_e) { continue; }
    if (reg.protocol === req.protocol && reg.hostname === req.hostname && reg.pathname === req.pathname
      && reg.search === req.search && loop(reg.hostname)) return uri;
  }
  return null;
}

// ── HTML ───────────────────────────────────────────────────────────────────────
const T = {
  en: {
    signin: 'Sign in to continue', user: 'User name', pass: 'Password', approve: 'Approve', deny: 'Deny',
    wants: 'wants to access', withScopes: 'with these permissions', confirmTitle: 'An AI agent asks to run an action',
    confirmRun: 'Confirm and run', reject: 'Reject', nothing: 'Nothing has been done yet.', tech: 'Technical details',
    code: 'Copy this code back to the agent:', denied: 'Access was denied. You can close this page.',
    done: 'Done', rejected: 'The action was rejected. Nothing was done.', expired: 'This request has expired.',
    badLogin: 'Wrong user name or password.', notConfigured: 'No user is configured on this sidecar yet (SERVIO_USERS_FILE / SERVIO_ADMIN_USER).',
    error: 'Error', notYours: 'This request belongs to another user.',
    genTitle: 'Connect to goldnat', genIntro: 'Sign in, then press the button to get a ready prompt. Paste it in goldnat.ai to connect this site.',
    signedInAs: 'Signed in as', yourScopes: 'Your permissions', generate: 'Generate prompt for goldnat', revokeAll: 'Revoke all my tokens',
    logout: 'Sign out', signinBtn: 'Sign in', manifest: 'Manifest (technical)', promptTitle: 'Your goldnat prompt',
    promptSave: 'Copy it now — it is shown only once. Access token: 1 hour; refresh token: 30 days (goldnat renews it by itself).',
    copy: 'Copy prompt', copied: 'Copied', steps: 'Copy the prompt, open goldnat.ai and paste it in the chat as usual.',
    revoked: 'Revoked tokens:', back: 'Back', tooMany: 'Too many attempts — try again later.', noScopes: 'This user has no permissions.',
    sessionExpired: 'The page expired — sign in again.',
  },
  he: {
    signin: 'יש להתחבר כדי להמשיך', user: 'שם משתמש', pass: 'סיסמה', approve: 'אישור', deny: 'דחייה',
    wants: 'מבקש גישה אל', withScopes: 'עם ההרשאות האלה', confirmTitle: 'סוכן AI מבקש לבצע פעולה',
    confirmRun: 'לאשר ולבצע', reject: 'לדחות', nothing: 'עדיין לא בוצע דבר.', tech: 'פרטים טכניים',
    code: 'יש להעתיק את הקוד הזה בחזרה לסוכן:', denied: 'הגישה נדחתה. אפשר לסגור את הדף.',
    done: 'בוצע', rejected: 'הפעולה נדחתה. לא בוצע דבר.', expired: 'תוקף הבקשה פג.',
    badLogin: 'שם משתמש או סיסמה שגויים.', notConfigured: 'עדיין לא הוגדר משתמש בשירות הזה (SERVIO_USERS_FILE / SERVIO_ADMIN_USER).',
    error: 'שגיאה', notYours: 'הבקשה הזאת שייכת למשתמש אחר.',
    genTitle: 'חיבור ל-goldnat', genIntro: 'יש להתחבר, ואז ללחוץ על הכפתור כדי לקבל פרומפט מוכן. מדביקים אותו ב-goldnat.ai כדי לחבר את האתר.',
    signedInAs: 'מחובר בתור', yourScopes: 'ההרשאות שלך', generate: 'יצירת פרומפט ל-goldnat', revokeAll: 'ביטול כל המפתחות שלי',
    logout: 'התנתקות', signinBtn: 'התחברות', manifest: 'מניפסט (טכני)', promptTitle: 'הפרומפט שלך ל-goldnat',
    promptSave: 'יש להעתיק עכשיו — הוא מוצג פעם אחת בלבד. מפתח גישה: שעה; מפתח חידוש: 30 יום (goldnat מחדש לבד).',
    copy: 'העתקת הפרומפט', copied: 'הועתק', steps: 'מעתיקים את הפרומפט, פותחים את goldnat.ai ומדביקים בצ\'אט כרגיל.',
    revoked: 'מפתחות שבוטלו:', back: 'חזרה', tooMany: 'יותר מדי ניסיונות — כדאי לנסות שוב מאוחר יותר.', noScopes: 'למשתמש הזה אין הרשאות.',
    sessionExpired: 'תוקף הדף פג — יש להתחבר שוב.',
  },
};
const langOf = (req) => (/^he\b|^iw\b/i.test(String(req.headers['accept-language'] || '')) ? 'he' : 'en');
function page(lang, title, body) {
  return `<!doctype html><html lang="${lang}" dir="${lang === 'he' ? 'rtl' : 'ltr'}"><head><meta charset="utf-8">`
    + '<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="no-referrer">'
    + `<title>${esc(title)}</title><style>body{font-family:system-ui,sans-serif;max-width:560px;margin:40px auto;padding:0 16px;color:#1d2430}`
    + 'label{display:block;margin:10px 0 4px}input[type=text],input[type=password]{width:100%;padding:8px;box-sizing:border-box}'
    + 'button{margin:14px 8px 0 0;padding:9px 18px}pre{background:#f3f4f6;padding:10px;overflow:auto;white-space:pre-wrap}'
    + '.err{color:#b00020}.box{border:1px solid #d0d5dd;border-radius:8px;padding:16px}</style></head>'
    + `<body><div class="box"><h2>${esc(title)}</h2>${body}</div></body></html>`;
}

// ── the kit ────────────────────────────────────────────────────────────────────
function createServio(options) {
  const env = options.env || process.env;
  const prefix = options.prefix || '/api/ai-connect';
  const port = Number(options.port || env.PORT || 3000);
  const publicUrl = String(env.SERVIO_PUBLIC_URL || options.publicUrl || `http://localhost:${port}`).replace(/\/+$/, '');
  const dataDir = options.dataDir !== undefined ? options.dataDir : (env.SERVIO_DATA_DIR || path.join(process.cwd(), '.servio-data'));
  const store = options.store || new Store(dataDir);
  const users = options.users || loadUsers(env);
  const clients = options.clients || loadClients(env);
  const tools = options.tools;
  const byName = Object.fromEntries(tools.map((t) => [t.name, t]));
  const execute = options.execute || ((tool, params) => tool.handler(params));
  const capTtl = Number(options.capabilityTtl === undefined ? 60 : options.capabilityTtl);
  const capCache = new Map(); // key → { ok, exp }
  async function hasCapability(key) {
    if (!key || typeof options.hasCapability !== 'function') return true;
    const hit = capCache.get(key);
    if (hit && hit.exp > now()) return hit.ok;
    let ok = false;
    try { ok = (await options.hasCapability(key)) === true; } catch (_e) { ok = false; }
    capCache.set(key, { ok, exp: now() + capTtl });
    return ok;
  }
  async function availableTools() {
    const keys = [...new Set(tools.map((t) => t.requires_capability).filter(Boolean))];
    const ok = {};
    await Promise.all(keys.map(async (k) => { ok[k] = await hasCapability(k); }));
    return tools.filter((t) => !t.requires_capability || ok[t.requires_capability]);
  }
  const capabilityMissing = (tool) => ({ status: 424, body: { success: false, code: 'capability_missing',
    message: `This tool needs '${tool.requires_capability}', which is not installed or enabled on this site`,
    error: `This tool needs '${tool.requires_capability}', which is not installed or enabled on this site` } });
  const secureCookie = publicUrl.startsWith('https://');
  const csrfSessions = new Map(); // browser cookie id → { token, exp }
  const hits = new Map(); // user id → [unix seconds]

  const abs = (p) => publicUrl + prefix + p;
  // kit 1.1.1: the browser-facing paths (form actions, cookie Path) follow the PATH of SERVIO_PUBLIC_URL, so a
  // sidecar published under a sub-path by a reverse proxy that strips it (https://host/sidecars/{slug} →
  // 127.0.0.1:PORT) posts its consent / confirmation forms back to the public path, not to the host root.
  let publicPath = '';
  try { publicPath = new URL(publicUrl).pathname.replace(/\/+$/, ''); } catch (_e) { publicPath = ''; }
  const browserPrefix = publicPath + prefix;
  const normalizeClientId = (id) => {
    const raw = String(id || '').trim();
    if (clients[raw]) return raw;
    const a = ALIASES[raw.toLowerCase()];
    return a && clients[a] ? a : null;
  };

  // ── manifest ────────────────────────────────────────────────────────────────
  function confirmationOf(tool) {
    return tool.confirmation && (tool.confirmation.risk === 'destructive' || tool.confirmation.risk === 'financial') ? tool.confirmation : null;
  }
  async function buildManifest() {
    const visible = await availableTools();
    const confirmTools = visible.filter(confirmationOf).map((t) => t.name);
    return {
      schema_version: '1.0',
      name: options.slug,
      version: options.version,
      description: options.description || '',
      api_version: 'v1',
      capabilities: { tools: true, resources: false, prompts: false, confirmation: confirmTools.length > 0 },
      server: { url: abs('/v1'), description: `${options.name} (Servio sidecar)` },
      auth: {
        type: 'oauth2',
        flow: 'authorization_code',
        authorization_url: abs('/oauth/authorize'),
        token_url: abs('/oauth/token'),
        revocation_url: abs('/oauth/revoke'),
        pkce_required: true,
        code_challenge_method: 'S256',
        redirect_uri: process.env.SERVIO_MANIFEST_REDIRECT_URI || OOB, // hosted cores declare https://goldnat.ai/oauth/callback; goldnat sends what the manifest declares
        scopes: SCOPES,
        registered_clients: Object.fromEntries(Object.values(clients).map((c) => [c.id, c.name])),
      },
      confirmation: {
        flow: 'user-confirm-v1',
        pending_status_code: 202,
        error_code: 'confirmation_required',
        status_url_template: abs('/confirmations/{confirmation_id}'),
        confirmed_by: 'user',
        autonomy: false,
        tools: confirmTools,
      },
      tools: visible.map((t) => {
        const c = confirmationOf(t);
        const out = {
          name: t.name,
          description: c ? `${t.description} Runs only after the user confirms (202 confirmation_required).` : t.description,
          input_schema: t.input_schema,
          required_scope: t.required_scope || 'read',
        };
        if (t.requires_capability) out.requires_capability = t.requires_capability;
        if (c) { out.confirmation = c.required ? 'conditional' : 'required'; out.risk = c.risk; }
        return out;
      }),
      instructions: `You have access to ${options.name} through Servio. Call tools with POST ${abs('/v1/tools/{tool_name}')} and `
        + "a Bearer token. Destructive and financial tools answer 202 confirmation_required: show the user the summary and "
        + 'confirm_url, say nothing has been done yet, and wait; after the user confirms, repeat the same call with confirmation_id.',
      usage: { tools_endpoint: abs('/v1/tools/{tool_name}'), method: 'POST', headers: { Authorization: 'Bearer {access_token}', 'Content-Type': 'application/json' } },
      // legacy keys (pre-1.2 sidecar manifests) — kept so existing readers keep working
      protocol: 'servio/1.0',
      plugin: { slug: options.slug, name: options.name, version: options.version },
      kit: { name: 'servio-sidecar-kit', version: KIT_VERSION },
    };
  }

  // ── browser CSRF (cookie-bound token) ───────────────────────────────────────
  function csrfFor(req, res) {
    const cookies = parseCookies(req.headers.cookie);
    let sid = cookies.servio_sid;
    let s = sid && csrfSessions.get(sid);
    if (!s || s.exp < now()) {
      sid = b64url(crypto.randomBytes(24));
      s = { token: b64url(crypto.randomBytes(24)), exp: now() + TTL.csrf };
      csrfSessions.set(sid, s);
      res.setHeader('Set-Cookie', `servio_sid=${sid}; Path=${browserPrefix}; HttpOnly; SameSite=Strict${secureCookie ? '; Secure' : ''}; Max-Age=${TTL.csrf}`);
    }
    for (const [k, v] of csrfSessions) if (v.exp < now()) csrfSessions.delete(k);
    return s.token;
  }
  function csrfValid(req) {
    const sid = parseCookies(req.headers.cookie).servio_sid;
    const s = sid && csrfSessions.get(sid);
    const sent = req.body && req.body.csrf_token;
    return !!(s && s.exp >= now() && sent && safeEqual(sent, s.token));
  }
  function browserOnly(req, res, lang) {
    // SPEC §9.11 / §9.12: decision forms refuse Bearer / API-key requests.
    if (req.headers.authorization) {
      res.status(403).type('html').send(page(lang, T[lang].error, '<p class="err">Bearer / API-key requests are refused on this page.</p>'));
      return false;
    }
    return true;
  }
  function signIn(body) {
    const u = users[String(body.username || '')];
    const okPass = verifyPassword(body.password, u ? u.password_hash : 'scrypt$AAAAAAAAAAAAAAAAAAAAAA==$AAAA');
    return u && okPass ? u : null;
  }

  // ── OAuth: authorize ────────────────────────────────────────────────────────
  function authorizeParams(src) {
    return {
      response_type: String(src.response_type || ''),
      client_id: String(src.client_id || ''),
      redirect_uri: src.redirect_uri === undefined ? '' : String(src.redirect_uri),
      scope: String(src.scope || 'read'),
      state: src.state === undefined ? '' : String(src.state),
      code_challenge: String(src.code_challenge || ''),
      code_challenge_method: String(src.code_challenge_method || ''),
    };
  }
  /** Validate client + redirect first; null → caller must show a 400 page and never redirect. */
  function resolveClient(p) {
    const cid = normalizeClientId(p.client_id);
    if (!cid) return { error: 'unknown client_id' };
    const redirect = validateRedirectUri(clients[cid], p.redirect_uri);
    if (!redirect) return { error: 'redirect_uri is not registered for this client' };
    return { client: clients[cid], redirect };
  }
  function redirectOrPage(res, lang, redirect, params, title, html) {
    if (redirect === OOB) return res.status(params.error ? 400 : 200).type('html').send(page(lang, title, html));
    const u = new URL(redirect);
    for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== '') u.searchParams.set(k, v);
    return res.redirect(302, u.toString());
  }
  function requestErrors(p) {
    if (p.response_type !== 'code') return ['unsupported_response_type', 'response_type must be code'];
    if (!/^[A-Za-z0-9_-]{43,128}$/.test(p.code_challenge)) return ['invalid_request', 'code_challenge is required (PKCE)'];
    if (p.code_challenge_method !== 'S256') return ['invalid_request', 'code_challenge_method must be S256'];
    const requested = parseScope(p.scope);
    if (!requested.length || requested.some((s) => !SCOPES[s])) return ['invalid_scope', 'unknown scope'];
    return null;
  }
  function consentForm(req, res, lang, p, client, message) {
    const t = T[lang];
    const csrf = csrfFor(req, res);
    const hidden = Object.entries(p).map(([k, v]) => `<input type="hidden" name="${esc(k)}" value="${esc(v)}">`).join('');
    const scopes = parseScope(p.scope).map((s) => `<li>${esc(s)} — ${esc(SCOPES[s])}</li>`).join('');
    return page(lang, options.name, `<p><b>${esc(client.name)}</b> ${t.wants} <b>${esc(options.name)}</b> ${t.withScopes}:</p><ul>${scopes}</ul>`
      + (message ? `<p class="err">${esc(message)}</p>` : '')
      + `<form method="post" action="${esc(browserPrefix)}/oauth/authorize">${hidden}<input type="hidden" name="csrf_token" value="${esc(csrf)}">`
      + `<p>${t.signin}</p><label>${t.user}<input type="text" name="username" autocomplete="username"></label>`
      + `<label>${t.pass}<input type="password" name="password" autocomplete="current-password"></label>`
      + `<button type="submit" name="decision" value="approve">${t.approve}</button><button type="submit" name="decision" value="deny">${t.deny}</button></form>`);
  }

  function getAuthorize(req, res) {
    const lang = langOf(req);
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Frame-Options', 'DENY');
    const p = authorizeParams(req.query);
    const r = resolveClient(p);
    if (r.error) return res.status(400).type('html').send(page(lang, T[lang].error, `<p class="err">${esc(r.error)}</p>`));
    const bad = requestErrors(p);
    if (bad) return redirectOrPage(res, lang, r.redirect, { error: bad[0], error_description: bad[1], state: p.state }, T[lang].error, `<p class="err">${esc(bad[0])}: ${esc(bad[1])}</p>`);
    if (!Object.keys(users).length) return res.status(503).type('html').send(page(lang, T[lang].error, `<p class="err">${T[lang].notConfigured}</p>`));
    return res.status(200).type('html').send(consentForm(req, res, lang, { ...p, redirect_uri: p.redirect_uri }, r.client));
  }

  function postAuthorize(req, res) {
    const lang = langOf(req);
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Frame-Options', 'DENY');
    if (!browserOnly(req, res, lang)) return undefined;
    const body = req.body || {};
    const p = authorizeParams(body);
    // Same client + redirect check as GET, before acting on approve OR deny (SPEC §5.7.1 / §5.7.3).
    const r = resolveClient(p);
    if (r.error) return res.status(400).type('html').send(page(lang, T[lang].error, `<p class="err">${esc(r.error)}</p>`));
    if (!csrfValid(req)) return res.status(403).type('html').send(page(lang, T[lang].error, '<p class="err">Invalid or missing CSRF token — reload the page.</p>'));
    const bad = requestErrors(p);
    if (bad) return redirectOrPage(res, lang, r.redirect, { error: bad[0], error_description: bad[1], state: p.state }, T[lang].error, `<p class="err">${esc(bad[0])}</p>`);
    if (body.decision !== 'approve') {
      store.audit('consent_denied', { client: r.client.id });
      return redirectOrPage(res, lang, r.redirect, { error: 'access_denied', error_description: 'The user denied access', state: p.state }, T[lang].deny, `<p>${T[lang].denied}</p>`);
    }
    const user = signIn(body);
    if (!user) return res.status(401).type('html').send(consentForm(req, res, lang, p, r.client, T[lang].badLogin));
    if (user.blocked) return res.status(403).type('html').send(page(lang, T[lang].error, '<p class="err">user_blocked</p>'));
    const scopes = parseScope(p.scope).filter((s) => user.scopes.includes(s));
    if (!scopes.length) {
      return redirectOrPage(res, lang, r.redirect, { error: 'invalid_scope', error_description: 'The user may not grant these scopes', state: p.state }, T[lang].error, '<p class="err">invalid_scope</p>');
    }
    const code = randomToken('', 32);
    store.data.codes[sha256(code)] = {
      client: r.client.id, redirect_uri: r.redirect, user: user.username, scopes, challenge: p.code_challenge,
      exp: now() + TTL.code, used: false, pair: null,
    };
    store.save();
    store.audit('consent_approved', { client: r.client.id, user: user.username, scopes });
    return redirectOrPage(res, lang, r.redirect, { code, state: p.state }, T[lang].approve, `<p>${T[lang].code}</p><pre>${esc(code)}</pre>`);
  }

  // ── OAuth: token + revoke ───────────────────────────────────────────────────
  function oauthError(res, status, error, description) {
    if (status === 401) res.setHeader('WWW-Authenticate', 'Basic realm="servio", error="invalid_client"');
    return res.status(status).set({ 'Cache-Control': 'no-store', Pragma: 'no-cache' }).json({ error, error_description: description });
  }
  function revokePair(pair) {
    if (!pair) return;
    for (const [k, r] of Object.entries(store.data.tokens)) if (r.pair === pair) delete store.data.tokens[k];
  }
  function issuePair(client, user, scopes, extra = {}) {
    const pair = b64url(crypto.randomBytes(12));
    const access = randomToken('sca_', 96);
    const refresh = randomToken('scr_', 96);
    store.data.tokens[sha256(access)] = { type: 'access', pair, client, user, scopes, exp: now() + TTL.access, ...extra };
    store.data.tokens[sha256(refresh)] = { type: 'refresh', pair, client, user, scopes, exp: now() + TTL.refresh, ...extra };
    return { pair, body: { access_token: access, token_type: 'Bearer', expires_in: TTL.access, refresh_token: refresh, refresh_token_expires_in: TTL.refresh, scope: scopes.join(' ') } };
  }

  function postToken(req, res) {
    const b = req.body || {};
    const grantType = String(b.grant_type || '');
    if (!grantType) return oauthError(res, 400, 'invalid_request', 'grant_type is required');
    if (grantType !== 'authorization_code' && grantType !== 'refresh_token') return oauthError(res, 400, 'unsupported_grant_type', 'unsupported grant_type');
    // kit 1.2.0: a pair minted by the prompt generator belongs to Goldnat; goldnat may refresh it under either of its
    // client ids (goldnat / webmcp-master) or without one — any other client is refused as before.
    const genRec = grantType === 'refresh_token' && b.refresh_token ? store.data.tokens[sha256(b.refresh_token)] : null;
    const generatorPair = !!(genRec && genRec.source === 'generator');
    if (!b.client_id && !generatorPair) return oauthError(res, 400, 'invalid_request', 'client_id is required');
    const cid = b.client_id ? normalizeClientId(b.client_id) : 'goldnat';
    if (!cid) return oauthError(res, 401, 'invalid_client', 'unknown client');

    if (grantType === 'authorization_code') {
      if (!b.code) return oauthError(res, 400, 'invalid_request', 'code is required');
      if (!b.code_verifier) return oauthError(res, 400, 'invalid_request', 'code_verifier is required');
      const key = sha256(b.code);
      const rec = store.data.codes[key];
      if (!rec) return oauthError(res, 400, 'invalid_grant', 'invalid authorization code');
      if (rec.used) {
        revokePair(rec.pair); // replay of a used code → revoke what it issued (RFC 6749 §4.1.2)
        store.save();
        return oauthError(res, 400, 'invalid_grant', 'authorization code already used');
      }
      // Any failed attempt below invalidates the code for every later exchange (SPEC §5.7.5 step 4).
      const fail = (desc) => { rec.used = true; store.save(); return oauthError(res, 400, 'invalid_grant', desc); };
      if (rec.exp < now()) return fail('authorization code expired');
      if (rec.client !== cid) return fail('code was issued to another client');
      const sentRedirect = b.redirect_uri === undefined || b.redirect_uri === '' ? null : String(b.redirect_uri);
      if (sentRedirect === null ? rec.redirect_uri !== OOB : sentRedirect !== rec.redirect_uri) return fail('redirect_uri does not match');
      const challenge = b64url(crypto.createHash('sha256').update(String(b.code_verifier)).digest());
      if (!safeEqual(challenge, rec.challenge)) return fail('PKCE verification failed');
      const user = users[rec.user];
      if (!user || user.blocked) return fail('user no longer allowed');
      const issued = issuePair(cid, user.username, rec.scopes.filter((s) => user.scopes.includes(s)));
      rec.used = true;
      rec.pair = issued.pair;
      store.save();
      store.audit('token_issued', { client: cid, user: user.username, scopes: rec.scopes });
      return res.status(200).set({ 'Cache-Control': 'no-store', Pragma: 'no-cache' }).json(issued.body);
    }

    if (!b.refresh_token) return oauthError(res, 400, 'invalid_request', 'refresh_token is required');
    const rec = store.data.tokens[sha256(b.refresh_token)];
    if (!rec || rec.type !== 'refresh' || rec.exp < now()) return oauthError(res, 400, 'invalid_grant', 'invalid refresh token');
    const sameClient = rec.client === cid || (rec.source === 'generator' && GOLDNAT_CLIENTS.includes(cid));
    if (!sameClient) return oauthError(res, 400, 'invalid_grant', 'refresh token was issued to another client');
    const user = users[rec.user];
    if (!user || user.blocked) { revokePair(rec.pair); store.save(); return oauthError(res, 400, 'invalid_grant', 'user no longer allowed'); }
    revokePair(rec.pair); // rotation: the old pair stops working
    const issued = issuePair(rec.client, user.username, rec.scopes.filter((s) => user.scopes.includes(s)), rec.source ? { source: rec.source } : {});
    store.save();
    store.audit('token_refreshed', { client: cid, user: user.username });
    return res.status(200).set({ 'Cache-Control': 'no-store', Pragma: 'no-cache' }).json(issued.body);
  }

  function postRevoke(req, res) {
    const b = req.body || {};
    res.set({ 'Cache-Control': 'no-store', Pragma: 'no-cache' });
    if (!b.token) return res.status(400).json({ error: 'invalid_request', error_description: 'token is required' });
    const rec = store.data.tokens[sha256(b.token)];
    if (rec) {
      revokePair(rec.pair);
      store.save();
      store.audit('token_revoked', { client: rec.client, user: rec.user });
    }
    return res.status(200).json({ revoked: true });
  }

  // ── tool calls ──────────────────────────────────────────────────────────────
  function toolError(res, status, code, message, data) {
    return res.status(status).json({ success: false, code, message, error: message, ...(data ? { data } : {}) });
  }
  function bearer(req, res) {
    const m = /^Bearer\s+(\S+)$/i.exec(String(req.headers.authorization || ''));
    const rec = m && store.data.tokens[sha256(m[1])];
    if (!rec || rec.type !== 'access' || rec.exp < now()) {
      res.setHeader('WWW-Authenticate', 'Bearer realm="servio"');
      toolError(res, 401, 'unauthorized', 'Missing, invalid, expired or revoked Bearer token');
      return null;
    }
    const user = users[rec.user];
    if (!user) { toolError(res, 401, 'unauthorized', 'Unknown user'); return null; }
    if (user.blocked) { toolError(res, 403, 'user_blocked', 'This user is blocked'); return null; }
    return { ...rec, scopes: rec.scopes.filter((s) => user.scopes.includes(s)) };
  }
  function rateLimited(res, userId) {
    const t = now();
    const list = (hits.get(userId) || []).filter((x) => x > t - 3600);
    const lastMinute = list.filter((x) => x > t - 60).length;
    if (lastMinute >= RATE.perMinute) {
      toolError(res, 429, 'rate_limited', `Rate limit exceeded: ${RATE.perMinute} requests per minute`, { retry_after: 60 - (t - Math.min(...list.filter((x) => x > t - 60))), limit: RATE.perMinute, current: lastMinute + 1 });
      return true;
    }
    if (list.length >= RATE.perHour) {
      toolError(res, 429, 'rate_limited', `Rate limit exceeded: ${RATE.perHour} requests per hour`, { retry_after: 3600 - (t - list[0]), limit: RATE.perHour, current: list.length + 1 });
      return true;
    }
    list.push(t);
    hits.set(userId, list);
    return false;
  }
  function validate(tool, params) {
    const req = (tool.input_schema && tool.input_schema.required) || [];
    const missing = req.filter((k) => params[k] === undefined || params[k] === null || params[k] === '');
    return missing.length ? `Missing required parameter(s): ${missing.join(', ')}` : null;
  }
  function errorResult(err) {
    const up = Number(err.statusCode) || 0;
    let status = 500;
    let code = err.code || 'internal_error';
    if (err.code === 'validation_error') status = 422;
    else if (err.code === 'forbidden' || err.code === 'not_allowed') status = 403;
    else if ([400, 404, 409, 422].includes(up)) status = up;
    else if (up >= 401) { status = 502; code = code === 'internal_error' ? 'upstream_error' : code; }
    const message = err.publicMessage || err.message || 'Internal error';
    return { status, body: { success: false, code, message, error: message } };
  }
  async function run(tool, params, ctx) {
    if (tool.requires_capability && !(await hasCapability(tool.requires_capability))) return capabilityMissing(tool);
    try {
      const data = await execute(tool, params, ctx);
      return { status: 200, body: { success: true, data } };
    } catch (err) {
      return errorResult(err);
    }
  }

  // ── user confirmation (user-confirm-v1) ─────────────────────────────────────
  function summaryOf(tool, params, lang) {
    const c = confirmationOf(tool);
    const tpl = c && c.summary ? (c.summary[lang] || c.summary.en) : null;
    return tpl ? fill(tpl, params) : (lang === 'he' ? `הפעלת הפעולה "${tool.name}"` : `Run the action "${tool.name}"`);
  }
  function pendingEnvelope(rec, extra) {
    const body = {
      success: false,
      status: rec.status === 'executing' ? 'executing' : 'pending_confirmation',
      code: 'confirmation_required',
      message: 'Not executed. Show the user the summary and confirm_url and wait for the user to confirm; do not call this tool again on your own.',
      confirmation_id: rec.id,
      confirm_url: abs(`/confirm/${rec.id}`),
      status_url: abs(`/confirmations/${rec.id}`),
      expires_at: new Date(rec.exp * 1000).toISOString(),
      expires_in: Math.max(0, rec.exp - now()),
      tool: rec.tool,
      risk: rec.risk,
      summary: rec.summary.en,
      summary_he: rec.summary.he,
      user_message: `${rec.summary.en} — nothing has been done yet; confirm or reject it at the link.`,
      preview: { ...rec.preview, summary: rec.summary.en },
      flow: 'user-confirm-v1',
      ...(extra || {}),
    };
    return { ...body, data: { ...body } };
  }
  function reportConfirmation(res, rec) {
    if (rec.status === 'pending' && rec.exp < now()) { rec.status = 'expired'; store.save(); store.audit('expired', { id: rec.id, tool: rec.tool, user: rec.user }); }
    if (rec.status === 'pending' || rec.status === 'executing') return res.status(202).json(pendingEnvelope(rec));
    if (rec.status === 'rejected') return toolError(res, 410, 'confirmation_rejected', 'The user rejected this action. It is final — ask the user before starting again.');
    if (rec.status === 'expired') return toolError(res, 410, 'confirmation_expired', 'This confirmation expired. It is final — ask the user before starting again.');
    rec.delivered_at = rec.delivered_at || now();
    store.save();
    const r = rec.result || { status: 500, body: { success: false, code: 'internal_error', message: 'missing result' } };
    return res.status(r.status).json({ ...r.body, confirmation: { id: rec.id, status: rec.status } });
  }
  function confirmationGate(req, res, tool, params, auth) {
    const c = confirmationOf(tool);
    if (!c || (typeof c.required === 'function' && !c.required(params))) return false;
    const argsHash = sha256(canonicalJson(params));
    const list = store.data.confirmations;
    const reqId = req.body && req.body.confirmation_id;
    if (reqId) {
      const rec = list[String(reqId)];
      if (!rec || rec.user !== auth.user || rec.client !== auth.client) { toolError(res, 404, 'confirmation_not_found', 'Unknown confirmation_id'); return true; }
      if (rec.tool !== tool.name || rec.args_hash !== argsHash) {
        store.audit('mismatch', { id: rec.id, tool: tool.name, user: auth.user });
        toolError(res, 409, 'confirmation_mismatch', 'confirmation_id belongs to another tool or other arguments');
        return true;
      }
      reportConfirmation(res, rec);
      return true;
    }
    const t = now();
    const same = Object.values(list).filter((r) => r.user === auth.user && r.client === auth.client && r.tool === tool.name && r.args_hash === argsHash);
    const pending = same.find((r) => r.status === 'pending' && r.exp >= t);
    if (pending) { res.status(202).json(pendingEnvelope(pending, { reused: true })); return true; }
    const recent = same.find((r) => (r.status === 'executed' || r.status === 'failed') && !r.delivered_at && t - r.decided_at <= TTL.confirm
      || (r.status === 'executed' || r.status === 'failed') && t - r.decided_at <= TTL.duplicateWindow);
    if (recent && !(req.body && req.body.confirmation_new === true)) {
      store.audit('duplicate_blocked', { id: recent.id, tool: tool.name, user: auth.user });
      recent.delivered_at = recent.delivered_at || t;
      store.save();
      res.status(recent.result.status).json({ ...recent.result.body, message: 'Already executed - not run again.', confirmation: { id: recent.id, status: recent.status, already_executed: true } });
      return true;
    }
    const id = randomToken('conf_', 24);
    const rec = {
      id, user: auth.user, client: auth.client, tool: tool.name, args_hash: argsHash, params, risk: c.risk,
      summary: { en: summaryOf(tool, params, 'en'), he: summaryOf(tool, params, 'he') },
      preview: { ...params }, status: 'pending', created_at: t, exp: t + TTL.confirm, decided_at: null, delivered_at: null, result: null,
    };
    list[id] = rec;
    store.save();
    store.audit('requested', { id, tool: tool.name, user: auth.user, client: auth.client });
    res.status(202).json(pendingEnvelope(rec));
    return true;
  }

  async function postTool(req, res) {
    const auth = bearer(req, res);
    if (!auth) return undefined;
    if (rateLimited(res, auth.user)) return undefined;
    const tool = byName[req.params.name];
    if (!tool) return toolError(res, 404, 'not_found', 'Tool not found');
    const scope = tool.required_scope || 'read';
    if (!auth.scopes.includes(scope)) return toolError(res, 403, 'insufficient_scope', `This tool needs the '${scope}' scope`);
    const raw = req.body;
    if (raw !== undefined && (raw === null || typeof raw !== 'object' || Array.isArray(raw))) return toolError(res, 422, 'validation_error', 'Body must be a JSON object');
    const params = { ...(raw || {}) };
    delete params.confirmation_id;
    delete params.confirmation_new;
    if (confirmationOf(tool)) delete params.confirm; // an agent flag is never a confirmation
    const invalid = validate(tool, params);
    if (invalid) return toolError(res, 422, 'validation_error', invalid);
    if (typeof tool.validate === 'function') {
      // Tool-level checks (allow-lists …) run BEFORE a confirmation is queued: never ask the user
      // to confirm something that will be refused anyway.
      try { tool.validate(params); } catch (err) { const r = errorResult(err); return res.status(r.status).json(r.body); }
    }
    if (tool.requires_capability && !(await hasCapability(tool.requires_capability))) {
      const r = capabilityMissing(tool);
      return res.status(r.status).json(r.body);
    }
    if (confirmationGate(req, res, tool, params, auth)) return undefined;
    const r = await run(tool, params, { user: auth.user, client: auth.client, scopes: auth.scopes });
    return res.status(r.status).json(r.body);
  }

  function getStatus(req, res) {
    const auth = bearer(req, res);
    if (!auth) return undefined;
    const rec = store.data.confirmations[req.params.id];
    if (!rec || rec.user !== auth.user || rec.client !== auth.client) return toolError(res, 404, 'confirmation_not_found', 'Unknown confirmation_id');
    return reportConfirmation(res, rec);
  }

  // ── confirmation page (the USER decides) ────────────────────────────────────
  function confirmPage(req, res, rec, lang, message) {
    const t = T[lang];
    const csrf = csrfFor(req, res);
    if (rec.status === 'pending' && rec.exp < now()) { rec.status = 'expired'; store.save(); }
    const tech = `<details><summary>${t.tech}</summary><pre>${esc(rec.tool)}\n${esc(JSON.stringify(rec.preview, null, 2))}</pre></details>`;
    if (rec.status !== 'pending') {
      const msg = rec.status === 'rejected' ? t.rejected : rec.status === 'expired' ? t.expired : t.done;
      return page(lang, t.confirmTitle, `<p><b>${esc(rec.summary[lang] || rec.summary.en)}</b></p><p>${msg}</p>${tech}`);
    }
    return page(lang, t.confirmTitle, `<p><b>${esc(rec.summary[lang] || rec.summary.en)}</b></p><p>${t.nothing}</p>${tech}`
      + (message ? `<p class="err">${esc(message)}</p>` : '')
      + `<form method="post" action="${esc(browserPrefix)}/confirm/${esc(rec.id)}"><input type="hidden" name="csrf_token" value="${esc(csrf)}">`
      + `<p>${t.signin}</p><label>${t.user}<input type="text" name="username" autocomplete="username"></label>`
      + `<label>${t.pass}<input type="password" name="password" autocomplete="current-password"></label>`
      + `<button type="submit" name="decision" value="approve">${t.confirmRun}</button><button type="submit" name="decision" value="reject">${t.reject}</button></form>`);
  }
  function getConfirm(req, res) {
    const lang = langOf(req);
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Frame-Options', 'DENY');
    const rec = store.data.confirmations[req.params.id];
    if (!rec) return res.status(404).type('html').send(page(lang, T[lang].error, '<p class="err">confirmation_not_found</p>'));
    return res.status(200).type('html').send(confirmPage(req, res, rec, lang));
  }
  async function postConfirm(req, res) {
    const lang = langOf(req);
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Frame-Options', 'DENY');
    if (!browserOnly(req, res, lang)) return undefined;
    const rec = store.data.confirmations[req.params.id];
    if (!rec) return res.status(404).type('html').send(page(lang, T[lang].error, '<p class="err">confirmation_not_found</p>'));
    if (!csrfValid(req)) return res.status(403).type('html').send(page(lang, T[lang].error, '<p class="err">Invalid or missing CSRF token — reload the page.</p>'));
    const user = signIn(req.body || {});
    if (!user) return res.status(401).type('html').send(confirmPage(req, res, rec, lang, T[lang].badLogin));
    if (user.username !== rec.user) return res.status(403).type('html').send(page(lang, T[lang].error, `<p class="err">${T[lang].notYours}</p>`));
    if (user.blocked) return res.status(403).type('html').send(page(lang, T[lang].error, '<p class="err">user_blocked</p>'));
    if (rec.status !== 'pending' || rec.exp < now()) return res.status(409).type('html').send(confirmPage(req, res, rec, lang));
    const decision = String((req.body || {}).decision || '');
    if (decision !== 'approve') {
      rec.status = 'rejected';
      rec.decided_at = now();
      store.save();
      store.audit('rejected', { id: rec.id, tool: rec.tool, user: rec.user });
      return res.status(200).type('html').send(confirmPage(req, res, rec, lang));
    }
    // Single use: the status flips before the first await, so a second POST sees 'executing'.
    rec.status = 'executing';
    rec.decided_at = now();
    store.save();
    store.audit('confirmed', { id: rec.id, tool: rec.tool, user: rec.user });
    const tool = byName[rec.tool];
    const result = tool
      ? await run(tool, rec.params, { user: rec.user, client: rec.client, confirmed: true })
      : { status: 404, body: { success: false, code: 'not_found', message: 'Tool not found' } };
    rec.result = result;
    rec.status = result.status === 200 ? 'executed' : 'failed';
    rec.decided_at = now();
    store.save();
    store.audit(rec.status === 'executed' ? 'executed' : 'execution_failed', { id: rec.id, tool: rec.tool, user: rec.user });
    const ok = result.status === 200;
    return res.status(200).type('html').send(page(lang, T[lang].confirmTitle, `<p><b>${esc(rec.summary[lang] || rec.summary.en)}</b></p>`
      + `<p>${ok ? T[lang].done : `${T[lang].error}: ${esc(result.body.message)}`}</p>`));
  }

  // ── goldnat prompt generator (kit 1.2.0) ────────────────────────────────────
  // The hosted cores (WordPress / XenForo / NodeBB …) give a signed-in user a page that mints a token pair for
  // that user and prints a copy-ready prompt for goldnat (servio_addSite …). Same here, for the sidecar's own
  // users: GET shows sign-in or the buttons; every POST needs the CSRF token bound to an HttpOnly SameSite=Strict
  // cookie; tokens are shown once (no-store) and stored only as SHA-256; the audit log never holds token values.
  const genPath = `${publicPath}/ai-connect/`;
  const genCookiePath = `${publicPath}/ai-connect`;
  const genSessions = new Map(); // cookie id → { user, csrf, exp }
  const loginFails = new Map(); // user name → [unix seconds]
  const promptsMade = new Map(); // user name → [unix seconds]
  function windowCount(map, key, windowSec) {
    const t = now();
    if (map.size > 5000 && !map.has(key)) map.clear(); // bound memory against made-up user names
    const list = (map.get(key) || []).filter((x) => x > t - windowSec);
    map.set(key, list);
    return list;
  }
  function genSession(req, res, { fresh = false } = {}) {
    const sid = parseCookies(req.headers.cookie).servio_gen;
    let s = !fresh && sid && genSessions.get(sid);
    if (s && s.exp >= now()) return s;
    if (sid) genSessions.delete(sid);
    const id = b64url(crypto.randomBytes(24));
    s = { id, user: null, csrf: b64url(crypto.randomBytes(24)), exp: now() + TTL.csrf };
    genSessions.set(id, s);
    res.setHeader('Set-Cookie', `servio_gen=${id}; Path=${genCookiePath}; HttpOnly; SameSite=Strict${secureCookie ? '; Secure' : ''}; Max-Age=${TTL.csrf}`);
    for (const [k, v] of genSessions) if (v.exp < now()) genSessions.delete(k);
    return s;
  }
  function genSessionFromCookie(req) {
    const sid = parseCookies(req.headers.cookie).servio_gen;
    const s = sid && genSessions.get(sid);
    return s && s.exp >= now() ? s : null;
  }
  function schemaHint(tool, maxOptional = 3) {
    const props = (tool.input_schema && tool.input_schema.properties) || {};
    const names = Object.keys(props);
    if (!names.length) return 'no arguments';
    const required = new Set((tool.input_schema && tool.input_schema.required) || []);
    const req = []; const opt = [];
    for (const n of names) {
      const spec = props[n] || {};
      let part = `${n}=${spec.type || 'string'}`;
      if (required.has(n)) { req.push(part); continue; }
      if (spec.default !== undefined) part += ` (default ${spec.default})`;
      opt.push(part);
    }
    if (req.length) req[req.length - 1] += ' [required]';
    const shown = opt.slice(0, maxOptional);
    let hint = req.concat(shown).join(', ');
    if (opt.length > shown.length) hint += `, +${opt.length - shown.length} more`;
    return hint;
  }
  /** Same format as the hosted cores' generator (NodeBB info.js buildPrompt / XF InfoPage). */
  function buildPrompt(accessToken, refreshToken, scopes, visible) {
    let siteNameMcp = publicUrl;
    try { const u = new URL(publicUrl); siteNameMcp = u.hostname + u.pathname.replace(/\/+$/, ''); } catch (_e) { /* keep */ }
    const siteKey = siteNameMcp.replace(/[^a-zA-Z0-9_-]/g, '_');
    const siteName = String(options.name || options.slug).replace(/[\u0000-\u001f\u007f]/g, ' ').slice(0, 120);
    const listed = visible.filter((t) => scopes.includes(t.required_scope || 'read'));
    const L = [];
    L.push(`You have access to ${siteName} via AI Connect (Servio sidecar).`);
    L.push('');
    L.push('## Add site (goldnat.ai recommended)');
    L.push('Call servio_addSite (or webmcp_addSite for backward compat) with these parameters:');
    L.push(`  name:          "${siteNameMcp}"`);
    L.push(`  manifest_url:  "${abs('/manifest')}"`);
    L.push(`  token_url:     "${abs('/oauth/token')}"`);
    L.push(`  token:         "Bearer ${accessToken}"`);
    L.push(`  refresh_token: "${refreshToken}"`);
    L.push('');
    L.push('IMPORTANT: Paste BOTH token and refresh_token — otherwise the connection will stop working after 1 hour.');
    L.push('');
    L.push(`Permissions of this token: ${scopes.join(' ')}`);
    L.push('After adding the site, call these tools by EXACT name (do not search — use directly):');
    for (const t of listed) {
      const mcpName = `${siteKey}_${t.name.replace('.', '_')}`;
      L.push(`  ${mcpName.padEnd(50)} <- ${schemaHint(t)}${confirmationOf(t) ? ' [needs user confirmation]' : ''}`);
    }
    L.push('');
    if (listed.some((t) => confirmationOf(t))) {
      L.push("## Actions that need the user's confirmation");
      L.push('Tools marked [needs user confirmation] do NOT run when you call them. They answer HTTP 202');
      L.push('"confirmation_required" with a "summary" and a "confirm_url". Tell the user the summary, give them');
      L.push('the confirm_url (they confirm there with their user name and password), and say nothing has happened');
      L.push('yet. Never repeat the call on your own. After the user confirms, call the same tool with the same');
      L.push('arguments plus "confirmation_id" (or GET "status_url") to read the result.');
      L.push('');
    }
    L.push('## Direct calls (when MCP is not available)');
    L.push(`  POST ${abs('/v1/tools/{tool_name}')}`);
    L.push(`  Authorization: Bearer ${accessToken}`);
    L.push('  Content-Type: application/json');
    L.push('  body: the tool arguments as a JSON object, e.g. {} for a tool with no arguments');
    L.push('Tokens are accepted ONLY in the Authorization header (never in the URL).');
    L.push('');
    L.push('## Token Refresh (valid 30 days)');
    L.push('When access_token expires (after 1 hour), refresh it:');
    L.push(`  POST ${abs('/oauth/token')}`);
    L.push('  Content-Type: application/json');
    L.push(`  {"grant_type":"refresh_token","refresh_token":"${refreshToken}","client_id":"goldnat"}`);
    L.push('Response contains a new access_token + new refresh_token (old pair is revoked).');
    L.push('');
    L.push('## Revoke a token (when you no longer need access)');
    L.push(`  POST ${abs('/oauth/revoke')}`);
    L.push('  Content-Type: application/json');
    L.push('  {"token":"<the access or refresh token>"}');
    L.push(`The user can also revoke all their tokens on ${publicUrl}/ai-connect/ (sign in → "Revoke all my tokens").`);
    L.push('');
    L.push('IMPORTANT: Do NOT use webmcp tool search — it may return tools from other sites.');
    L.push('Call the tools listed above by their EXACT full name.');
    L.push('Security note: This token acts on behalf of the user who generated it. Handle it with care.');
    return L.join('\n');
  }
  function genPage(req, res, lang, { status = 200, message = '', s = null } = {}) {
    const t = T[lang];
    const sess = s || genSession(req, res);
    const csrfField = `<input type="hidden" name="csrf_token" value="${esc(sess.csrf)}">`;
    const user = sess.user && users[sess.user];
    const m = abs('/manifest');
    let body = `<h1>${esc(options.name)}</h1><p>${t.genIntro}</p>` + (message ? `<p class="err">${esc(message)}</p>` : '');
    if (!Object.keys(users).length) {
      body += `<p class="err">${t.notConfigured}</p>`;
    } else if (!user) {
      body += `<form method="post" action="${esc(genPath)}">${csrfField}<input type="hidden" name="action" value="login">`
        + `<p>${t.signin}</p><label>${t.user}<input type="text" name="username" autocomplete="username"></label>`
        + `<label>${t.pass}<input type="password" name="password" autocomplete="current-password"></label>`
        + `<button type="submit">${t.signinBtn}</button></form>`;
    } else {
      body += `<p>${t.signedInAs} <b>${esc(user.username)}</b> · ${t.yourScopes}: ${esc(user.scopes.join(' ') || '—')}</p>`
        + `<form method="post" action="${esc(genPath)}">${csrfField}<button type="submit" name="action" value="generate">${t.generate}</button></form>`
        + `<form method="post" action="${esc(genPath)}">${csrfField}<button type="submit" name="action" value="revoke">${t.revokeAll}</button>`
        + `<button type="submit" name="action" value="logout">${t.logout}</button></form>`;
    }
    body += `<p><small>${t.manifest}: <a href="${esc(m)}">${esc(m)}</a></small></p>`;
    return res.status(status).type('html').send(page(lang, `${t.genTitle} — ${options.name}`, body));
  }
  function genHeaders(res) {
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Pragma', 'no-cache');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Content-Security-Policy', "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'");
  }
  function getGenerator(req, res) {
    genHeaders(res);
    return genPage(req, res, langOf(req));
  }
  async function postGenerator(req, res) {
    const lang = langOf(req);
    const t = T[lang];
    genHeaders(res);
    if (!browserOnly(req, res, lang)) return undefined;
    const body = req.body || {};
    const sess = genSessionFromCookie(req);
    if (!sess || !body.csrf_token || !safeEqual(body.csrf_token, sess.csrf)) {
      // a bad token never ends a valid session (it is only refused); no session yet → start one for the next try
      return genPage(req, res, lang, { status: 403, message: `Invalid or missing CSRF token — ${t.sessionExpired}`, s: sess || genSession(req, res, { fresh: true }) });
    }
    const action = String(body.action || '');
    if (action === 'login') {
      const name = String(body.username || '').slice(0, 200);
      if (windowCount(loginFails, name, GEN_LIMIT.loginWindow).length >= GEN_LIMIT.loginFails) {
        store.audit('generator_login_locked', { user: name });
        return genPage(req, res, lang, { status: 429, message: t.tooMany, s: sess });
      }
      const user = signIn(body);
      if (!user) {
        loginFails.get(name).push(now());
        store.audit('generator_login_failed', { user: name });
        return genPage(req, res, lang, { status: 401, message: t.badLogin, s: sess });
      }
      if (user.blocked) return genPage(req, res, lang, { status: 403, message: 'user_blocked', s: sess });
      genSessions.delete(sess.id); // new session id after sign-in (no fixation)
      const fresh = genSession(req, res, { fresh: true });
      fresh.user = user.username;
      store.audit('generator_login', { user: user.username });
      return res.redirect(303, genPath);
    }
    const user = sess.user && users[sess.user];
    if (!user) return genPage(req, res, lang, { status: 401, message: t.sessionExpired, s: sess });
    if (user.blocked) return genPage(req, res, lang, { status: 403, message: 'user_blocked', s: sess });
    if (action === 'logout') {
      genSessions.delete(sess.id);
      genSession(req, res, { fresh: true });
      return res.redirect(303, genPath);
    }
    if (action === 'revoke') {
      let n = 0;
      for (const [k, r] of Object.entries(store.data.tokens)) if (r.user === user.username) { delete store.data.tokens[k]; n++; }
      store.save();
      store.audit('generator_revoke_all', { user: user.username, tokens: n });
      return genPage(req, res, lang, { message: `${t.revoked} ${n}`, s: sess });
    }
    if (action !== 'generate') return genPage(req, res, lang, { status: 400, message: 'unknown action', s: sess });
    const scopes = user.scopes.filter((s) => SCOPES[s]);
    if (!scopes.length) return genPage(req, res, lang, { status: 403, message: t.noScopes, s: sess });
    const made = windowCount(promptsMade, user.username, GEN_LIMIT.promptWindow);
    if (made.length >= GEN_LIMIT.prompts) return genPage(req, res, lang, { status: 429, message: t.tooMany, s: sess });
    made.push(now());
    const visible = await availableTools();
    const issued = issuePair('goldnat', user.username, scopes, { source: 'generator' });
    store.save();
    store.audit('token_issued', { client: 'goldnat', user: user.username, scopes, source: 'generator' });
    const prompt = buildPrompt(issued.body.access_token, issued.body.refresh_token, scopes, visible);
    const html = `<h1>${esc(options.name)}</h1><p><b>${t.steps}</b></p><p class="err">${t.promptSave}</p>`
      + `<button type="button" id="copy">${t.copy}</button><pre id="prompt">${esc(prompt)}</pre>`
      + `<p><a href="${esc(genPath)}">${t.back}</a></p>`
      + `<script>document.getElementById('copy').onclick=function(){var b=this;navigator.clipboard.writeText(document.getElementById('prompt').textContent).then(function(){b.textContent=${JSON.stringify(t.copied)};});};</script>`;
    return res.status(200).type('html').send(page(lang, `${t.promptTitle} — ${options.name}`, html));
  }

  // ── mount ───────────────────────────────────────────────────────────────────
  function mount(app, express) {
    const json = express.json({ limit: options.jsonLimit || '5mb' });
    const form = express.urlencoded({ extended: false, limit: '64kb' });
    const either = [json, form];
    app.disable('x-powered-by');
    const sendManifest = (req, res) => buildManifest().then((m) => res.json(m), () => toolError(res, 500, 'internal_error', 'manifest failed'));
    app.get(`${prefix}/manifest`, sendManifest);
    app.get('/api/aiconnect-manifest', sendManifest);
    app.get(`${prefix}/oauth/authorize`, getAuthorize);
    app.post(`${prefix}/oauth/authorize`, form, postAuthorize);
    app.post(`${prefix}/oauth/token`, either, postToken);
    app.post(`${prefix}/oauth/revoke`, either, postRevoke);
    app.post(`${prefix}/v1/tools/:name`, json, postTool);
    app.post('/api/aiconnect-tools/:name', json, postTool);
    app.get(`${prefix}/confirmations/:id`, getStatus);
    app.get(`${prefix}/confirm/:id`, getConfirm);
    app.post(`${prefix}/confirm/:id`, form, postConfirm);
    // Base path + /ai-connect/: the goldnat prompt generator (kit 1.2.0; was a bare info page in 1.1.2).
    app.get(['/', '/ai-connect', '/ai-connect/'], getGenerator);
    app.post(['/ai-connect', '/ai-connect/'], form, (req, res) => postGenerator(req, res).catch(() => toolError(res, 500, 'internal_error', 'generator failed')));
    app.get('/health', (req, res) => res.json({ ok: true, tools: tools.length, auth: 'oauth2-pkce', users_configured: Object.keys(users).length > 0 }));
    // JSON parse errors → Servio envelope, never an HTML stack trace
    // eslint-disable-next-line no-unused-vars
    app.use((err, req, res, next) => {
      if (req.path.endsWith('/oauth/token') || req.path.endsWith('/oauth/revoke')) return oauthError(res, 400, 'invalid_request', 'malformed request body');
      return toolError(res, err.status && err.status < 500 ? err.status : 400, 'validation_error', 'Malformed request body');
    });
    return app;
  }

  return { mount, buildManifest, hasCapability, store, users, clients, prefix, publicUrl };
}

/** Listen on 127.0.0.1 unless SERVIO_BIND_HOST says otherwise (put a TLS reverse proxy in front). */
function listen(app, { port, label, env = process.env }) {
  const host = env.SERVIO_BIND_HOST || '127.0.0.1';
  const p = Number(env.PORT || port);
  if (host !== '127.0.0.1' && host !== '::1' && host !== 'localhost' && !String(env.SERVIO_PUBLIC_URL || '').startsWith('https://')) {
    // eslint-disable-next-line no-console
    console.warn(`[servio] listening on ${host} without an https SERVIO_PUBLIC_URL — tokens would travel in clear text`);
  }
  return app.listen(p, host, () => {
    // eslint-disable-next-line no-console
    console.log(`${label} listening on ${host}:${p}`);
  });
}

module.exports = {
  KIT_VERSION, OOB, SCOPES, createServio, listen, hashPassword, verifyPassword, validateRedirectUri,
  canonicalJson, Store, loadUsers, loadClients,
};

// CLI: node servio-sidecar-kit.js hash-password   (password on stdin; never pass it as an argument)
if (require.main === module && process.argv[2] === 'hash-password') {
  let input = '';
  process.stdin.setEncoding('utf8');
  process.stdin.on('data', (d) => { input += d; });
  process.stdin.on('end', () => {
    const pw = input.replace(/\r?\n$/, '');
    if (pw.length < 12) { console.error('password must be at least 12 characters'); process.exit(2); }
    console.log(hashPassword(pw));
  });
}
