require('dotenv').config({ quiet: true });
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const root = __dirname;
const { isSupabaseConfigured } = require('./admin/access.cjs');
const { createAdminHandler } = require('./admin/handler.cjs');
const { createLocalAuthStore, MIN_PASSWORD_LENGTH } = require('./auth/local-store.cjs');

const supabaseActive = isSupabaseConfigured();
const localStore = supabaseActive ? null : createLocalAuthStore();
const handleAdmin = createAdminHandler(undefined, localStore ? { localStore } : {});
const diagnosticLimits = new Map();

function isPrivilegedSupabaseKey(key) {
  let role = '';
  try {
    role = JSON.parse(Buffer.from(key.split('.')[1], 'base64url').toString()).role || '';
  } catch {}
  return key.startsWith('sb_secret_') || role === 'service_role' || role === 'supabase_admin';
}

const server = http.createServer(async (req, res) => {
  let urlObj;
  let pathname;
  try {
    urlObj = new URL(req.url, 'http://localhost');
    pathname = decodeURIComponent(urlObj.pathname);
  } catch {
    res.writeHead(400);
    return res.end();
  }

  // Never allow legacy admin route via query param.
  if (pathname === '/operations.html' && urlObj.searchParams.get('page') === 'admin') {
    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
    return res.end('Not found');
  }

  try {
    if (await handleAdmin(req, res, pathname)) return;
  } catch (err) {
    console.error('[server] Request handler error:', err.message);
    if (!res.headersSent) {
      res.writeHead(503, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
      res.end(JSON.stringify({ error: 'Service unavailable' }));
    }
    return;
  }

  if (pathname === '/auth-diagnostic') {
    if (req.method !== 'POST' || req.headers.origin !== (process.env.APP_ORIGIN || 'http://' + req.headers.host)) {
      res.writeHead(404);
      return res.end('Not found');
    }
    const now = Date.now();
    for (const [address, entry] of diagnosticLimits) {
      if (now - entry.start > 60000) diagnosticLimits.delete(address);
    }
    const key = req.socket?.remoteAddress || 'unknown';
    const entry = diagnosticLimits.get(key) || { start: now, count: 0 };
    entry.count++;
    diagnosticLimits.set(key, entry);
    if (entry.count > 20) {
      res.writeHead(429);
      return res.end();
    }
    try {
      let raw = '';
      for await (const chunk of req) {
        raw += chunk;
        if (raw.length > 512) {
          res.writeHead(413);
          return res.end();
        }
      }
      const data = JSON.parse(raw);
      const code = typeof data.code === 'string' && /^[a-zA-Z0-9_]{1,80}$/.test(data.code) ? data.code : 'unknown';
      console.warn('[auth] Client-reported authentication failure:', code);
      res.writeHead(204);
      return res.end();
    } catch {
      res.writeHead(400);
      return res.end();
    }
  }

  if (pathname === '/auth-config') {
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    if (supabaseActive) {
      const key = process.env.SUPABASE_PUBLISHABLE_KEY || '';
      if (isPrivilegedSupabaseKey(key)) {
        console.error('[auth] SUPABASE_PUBLISHABLE_KEY contains a privileged key; public configuration refused.');
        res.writeHead(503);
        return res.end(JSON.stringify({ error: 'Sign-in is temporarily unavailable. Please try again shortly.' }));
      }
      return res.end(JSON.stringify({
        mode: 'supabase',
        url: process.env.SUPABASE_URL,
        key,
        minPasswordLength: MIN_PASSWORD_LENGTH,
      }));
    }
    return res.end(JSON.stringify({
      mode: 'local',
      minPasswordLength: MIN_PASSWORD_LENGTH,
    }));
  }

  const routes = {
    '/': 'index.html',
    '/operations.html': 'operations.html',
    '/auth-ui.jsx': 'auth-ui.jsx',
    '/supabase.js': 'node_modules/@supabase/supabase-js/dist/umd/supabase.js',
  };
  if (!Object.hasOwn(routes, pathname)) {
    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
    return res.end('Not found');
  }
  fs.readFile(path.join(root, routes[pathname]), (error, data) => {
    if (error) {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      return res.end('Not found');
    }
    res.setHeader('Content-Type', pathname.endsWith('.js') || pathname.endsWith('.jsx') ? 'text/javascript; charset=utf-8' : 'text/html; charset=utf-8');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.end(data);
  });
});

const host = '0.0.0.0';
const port = Number(process.env.PORT) || 3000;
server.listen(port, host, () => {
  console.log(`AeroNexus listening on ${host}:${port} (auth mode: ${supabaseActive ? 'supabase' : 'local sqlite'})`);
  if (localStore) {
    const status = localStore.adminInitialization.status;
    if (status === 'created') console.info('[admin] Administrator initialized from environment.');
    else if (status === 'already_exists') console.info('[admin] Existing administrator found; credentials were left unchanged.');
    else if (status === 'configuration_missing') console.warn('[admin] No administrator exists; set ADMIN_EMAIL and ADMIN_PASSWORD to initialize one.');
    else console.error('[admin] Administrator initialization failed; check environment values and database permissions.');
  }
});
