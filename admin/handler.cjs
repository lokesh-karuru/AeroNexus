const fs = require('node:fs/promises');
const path = require('node:path');
const { randomUUID } = require('node:crypto');
const { createAccess, isSupabaseConfigured } = require('./access.cjs');

const notFound = res => {
  res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
  res.end('Not found');
};

async function readJsonBody(req) {
  let raw = '';
  for await (const chunk of req) {
    raw += chunk;
    if (raw.length > 8192) throw Object.assign(new Error('Request body too large.'), { status: 413, code: 'body_too_large' });
  }
  try {
    return JSON.parse(raw || '{}');
  } catch {
    throw Object.assign(new Error('Invalid JSON payload.'), { status: 400, code: 'invalid_json' });
  }
}

function getCookie(req, name) {
  const header = req.headers.cookie;
  if (!header) return undefined;
  const prefix = `${name}=`;
  const pair = header.split(';').map(v => v.trim()).find(v => v.startsWith(prefix));
  if (!pair) return undefined;
  try {
    return decodeURIComponent(pair.slice(prefix.length));
  } catch {
    return undefined;
  }
}

function formatCookie(name, value, { path: cookiePath = '/', maxAge = 3600, clear = false } = {}) {
  const secure = process.env.NODE_ENV === 'production' ? '; Secure' : '';
  return `${name}=${clear ? '' : encodeURIComponent(value)}; HttpOnly; SameSite=Strict; Path=${cookiePath}; Max-Age=${clear ? 0 : maxAge}${secure}`;
}

function json(res, value, status = 200) {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(JSON.stringify(value));
}

function checkRateLimit(map, key, limit = 60, windowMs = 60000) {
  const now = Date.now();
  for (const [ip, entry] of map) {
    if (now - entry.start > windowMs) map.delete(ip);
  }
  const entry = map.get(key) || { start: now, count: 0 };
  entry.count++;
  map.set(key, entry);
  return entry.count <= limit;
}

function expectedOrigin(req) {
  if (process.env.APP_ORIGIN) return process.env.APP_ORIGIN.replace(/\/$/, '');
  const host = String(req.headers.host || '');
  if (!host || /[\s,\/@]/.test(host)) return '';
  // Render terminates TLS at its proxy and forwards this value to the Node service.
  // Only trust the first validated scheme token; never accept an arbitrary Origin.
  const forwarded = String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim().toLowerCase();
  const scheme = forwarded === 'https' ? 'https' : forwarded === 'http' ? 'http' : (process.env.NODE_ENV === 'production' ? 'https' : 'http');
  return scheme + '://' + host;
}

function isSameOriginJsonPost(req) {
  return req.headers.origin === expectedOrigin(req) && String(req.headers['content-type'] || '').startsWith('application/json');
}

function setSecurityHeaders(res) {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Robots-Tag', 'noindex, nofollow');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
}

function createLocalHandler(localStore) {
  const authLimits = new Map();
  const adminLimits = new Map();

  return async function handleLocal(req, res, pathname) {
    const isAdmin = pathname.startsWith('/admin/');
    const isApi = pathname.startsWith('/api/');
    if (!isAdmin && !isApi) return false;

    const ip = req.socket?.remoteAddress || 'unknown';
    setSecurityHeaders(res);

    if (!['GET', 'POST'].includes(req.method)) {
      notFound(res);
      return true;
    }

    if (req.method === 'POST' && !isSameOriginJsonPost(req)) {
      notFound(res);
      return true;
    }

    // ---- Public & Normal User Auth Endpoints ----
    if (pathname === '/api/auth/session' && req.method === 'GET') {
      const userToken = getCookie(req, 'aero_user');
      const session = localStore.getUserBySession(userToken, { scope: 'user' });
      if (!session) {
        json(res, { user: null });
        return true;
      }
      // Never expose role or admin console navigation to normal users.
      const { role, ...safeUser } = session.user;
      const payload = { user: safeUser };
      if (role === 'admin') {
        payload.consoleNav = { label: 'Admin Console', href: '/admin/enter' };
      }
      json(res, payload);
      return true;
    }

    if (pathname === '/api/auth/register' && req.method === 'POST') {
      if (!checkRateLimit(authLimits, ip, 25)) {
        json(res, { error: 'Too many attempts. Please wait a moment and try again.', code: 'over_request_rate_limit' }, 429);
        return true;
      }
      try {
        const input = await readJsonBody(req);
        const result = localStore.register({
          email: input.email,
          password: input.password,
          fullName: input.full_name || input.name,
          ip,
        });
        res.setHeader('Set-Cookie', formatCookie('aero_user', result.session.token, { path: '/', maxAge: result.session.maxAgeSec }));
        json(res, { user: result.user }, 201);
      } catch (err) {
        console.error('[auth] Registration failed:', err.code || 'unknown', err.message);
        json(res, { error: err.message || 'Registration failed.', code: err.code || 'unknown' }, err.status || 400);
      }
      return true;
    }

    if (pathname === '/api/auth/login' && req.method === 'POST') {
      if (!checkRateLimit(authLimits, ip, 30)) {
        json(res, { error: 'Too many attempts. Please wait a moment and try again.', code: 'over_request_rate_limit' }, 429);
        return true;
      }
      try {
        const input = await readJsonBody(req);
        const result = localStore.login({
          email: input.email,
          password: input.password,
          remember: input.remember !== false,
          ip,
          requireAdmin: false,
        });
        res.setHeader('Set-Cookie', formatCookie('aero_user', result.session.token, { path: '/', maxAge: result.session.maxAgeSec }));
        json(res, { user: result.user });
      } catch (err) {
        console.warn('[auth] Login failed:', err.code || 'unknown');
        json(res, { error: err.message || 'Sign-in failed.', code: err.code || 'unknown' }, err.status || 401);
      }
      return true;
    }

    if (pathname === '/api/auth/forgot' && req.method === 'POST') {
      if (!checkRateLimit(authLimits, ip, 15)) {
        json(res, { error: 'Too many attempts. Please wait a moment and try again.', code: 'over_request_rate_limit' }, 429);
        return true;
      }
      try {
        const input = await readJsonBody(req);
        localStore.requestPasswordReset(input.email, { ip });
        json(res, {
          ok: true,
          message: 'If an account exists for that email, the request has been logged. Outbound email is not configured in local mode; contact an administrator to reset access.',
        });
      } catch (err) {
        json(res, { error: err.message || 'Invalid email address.', code: err.code || 'unknown' }, err.status || 400);
      }
      return true;
    }

    if (pathname === '/api/session/logout' && req.method === 'POST') {
      const userToken = getCookie(req, 'aero_user');
      localStore.revokeSession(userToken, { ip, action: 'user.logout' });
      res.setHeader('Set-Cookie', formatCookie('aero_user', '', { path: '/', clear: true }));
      json(res, { ok: true });
      return true;
    }

    if (pathname === '/api/presence' && req.method === 'POST') {
      const userToken = getCookie(req, 'aero_user');
      const session = localStore.getUserBySession(userToken, { scope: 'user' });
      if (!session) {
        json(res, { error: 'Unauthorized', code: 'session_not_found' }, 401);
        return true;
      }
      localStore.touchPresence(session.user.id);
      json(res, { ok: true });
      return true;
    }

    if (pathname === '/api/profile' && req.method === 'POST') {
      const userToken = getCookie(req, 'aero_user');
      const session = localStore.getUserBySession(userToken, { scope: 'user' });
      if (!session) {
        json(res, { error: 'Unauthorized', code: 'session_not_found' }, 401);
        return true;
      }
      try {
        const input = await readJsonBody(req);
        const updated = localStore.updateProfile(
          session.user.id,
          { fullName: input.full_name, avatarUrl: input.avatar_url },
          { ip }
        );
        json(res, { user: updated });
      } catch (err) {
        json(res, { error: err.message || 'Could not update profile.', code: err.code || 'unknown' }, err.status || 400);
      }
      return true;
    }

    if (pathname === '/api/auth/password' && req.method === 'POST') {
      if (!checkRateLimit(authLimits, ip, 20)) {
        json(res, { error: 'Too many attempts. Please wait a moment and try again.', code: 'over_request_rate_limit' }, 429);
        return true;
      }
      const userToken = getCookie(req, 'aero_user');
      const session = localStore.getUserBySession(userToken, { scope: 'user' });
      if (!session) {
        json(res, { error: 'Unauthorized', code: 'session_not_found' }, 401);
        return true;
      }
      try {
        const input = await readJsonBody(req);
        localStore.changePassword(
          session.user.id,
          { currentPassword: input.current_password, newPassword: input.password, requireCurrent: true },
          { ip }
        );
        json(res, { ok: true });
      } catch (err) {
        json(res, { error: err.message || 'Could not update password.', code: err.code || 'unknown' }, err.status || 400);
      }
      return true;
    }

    if (isApi) {
      notFound(res);
      return true;
    }

    // ---- Admin Console Routes ----
    if (req.method === 'POST' && !checkRateLimit(adminLimits, ip, 60)) {
      res.writeHead(429, { 'Retry-After': '60', 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ error: 'Too many requests. Please wait a minute and try again.' }));
      return true;
    }

    if (pathname === '/admin/login' && req.method === 'GET') {
      // Hide admin login entry from signed-in normal users.
      const userToken = getCookie(req, 'aero_user');
      const regularSession = localStore.getUserBySession(userToken, { scope: 'user' });
      if (regularSession && regularSession.user.role !== 'admin') {
        notFound(res);
        return true;
      }
      // If already signed in as an active admin, go straight to the dashboard.
      const adminToken = getCookie(req, 'aero_admin');
      if (localStore.getUserBySession(adminToken, { scope: 'admin', requireAdmin: true })) {
        res.writeHead(302, { Location: '/admin/dashboard' });
        res.end();
        return true;
      }
      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      res.end(await fs.readFile(path.join(__dirname, 'login.html')));
      return true;
    }

    if (pathname === '/admin/login' && req.method === 'POST') {
      // Block signed-in normal users from probing admin login.
      const userToken = getCookie(req, 'aero_user');
      const regularSession = localStore.getUserBySession(userToken, { scope: 'user' });
      if (regularSession && regularSession.user.role !== 'admin') {
        notFound(res);
        return true;
      }
      try {
        const input = await readJsonBody(req);
        const result = localStore.login({
          email: input.email,
          password: input.password,
          remember: false,
          ip,
          requireAdmin: true,
        });
        res.setHeader('Set-Cookie', formatCookie('aero_admin', result.session.token, { path: '/admin', maxAge: result.session.maxAgeSec }));
        json(res, { ok: true, user: { id: result.user.id, email: result.user.email, name: result.user.full_name } });
      } catch (err) {
        json(res, { error: err.message || 'Invalid administrator credentials.' }, err.status === 403 ? 401 : (err.status || 401));
      }
      return true;
    }

    if (pathname === '/admin/logout' && req.method === 'POST') {
      const adminToken = getCookie(req, 'aero_admin');
      localStore.revokeSession(adminToken, { ip, action: 'admin.logout' });
      res.setHeader('Set-Cookie', formatCookie('aero_admin', '', { path: '/admin', clear: true }));
      json(res, { ok: true });
      return true;
    }

    if (pathname === '/admin/enter' && req.method === 'GET') {
      const existingAdmin = localStore.getUserBySession(getCookie(req, 'aero_admin'), { scope: 'admin', requireAdmin: true });
      if (existingAdmin) {
        res.writeHead(302, { Location: '/admin/dashboard' });
        res.end();
        return true;
      }
      const userSession = localStore.getUserBySession(getCookie(req, 'aero_user'), { scope: 'user', requireAdmin: true });
      if (!userSession) {
        notFound(res);
        return true;
      }
      const newAdminSession = localStore.issueSessionForUser(userSession.user.id, 'admin', false);
      res.setHeader('Set-Cookie', formatCookie('aero_admin', newAdminSession.token, { path: '/admin', maxAge: newAdminSession.maxAgeSec }));
      res.writeHead(302, { Location: '/admin/dashboard' });
      res.end();
      return true;
    }

    // All remaining /admin/* routes require an active admin session.
    const adminToken = getCookie(req, 'aero_admin');
    const adminSession = localStore.getUserBySession(adminToken, { scope: 'admin', requireAdmin: true });
    if (!adminSession) {
      notFound(res);
      return true;
    }

    if (pathname === '/admin/open-dashboard' && req.method === 'GET') {
      const existingUser = localStore.getUserBySession(getCookie(req, 'aero_user'), { scope: 'user' });
      if (!existingUser || existingUser.user.id !== adminSession.user.id) {
        const userSession = localStore.issueSessionForUser(adminSession.user.id, 'user', false);
        res.setHeader('Set-Cookie', formatCookie('aero_user', userSession.token, { path: '/', maxAge: userSession.maxAgeSec }));
      }
      localStore.touchPresence(adminSession.user.id);
      res.writeHead(302, { Location: '/operations.html?page=dashboard' });
      res.end();
      return true;
    }

    if (pathname === '/admin/open-dashboard' && req.method === 'GET') {
      res.setHeader('Set-Cookie', formatCookie('aero_user', token, { path: '/', maxAge: 3600 }));
      res.writeHead(302, { Location: '/operations.html?page=dashboard' });
      res.end();
      return true;
    }

    if (pathname === '/admin/enter' && req.method === 'GET') {
      res.writeHead(302, { Location: '/admin/dashboard' });
      res.end();
      return true;
    }

    if (pathname === '/admin/dashboard' && req.method === 'GET') {
      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      res.end(await fs.readFile(path.join(__dirname, 'dashboard.html')));
      return true;
    }

    if (pathname === '/admin/api/overview' && req.method === 'GET') {
      const overview = localStore.getOverview();
      json(res, {
        ...overview,
        currentAdmin: {
          id: adminSession.user.id,
          email: adminSession.user.email,
          name: adminSession.user.full_name,
        },
        mode: 'local',
      });
      return true;
    }

    if (pathname === '/admin/api/account' && req.method === 'POST') {
      try {
        const input = await readJsonBody(req);
        localStore.setSuspension({
          actorId: adminSession.user.id,
          targetId: input.id,
          suspended: input.suspended,
          ip,
        });
        json(res, { ok: true });
      } catch (err) {
        json(res, { error: err.message || 'Account change denied.' }, err.status || 400);
      }
      return true;
    }

    if (pathname === '/admin/api/settings' && req.method === 'POST') {
      try {
        const input = await readJsonBody(req);
        const result = localStore.updateAdminCredentials({
          adminId: adminSession.user.id,
          currentPassword: input.currentPassword,
          newEmail: input.newEmail,
          newPassword: input.newPassword,
          confirmPassword: input.confirmPassword,
          ip,
        });
        // Clear both admin and bridged user cookies so re-login is required with new credentials.
        res.setHeader('Set-Cookie', [
          formatCookie('aero_admin', '', { path: '/admin', clear: true }),
          formatCookie('aero_user', '', { path: '/', clear: true }),
        ]);
        json(res, { ...result, redirect: '/admin/login' });
      } catch (err) {
        json(res, { error: err.message || 'Could not update credentials.', code: err.code || 'unknown' }, err.status || 400);
      }
      return true;
    }

    notFound(res);
    return true;
  };
}

function createAdminHandler(access, options = {}) {
  // Explicit local store mode (when Supabase is not configured and no test double was injected).
  if (options.localStore) {
    return createLocalHandler(options.localStore);
  }
  if (!access && !isSupabaseConfigured()) {
    const { createLocalAuthStore } = require('../auth/local-store.cjs');
    return createLocalHandler(createLocalAuthStore());
  }

  const resolvedAccess = access || createAccess();
  const { service, identify } = resolvedAccess;
  const attempts = new Map();
  const sessions = new Map();

  async function rows(table, columns = '*') {
    const result = [];
    for (let offset = 0; ; offset += 1000) {
      const { data, error } = await service.from(table).select(columns).range(offset, offset + 999);
      if (error) throw error;
      result.push(...data);
      if (data.length < 1000) return result;
    }
  }

  return async function handle(req, res, pathname) {
    const isAdmin = pathname.startsWith('/admin/');
    if (!isAdmin && pathname !== '/api/presence' && pathname !== '/api/session/logout') return false;

    if (isAdmin && req.method === 'POST') {
      const key = req.socket?.remoteAddress || 'unknown';
      if (!checkRateLimit(attempts, key, 60)) {
        res.writeHead(429, { 'Retry-After': '60' });
        res.end('Too many requests');
        return true;
      }
    }

    setSecurityHeaders(res);
    if (!['GET', 'POST'].includes(req.method)) {
      notFound(res);
      return true;
    }

    if (req.method === 'POST' && !isSameOriginJsonPost(req)) {
      notFound(res);
      return true;
    }

    if (pathname === '/api/session/logout' && req.method === 'POST') {
      res.setHeader('Set-Cookie', formatCookie('aero_user', '', { path: '/', clear: true }));
      json(res, { ok: true });
      return true;
    }

    const bearer = req.headers.authorization?.match(/^Bearer (.+)$/)?.[1];
    const stored = getCookie(req, 'aero_admin');
    for (const [id, entry] of sessions) {
      if (entry.expires < Date.now()) sessions.delete(id);
    }
    const token = bearer || sessions.get(stored)?.token;

    if (pathname === '/api/presence') {
      const who = await identify(bearer);
      if (!who || req.method !== 'POST') {
        json(res, { error: 'Unauthorized' }, 401);
        return true;
      }
      res.setHeader('Set-Cookie', formatCookie('aero_user', bearer, { path: '/', maxAge: 3600 }));
      const { error } = await service.from('user_presence').upsert({
        user_id: who.user.id,
        last_seen: new Date().toISOString(),
      });
      json(res, error ? { error: 'Presence unavailable' } : { ok: true }, error ? 503 : 200);
      return true;
    }

    if (pathname === '/admin/login' && req.method === 'GET') {
      const regularToken = getCookie(req, 'aero_user');
      if (regularToken) {
        const loggedIn = await identify(regularToken);
        if (loggedIn && loggedIn.account.role !== 'admin') {
          notFound(res);
          return true;
        }
      }
      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      res.end(await fs.readFile(path.join(__dirname, 'login.html')));
      return true;
    }

    if (pathname === '/admin/logout' && req.method === 'POST') {
      sessions.delete(stored);
      res.setHeader('Set-Cookie', formatCookie('aero_admin', '', { path: '/admin', clear: true }));
      json(res, { ok: true });
      return true;
    }

    const preflight = pathname === '/admin/eligibility';
    const who = await identify(token, true, !preflight);
    if (!who) {
      notFound(res);
      return true;
    }

    if (preflight && req.method === 'POST') {
      json(res, { ok: true });
      return true;
    }

    if (pathname === '/admin/session' && req.method === 'POST') {
      const { error } = await service.from('admin_audit').insert({ actor: who.user.id, action: 'admin.session' });
      if (error) {
        json(res, { error: 'Audit unavailable' }, 503);
        return true;
      }
      const id = randomUUID();
      sessions.delete(stored);
      sessions.set(id, { token, expires: Date.now() + 3600000 });
      res.setHeader('Set-Cookie', formatCookie('aero_admin', id, { path: '/admin', maxAge: 3600 }));
      json(res, { ok: true });
      return true;
    }

    if (pathname === '/admin/open-dashboard' && req.method === 'GET') {
      res.setHeader('Set-Cookie', formatCookie('aero_user', token, { path: '/', maxAge: 3600 }));
      res.writeHead(302, { Location: '/operations.html?page=dashboard' });
      res.end();
      return true;
    }

    if (pathname === '/admin/enter' && req.method === 'GET') {
      res.writeHead(302, { Location: '/admin/dashboard' });
      res.end();
      return true;
    }

    if (pathname === '/admin/dashboard' && req.method === 'GET') {
      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      res.end(await fs.readFile(path.join(__dirname, 'dashboard.html')));
      return true;
    }

    if (pathname === '/admin/api/overview' && req.method === 'GET') {
      const users = [];
      let page = 1;
      while (true) {
        const { data, error } = await service.auth.admin.listUsers({ page, perPage: 1000 });
        if (error) throw error;
        users.push(...data.users);
        if (data.users.length < 1000) break;
        page++;
      }
      const [roles, presence, profiles, audit] = await Promise.all([
        rows('account_access'),
        rows('user_presence'),
        rows('profiles', 'id,full_name'),
        service.from('admin_audit').select('*').order('id', { ascending: false }).limit(100),
      ]);
      if (audit.error) throw new Error('Database unavailable');
      const mapped = users.map(u => {
        const roleRow = roles.find(r => r.user_id === u.id);
        const profileRow = profiles.find(p => p.id === u.id);
        const presenceRow = presence.find(p => p.user_id === u.id);
        const suspended = Boolean(roleRow?.suspended);
        const online = !suspended && Date.now() - Date.parse(presenceRow?.last_seen || '') < 90000;
        return {
          id: u.id,
          email: u.email,
          name: profileRow?.full_name || u.user_metadata?.full_name || '',
          created_at: u.created_at,
          last_sign_in_at: u.last_sign_in_at,
          role: roleRow?.role === 'admin' ? 'admin' : 'user',
          suspended,
          online,
        };
      });
      json(res, {
        users: mapped,
        events: audit.data,
        mode: 'supabase',
        stats: {
          total: mapped.length,
          active: mapped.filter(u => !u.suspended).length,
          online: mapped.filter(u => u.online).length,
          suspended: mapped.filter(u => u.suspended).length,
        },
      });
      return true;
    }

    if (pathname === '/admin/api/account' && req.method === 'POST') {
      const input = await readJsonBody(req);
      if (!/^[0-9a-f-]{36}$/i.test(input.id) || typeof input.suspended !== 'boolean' || input.id === who.user.id) {
        json(res, { error: 'Invalid account change' }, 400);
        return true;
      }
      const { error } = await service.rpc('admin_set_suspension', {
        actor_id: who.user.id,
        target_id: input.id,
        suspend: input.suspended,
      });
      if (error) {
        json(res, { error: 'Account change denied' }, 400);
        return true;
      }
      const { error: banError } = await service.auth.admin.updateUserById(input.id, {
        ban_duration: input.suspended ? '876000h' : 'none',
      });
      if (banError) {
        json(res, { error: 'Access restriction saved, but Auth ban synchronization failed. Retry the operation.' }, 503);
        return true;
      }
      json(res, { ok: true });
      return true;
    }

    if (pathname === '/admin/api/settings' && req.method === 'POST') {
      json(res, { error: 'In Supabase mode, update administrator email and password through your Supabase Auth settings.' }, 501);
      return true;
    }

    notFound(res);
    return true;
  };
}

module.exports = { createAdminHandler, createLocalHandler, expectedOrigin, isSameOriginJsonPost };
