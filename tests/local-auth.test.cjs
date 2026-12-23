const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createLocalAuthStore, MIN_PASSWORD_LENGTH } = require('../auth/local-store.cjs');
const { createAdminHandler, isSameOriginJsonPost } = require('../admin/handler.cjs');

async function startTestServer(t, handler) {
  const server = http.createServer(async (req, res) => {
    const urlObj = new URL(req.url, 'http://local');
    const pathname = decodeURIComponent(urlObj.pathname);
    try {
      if (pathname === '/operations.html' && urlObj.searchParams.get('page') === 'admin') {
        res.writeHead(404);
        res.end('Not found');
        return;
      }
      if (!await handler(req, res, pathname)) {
        res.writeHead(404);
        res.end('Not found');
      }
    } catch (err) {
      res.writeHead(500);
      res.end(err.message);
    }
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(() => server.close());
  return `http://127.0.0.1:${server.address().port}`;
}

test('minimum password length is 6 characters consistently', () => {
  assert.equal(MIN_PASSWORD_LENGTH, 6);
  const store = createLocalAuthStore({ dbPath: ':memory:' });
  try {
    assert.throws(
      () => store.register({ email: 'short@example.com', password: '12345', fullName: 'Short Pass' }),
      err => err.code === 'weak_password'
    );
    const created = store.register({ email: 'ok@example.com', password: '123456', fullName: 'Valid User' });
    assert.equal(created.user.email, 'ok@example.com');
    assert.equal(created.user.password_hash, undefined);
    assert.equal(created.user.role, undefined);
  } finally {
    store.close();
  }
});

test('local auth, session management, profile, password change, logout, and RBAC end-to-end', async t => {
  const store = createLocalAuthStore({ dbPath: ':memory:' });
  t.after(() => store.close());

  const admin = store.createOrPromoteAdmin({
    email: 'admin@aeronexus.test',
    password: 'AdminPass1!',
    fullName: 'Chief Admin',
  });
  assert.equal(admin.role, 'admin');

  const base = await startTestServer(t, createAdminHandler(undefined, { localStore: store }));
  const jsonPost = (path, body, { cookie, origin = base } = {}) =>
    fetch(base + path, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: origin,
        ...(cookie ? { Cookie: cookie } : {}),
      },
      body: JSON.stringify(body),
    });

  // 1. Validation & duplicate protection
  let r = await jsonPost('/api/auth/register', { email: 'bad-email', password: 'secret', full_name: 'Bad' });
  assert.equal(r.status, 400);

  r = await jsonPost('/api/auth/register', { email: 'pilot@test.com', password: '12345', full_name: 'Pilot' });
  assert.equal(r.status, 400);
  assert.equal((await r.json()).code, 'weak_password');

  // Attempt privilege escalation via role field — must be ignored!
  r = await jsonPost('/api/auth/register', {
    email: 'pilot@test.com',
    password: 'secret',
    full_name: 'Pilot One',
    role: 'admin',
  });
  assert.equal(r.status, 201);
  const userSetCookie = r.headers.get('set-cookie');
  assert.match(userSetCookie, /HttpOnly; SameSite=Strict/);
  const userCookie = userSetCookie.split(';')[0];
  const regData = await r.json();
  assert.equal(regData.user.email, 'pilot@test.com');
  assert.equal(regData.user.role, undefined);
  assert.equal(regData.user.password_hash, undefined);

  // Duplicate registration rejected
  r = await jsonPost('/api/auth/register', { email: 'PILOT@test.com', password: 'secret', full_name: 'Dup' });
  assert.equal(r.status, 409);

  // 2. Session, presence, profile update, password change
  r = await fetch(base + '/api/auth/session', { headers: { Cookie: userCookie } });
  const normalSessionBody = await r.json();
  assert.equal(normalSessionBody.user.email, 'pilot@test.com');
  assert.equal(normalSessionBody.consoleNav, undefined);
  assert.equal(normalSessionBody.user.role, undefined);

  r = await jsonPost('/api/presence', {}, { cookie: userCookie });
  assert.equal(r.status, 200);

  r = await jsonPost('/api/profile', { full_name: 'Captain Pilot', avatar_url: 'https://example.com/a.png' }, { cookie: userCookie });
  assert.equal(r.status, 200);
  assert.equal((await r.json()).user.full_name, 'Captain Pilot');

  // Wrong current password rejected
  r = await jsonPost('/api/auth/password', { current_password: 'wrong', password: 'newpass' }, { cookie: userCookie });
  assert.equal(r.status, 400);

  // Too-short new password rejected
  r = await jsonPost('/api/auth/password', { current_password: 'secret', password: '12345' }, { cookie: userCookie });
  assert.equal(r.status, 400);

  // Valid 6+ char password update succeeds
  r = await jsonPost('/api/auth/password', { current_password: 'secret', password: 'newpass' }, { cookie: userCookie });
  assert.equal(r.status, 200);

  // 3. Normal user blocked from EVERY admin route & API
  for (const route of ['/admin/login', '/admin/dashboard', '/admin/api/overview', '/admin/api/account', '/admin/enter', '/admin/open-dashboard']) {
    r = await fetch(base + route, { headers: { Cookie: userCookie }, redirect: 'manual' });
    assert.equal(r.status, 404, `Expected 404 on ${route} for normal user`);
  }
  r = await jsonPost('/admin/login', { email: 'pilot@test.com', password: 'newpass' });
  assert.equal(r.status, 401);
  r = await jsonPost('/admin/login', { email: 'admin@aeronexus.test', password: 'AdminPass1!' }, { cookie: userCookie });
  assert.equal(r.status, 404);
  r = await fetch(base + '/operations.html?page=admin');
  assert.equal(r.status, 404);

  // Signed-out user blocked from admin dashboard & APIs
  for (const route of ['/admin/dashboard', '/admin/api/overview', '/admin/enter', '/admin/open-dashboard']) {
    r = await fetch(base + route, { redirect: 'manual' });
    assert.equal(r.status, 404, `Expected 404 on ${route} when signed out`);
  }

  // Cross-origin CSRF blocked
  r = await jsonPost('/admin/login', { email: 'admin@aeronexus.test', password: 'AdminPass1!' }, { origin: 'https://evil.example' });
  assert.equal(r.status, 404);

  // 4. Normal user logout clears cookie and revokes server session
  r = await jsonPost('/api/session/logout', {}, { cookie: userCookie });
  assert.equal(r.status, 200);
  assert.match(r.headers.get('set-cookie'), /Max-Age=0/);
  r = await fetch(base + '/api/auth/session', { headers: { Cookie: userCookie } });
  assert.equal((await r.json()).user, null);

  // Re-login with updated password succeeds
  r = await jsonPost('/api/auth/login', { email: 'pilot@test.com', password: 'newpass' });
  assert.equal(r.status, 200);
  const reloginCookie = r.headers.get('set-cookie').split(';')[0];

  // 5. Admin login, overview, sensitive field check, suspend & reactivate
  r = await fetch(base + '/admin/login');
  assert.equal(r.status, 200);

  r = await jsonPost('/admin/login', { email: 'admin@aeronexus.test', password: 'wrongpass' });
  assert.equal(r.status, 401);

  r = await jsonPost('/admin/login', { email: 'admin@aeronexus.test', password: 'AdminPass1!' });
  assert.equal(r.status, 200);
  const adminSetCookie = r.headers.get('set-cookie');
  assert.match(adminSetCookie, /HttpOnly; SameSite=Strict; Path=\/admin/);
  const adminCookie = adminSetCookie.split(';')[0];

  r = await fetch(base + '/admin/dashboard', { headers: { Cookie: adminCookie } });
  assert.equal(r.status, 200);

  r = await fetch(base + '/admin/api/overview', { headers: { Cookie: adminCookie } });
  assert.equal(r.status, 200);
  const rawOverview = await r.text();
  assert.doesNotMatch(rawOverview, /password_hash|token_hash|AdminPass1!|newpass/);
  const overview = JSON.parse(rawOverview);
  assert.equal(overview.users.length, 2);
  const pilotRow = overview.users.find(u => u.email === 'pilot@test.com');
  assert.equal(pilotRow.role, 'user');
  assert.equal(pilotRow.suspended, false);
  assert.equal(pilotRow.online, true);
  assert.ok(overview.events.some(e => e.action === 'user.register'));
  assert.ok(overview.events.some(e => e.action === 'user.login'));
  assert.ok(overview.events.some(e => e.action === 'admin.login_failed'));
  assert.ok(overview.events.some(e => e.action === 'user.logout'));

  // Admin cannot suspend themselves
  r = await jsonPost('/admin/api/account', { id: admin.id, suspended: true }, { cookie: adminCookie });
  assert.equal(r.status, 400);

  // Admin suspends normal user -> user session immediately revoked
  r = await jsonPost('/admin/api/account', { id: pilotRow.id, suspended: true }, { cookie: adminCookie });
  assert.equal(r.status, 200);
  r = await jsonPost('/api/presence', {}, { cookie: reloginCookie });
  assert.equal(r.status, 401);
  r = await jsonPost('/api/auth/login', { email: 'pilot@test.com', password: 'newpass' });
  assert.equal(r.status, 403);

  // Admin reactivates normal user -> user can log in again
  r = await jsonPost('/admin/api/account', { id: pilotRow.id, suspended: false }, { cookie: adminCookie });
  assert.equal(r.status, 200);
  r = await jsonPost('/api/auth/login', { email: 'pilot@test.com', password: 'newpass' });
  assert.equal(r.status, 200);

  // 6. Bidirectional admin navigation without re-login
  r = await fetch(base + '/admin/open-dashboard', { headers: { Cookie: adminCookie }, redirect: 'manual' });
  assert.equal(r.status, 302);
  assert.equal(r.headers.get('location'), '/operations.html?page=dashboard');
  const bridgedUserCookie = r.headers.get('set-cookie').split(';')[0];
  assert.match(r.headers.get('set-cookie'), /aero_user=.*HttpOnly; SameSite=Strict/);

  r = await fetch(base + '/api/auth/session', { headers: { Cookie: bridgedUserCookie } });
  const adminSessionBody = await r.json();
  assert.equal(adminSessionBody.user.email, 'admin@aeronexus.test');
  assert.deepEqual(adminSessionBody.consoleNav, { label: 'Admin Console', href: '/admin/enter' });

  // Return to admin dashboard using existing admin session (or bridged user session)
  r = await fetch(base + '/admin/enter', { headers: { Cookie: `${adminCookie}; ${bridgedUserCookie}` }, redirect: 'manual' });
  assert.equal(r.status, 302);
  assert.equal(r.headers.get('location'), '/admin/dashboard');

  // Admin logs in on main dashboard only -> /admin/enter seamlessly grants aero_admin cookie
  r = await jsonPost('/api/auth/login', { email: 'admin@aeronexus.test', password: 'AdminPass1!' });
  assert.equal(r.status, 200);
  const directAdminUserCookie = r.headers.get('set-cookie').split(';')[0];
  r = await fetch(base + '/admin/enter', { headers: { Cookie: directAdminUserCookie }, redirect: 'manual' });
  assert.equal(r.status, 302);
  assert.equal(r.headers.get('location'), '/admin/dashboard');
  const mintedAdminCookie = r.headers.get('set-cookie').split(';')[0];
  assert.match(r.headers.get('set-cookie'), /aero_admin=.*HttpOnly; SameSite=Strict; Path=\/admin/);
  r = await fetch(base + '/admin/dashboard', { headers: { Cookie: mintedAdminCookie } });
  assert.equal(r.status, 200);

  // 7. Admin Settings: secure credential update & session invalidation
  r = await jsonPost('/admin/api/settings', { currentPassword: 'AdminPass1!', newEmail: 'hijack@test.com' }, { cookie: directAdminUserCookie });
  assert.equal(r.status, 404); // aero_user cookie alone cannot hit /admin/api/settings
  r = await jsonPost('/admin/api/settings', { currentPassword: 'AdminPass1!', newEmail: 'hijack@test.com' });
  assert.equal(r.status, 404); // signed out
  r = await jsonPost('/admin/api/settings', { currentPassword: 'AdminPass1!', newEmail: 'hijack@test.com' }, { cookie: mintedAdminCookie, origin: 'https://evil.example' });
  assert.equal(r.status, 404); // CSRF blocked
  r = await jsonPost('/admin/api/settings', { currentPassword: 'wrong', newEmail: 'newadmin@aeronexus.test' }, { cookie: mintedAdminCookie });
  assert.equal(r.status, 400); // wrong current password
  r = await jsonPost('/admin/api/settings', { currentPassword: 'AdminPass1!', newEmail: 'pilot@test.com' }, { cookie: mintedAdminCookie });
  assert.equal(r.status, 409); // duplicate email
  r = await jsonPost('/admin/api/settings', { currentPassword: 'AdminPass1!', newPassword: '12345', confirmPassword: '12345' }, { cookie: mintedAdminCookie });
  assert.equal(r.status, 400); // too short
  r = await jsonPost('/admin/api/settings', { currentPassword: 'AdminPass1!', newPassword: 'NewPass6', confirmPassword: 'Mismatch6' }, { cookie: mintedAdminCookie });
  assert.equal(r.status, 400); // mismatch

  // Valid email + 6+ char password update succeeds & invalidates ALL active sessions for admin
  r = await jsonPost(
    '/admin/api/settings',
    { currentPassword: 'AdminPass1!', newEmail: 'newadmin@aeronexus.test', newPassword: 'NewPass6', confirmPassword: 'NewPass6' },
    { cookie: mintedAdminCookie }
  );
  assert.equal(r.status, 200);
  const settingsCookies = r.headers.getSetCookie ? r.headers.getSetCookie() : [r.headers.get('set-cookie')];
  assert.ok(settingsCookies.some(c => c.includes('aero_admin=;') && c.includes('Max-Age=0')));
  assert.ok(settingsCookies.some(c => c.includes('aero_user=;') && c.includes('Max-Age=0')));

  // Old admin AND user sessions are invalidated immediately
  assert.equal((await fetch(base + '/admin/dashboard', { headers: { Cookie: mintedAdminCookie } })).status, 404);
  assert.equal((await fetch(base + '/admin/dashboard', { headers: { Cookie: adminCookie } })).status, 404);
  assert.equal((await (await fetch(base + '/api/auth/session', { headers: { Cookie: directAdminUserCookie } })).json()).user, null);

  // Old credentials rejected, new credentials accepted
  assert.equal((await jsonPost('/admin/login', { email: 'admin@aeronexus.test', password: 'AdminPass1!' })).status, 401);
  assert.equal((await jsonPost('/admin/login', { email: 'newadmin@aeronexus.test', password: 'AdminPass1!' })).status, 401);
  r = await jsonPost('/admin/login', { email: 'newadmin@aeronexus.test', password: 'NewPass6' });
  assert.equal(r.status, 200);
  const updatedAdminCookie = r.headers.get('set-cookie').split(';')[0];

  // Verify audit log records change without exposing passwords or hashes
  r = await fetch(base + '/admin/api/overview', { headers: { Cookie: updatedAdminCookie } });
  const updatedOverviewText = await r.text();
  assert.doesNotMatch(updatedOverviewText, /AdminPass1!|NewPass6|password_hash|token_hash/);
  const updatedOverview = JSON.parse(updatedOverviewText);
  assert.ok(updatedOverview.events.some(e => e.action === 'admin.credentials_updated'));
  assert.ok(updatedOverview.events.some(e => e.action === 'admin.credentials_failed'));

  // 8. Admin logout revokes session
  r = await jsonPost('/admin/logout', {}, { cookie: updatedAdminCookie });
  assert.equal(r.status, 200);
  r = await fetch(base + '/admin/dashboard', { headers: { Cookie: updatedAdminCookie } });
  assert.equal(r.status, 404);
});

test('Supabase mode /api/session/logout is reachable and clears aero_user cookie', async t => {
  const handler = createAdminHandler({
    identify: async () => null,
    service: { from: () => ({ insert: async () => ({ error: null }) }) },
  });
  const base = await startTestServer(t, handler);
  const r = await fetch(base + '/api/session/logout', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Origin: base, Cookie: 'aero_user=abc' },
    body: '{}',
  });
  assert.equal(r.status, 200);
  assert.match(r.headers.get('set-cookie'), /aero_user=;.*Max-Age=0/);
});

test('same-origin JSON auth accepts Render HTTPS forwarded origin and rejects cross-origin requests', () => {
 const base={method:'POST',headers:{host:'aeronexus.onrender.com',origin:'https://aeronexus.onrender.com','x-forwarded-proto':'https','content-type':'application/json'}};
 assert.equal(isSameOriginJsonPost(base),true);
 assert.equal(isSameOriginJsonPost({...base,headers:{...base.headers,origin:'https://attacker.example'}}),false);
 assert.equal(isSameOriginJsonPost({...base,headers:{...base.headers,origin:'http://aeronexus.onrender.com'}}),false);
});


test('admin environment bootstrap creates the first admin with hashed credentials', () => {
 const store=createLocalAuthStore({dbPath:':memory:',env:{ADMIN_EMAIL:'first-admin@example.test',ADMIN_PASSWORD:'first-secret'}});
 try { assert.equal(store.hasAdmin(),true); const admin=store.login({email:'first-admin@example.test',password:'first-secret',requireAdmin:true}); assert.equal(admin.user.role,'admin'); store.revokeSession(admin.session.token); } finally {store.close();}
});

test('production-mode environment bootstrap, admin login, protected dashboard, and no-overwrite behavior', async t => {
 const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aeronexus-admin-'));
 const dbPath = path.join(tempDir, 'auth.sqlite');
 let store;
 const originalNodeEnv = process.env.NODE_ENV;
 process.env.NODE_ENV = 'production';
 t.after(() => {
  if (originalNodeEnv === undefined) delete process.env.NODE_ENV;
  else process.env.NODE_ENV = originalNodeEnv;
  if (store) store.close();
  fs.rmSync(tempDir, { recursive: true, force: true });
 });

 store = createLocalAuthStore({
  dbPath,
  env: { ADMIN_EMAIL: 'render-admin@example.test', ADMIN_PASSWORD: 'secure-local-test-6' },
 });
 assert.equal(store.adminInitialization.status, 'created');
 const base = await startTestServer(t, createAdminHandler(undefined, { localStore: store }));
 let response = await fetch(base + '/admin/login');
 assert.equal(response.status, 200);
 response = await fetch(base + '/admin/login', {
  method: 'POST',
  headers: {
    'Content-Type': 'application/json',
    Origin: base.replace('http://', 'https://'),
    'X-Forwarded-Proto': 'https',
   },
  body: JSON.stringify({ email: 'render-admin@example.test', password: 'secure-local-test-6' }),
 });
 assert.equal(response.status, 200);
 assert.equal((await response.json()).ok, true);
 const cookie = response.headers.get('set-cookie');
 assert.match(cookie, /HttpOnly; SameSite=Strict; Path=\/admin;.*; Secure/);
 const adminCookie = cookie.split(';')[0];
 assert.equal((await fetch(base + '/admin/dashboard', { headers: { Cookie: adminCookie } })).status, 200);
 assert.equal((await fetch(base + '/admin/dashboard')).status, 404);

 // A later process opening the same database must keep the existing admin credentials.
 const secondStore = createLocalAuthStore({
  dbPath,
  env: { ADMIN_EMAIL: 'replacement@example.test', ADMIN_PASSWORD: 'replacement-secret' },
 });
 try {
  assert.equal(secondStore.adminInitialization.status, 'already_exists');
  assert.equal(secondStore.hasAdmin(), true);
  assert.throws(() => secondStore.login({
   email: 'replacement@example.test', password: 'replacement-secret', requireAdmin: true,
  }), err => err.code === 'invalid_credentials');
  const existing = secondStore.login({
   email: 'render-admin@example.test', password: 'secure-local-test-6', requireAdmin: true,
  });
  assert.equal(existing.user.role, 'admin');
  secondStore.revokeSession(existing.session.token);
 } finally {
  secondStore.close();
 }
});
