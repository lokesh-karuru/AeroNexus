const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const Database = require('better-sqlite3');
const bcrypt = require('bcryptjs');

const MIN_PASSWORD_LENGTH = 6;
const MAX_PASSWORD_LENGTH = 128;
const ADMIN_SESSION_TTL_MS = 60 * 60 * 1000; // 1 hour
const USER_SESSION_TTL_MS = 60 * 60 * 1000; // 1 hour
const USER_REMEMBER_TTL_MS = 30 * 24 * 60 * 60 * 1000; // 30 days
const ONLINE_WINDOW_MS = 90 * 1000; // 90 seconds
const BCRYPT_ROUNDS = 10;

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

// Precomputed dummy hash to equalize timing when looking up missing accounts.
const DUMMY_HASH = bcrypt.hashSync(crypto.randomBytes(24).toString('hex'), BCRYPT_ROUNDS);

function authError(code, message, status = 400) {
  const err = new Error(message);
  err.code = code;
  err.status = status;
  return err;
}

function hashToken(token) {
  return crypto.createHash('sha256').update(String(token)).digest('hex');
}

function normalizeEmail(value) {
  return typeof value === 'string' ? value.trim().toLowerCase() : '';
}

function validateEmail(value) {
  const email = normalizeEmail(value);
  if (!email || email.length > 254 || !EMAIL_RE.test(email)) {
    throw authError('invalid_email', 'Please enter a valid email address.', 400);
  }
  return email;
}

function validatePassword(value, { label = 'Password' } = {}) {
  if (typeof value !== 'string' || value.length < MIN_PASSWORD_LENGTH) {
    throw authError(
      'weak_password',
      `${label} must be at least ${MIN_PASSWORD_LENGTH} characters.`,
      400
    );
  }
  if (value.length > MAX_PASSWORD_LENGTH) {
    throw authError(
      'validation_failed',
      `${label} must be at most ${MAX_PASSWORD_LENGTH} characters.`,
      400
    );
  }
  return value;
}

function validateName(value) {
  const name = typeof value === 'string' ? value.trim() : '';
  if (!name) {
    throw authError('validation_failed', 'Full name is required.', 400);
  }
  if (name.length > 120) {
    throw authError('validation_failed', 'Full name must be 120 characters or fewer.', 400);
  }
  return name;
}

function validateAvatarUrl(value) {
  if (value === null || value === undefined || value === '') return null;
  if (typeof value !== 'string') {
    throw authError('validation_failed', 'Invalid avatar URL.', 400);
  }
  const trimmed = value.trim();
  if (!trimmed) return null;
  if (trimmed.length > 500 || !/^https:\/\//i.test(trimmed)) {
    throw authError('validation_failed', 'Avatar URL must start with https://.', 400);
  }
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'https:') throw new Error('protocol');
  } catch {
    throw authError('validation_failed', 'Avatar URL must be a valid HTTPS URL.', 400);
  }
  return trimmed;
}

function toSafeUser(row, { includeAdminFields = false } = {}) {
  if (!row) return null;
  const user = {
    id: row.id,
    email: row.email,
    full_name: row.full_name || '',
    avatar_url: row.avatar_url || '',
    created_at: row.created_at,
    last_sign_in_at: row.last_sign_in_at || null,
    suspended: Boolean(row.suspended),
  };
  if (includeAdminFields) {
    user.role = row.role === 'admin' ? 'admin' : 'user';
  }
  return user;
}

function createLocalAuthStore({ dbPath, env = process.env } = {}) {
  const resolvedPath = dbPath || env.AUTH_DB_PATH || path.join(__dirname, '..', 'data', 'aeronexus.db');
  if (resolvedPath !== ':memory:') {
    fs.mkdirSync(path.dirname(resolvedPath), { recursive: true });
  }

  const db = new Database(resolvedPath);
  db.pragma('journal_mode = WAL');
  db.pragma('foreign_keys = ON');

  db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      email TEXT NOT NULL UNIQUE COLLATE NOCASE,
      full_name TEXT NOT NULL DEFAULT '',
      avatar_url TEXT,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('user', 'admin')),
      suspended INTEGER NOT NULL DEFAULT 0 CHECK (suspended IN (0, 1)),
      created_at TEXT NOT NULL,
      last_sign_in_at TEXT
    );

    CREATE TABLE IF NOT EXISTS sessions (
      token_hash TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      scope TEXT NOT NULL CHECK (scope IN ('user', 'admin')),
      expires_at INTEGER NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id);
    CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at);

    CREATE TABLE IF NOT EXISTS user_presence (
      user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
      last_seen TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS admin_audit (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      actor TEXT REFERENCES users(id) ON DELETE SET NULL,
      target TEXT REFERENCES users(id) ON DELETE SET NULL,
      action TEXT NOT NULL,
      ip TEXT,
      details TEXT,
      created_at TEXT NOT NULL
    );
  `);

  const stmts = {
    findByEmail: db.prepare('SELECT * FROM users WHERE email = ?'),
    findById: db.prepare('SELECT * FROM users WHERE id = ?'),
    insertUser: db.prepare(`
      INSERT INTO users (id, email, full_name, avatar_url, password_hash, role, suspended, created_at, last_sign_in_at)
      VALUES (?, ?, ?, NULL, ?, ?, 0, ?, ?)
    `),
    updateLastLogin: db.prepare('UPDATE users SET last_sign_in_at = ? WHERE id = ?'),
    updateProfile: db.prepare('UPDATE users SET full_name = ?, avatar_url = ? WHERE id = ?'),
    updatePassword: db.prepare('UPDATE users SET password_hash = ? WHERE id = ?'),
    updateSuspension: db.prepare('UPDATE users SET suspended = ? WHERE id = ? AND role = \'user\''),
    promoteRole: db.prepare('UPDATE users SET role = ? WHERE id = ?'),
    insertSession: db.prepare('INSERT INTO sessions (token_hash, user_id, scope, expires_at, created_at) VALUES (?, ?, ?, ?, ?)'),
    findSession: db.prepare(`
      SELECT s.token_hash, s.scope, s.expires_at,
             u.id, u.email, u.full_name, u.avatar_url, u.role, u.suspended, u.created_at, u.last_sign_in_at
      FROM sessions s
      JOIN users u ON u.id = s.user_id
      WHERE s.token_hash = ?
    `),
    deleteSession: db.prepare('DELETE FROM sessions WHERE token_hash = ?'),
    deleteUserSessions: db.prepare('DELETE FROM sessions WHERE user_id = ?'),
    purgeExpiredSessions: db.prepare('DELETE FROM sessions WHERE expires_at <= ?'),
    upsertPresence: db.prepare(`
      INSERT INTO user_presence (user_id, last_seen) VALUES (?, ?)
      ON CONFLICT(user_id) DO UPDATE SET last_seen = excluded.last_seen
    `),
    insertAudit: db.prepare('INSERT INTO admin_audit (actor, target, action, ip, details, created_at) VALUES (?, ?, ?, ?, ?, ?)'),
    listUsers: db.prepare(`
      SELECT u.id, u.email, u.full_name, u.avatar_url, u.role, u.suspended, u.created_at, u.last_sign_in_at,
             p.last_seen
      FROM users u
      LEFT JOIN user_presence p ON p.user_id = u.id
      ORDER BY u.created_at DESC
    `),
    listAudit: db.prepare(`
      SELECT id, actor, target, action, ip, details, created_at
      FROM admin_audit
      ORDER BY id DESC
      LIMIT 150
    `),
    countActiveSessions: db.prepare('SELECT COUNT(*) AS count FROM sessions WHERE expires_at > ?'),
    countAdmins: db.prepare("SELECT COUNT(*) AS count FROM users WHERE role = 'admin'"),
  };

  function purgeExpired() {
    stmts.purgeExpiredSessions.run(Date.now());
  }

  function logAudit({ actor = null, target = null, action, ip = null, details = null }) {
    stmts.insertAudit.run(
      actor,
      target,
      String(action).slice(0, 80),
      ip ? String(ip).slice(0, 64) : null,
      details ? String(details).slice(0, 240) : null,
      new Date().toISOString()
    );
  }

  function issueSession(userId, scope, remember = false) {
    purgeExpired();
    const rawToken = crypto.randomBytes(32).toString('base64url');
    const ttlMs = scope === 'admin'
      ? ADMIN_SESSION_TTL_MS
      : (remember ? USER_REMEMBER_TTL_MS : USER_SESSION_TTL_MS);
    const now = Date.now();
    stmts.insertSession.run(hashToken(rawToken), userId, scope, now + ttlMs, new Date(now).toISOString());
    return { token: rawToken, maxAgeSec: Math.floor(ttlMs / 1000) };
  }

  function register({ email, password, fullName, ip = null }) {
    const cleanEmail = validateEmail(email);
    const cleanPassword = validatePassword(password);
    const cleanName = validateName(fullName);

    const existing = stmts.findByEmail.get(cleanEmail);
    if (existing) {
      logAudit({ target: existing.id, action: 'auth.register_duplicate', ip, details: cleanEmail });
      throw authError('email_exists', 'An account with this email already exists.', 409);
    }

    const id = crypto.randomUUID();
    const nowIso = new Date().toISOString();
    const passwordHash = bcrypt.hashSync(cleanPassword, BCRYPT_ROUNDS);

    // Public registration always assigns role='user'. Client-supplied roles are ignored.
    const tx = db.transaction(() => {
      stmts.insertUser.run(id, cleanEmail, cleanName, passwordHash, 'user', nowIso, nowIso);
      stmts.upsertPresence.run(id, nowIso);
      logAudit({ actor: id, target: id, action: 'user.register', ip, details: 'Account created' });
    });
    tx();

    const userRow = stmts.findById.get(id);
    const session = issueSession(id, 'user', true);
    return { user: toSafeUser(userRow), session };
  }

  function login({ email, password, remember = true, ip = null, requireAdmin = false }) {
    const cleanEmail = validateEmail(email);
    if (typeof password !== 'string' || password.length === 0) {
      throw authError('invalid_credentials', 'Please enter your email and password.', 401);
    }
    if (password.length > MAX_PASSWORD_LENGTH) {
      throw authError('invalid_credentials', 'The email or password doesn’t look right. Please try again.', 401);
    }

    const userRow = stmts.findByEmail.get(cleanEmail);
    const validPassword = bcrypt.compareSync(password, userRow ? userRow.password_hash : DUMMY_HASH);

    if (!userRow || !validPassword) {
      logAudit({
        target: userRow ? userRow.id : null,
        action: requireAdmin ? 'admin.login_failed' : 'auth.login_failed',
        ip,
        details: userRow ? 'Invalid password' : `Unknown email: ${cleanEmail}`,
      });
      throw authError(
        'invalid_credentials',
        requireAdmin
          ? 'Invalid administrator credentials.'
          : 'The email or password doesn’t look right. Please try again.',
        401
      );
    }

    if (userRow.suspended) {
      logAudit({
        actor: userRow.id,
        target: userRow.id,
        action: requireAdmin ? 'admin.login_blocked_suspended' : 'auth.login_blocked_suspended',
        ip,
        details: 'Suspended account login attempt',
      });
      throw authError(
        'user_banned',
        requireAdmin
          ? 'Invalid administrator credentials.'
          : 'Your account has been suspended. Please contact support.',
        403
      );
    }

    if (requireAdmin && userRow.role !== 'admin') {
      logAudit({
        actor: userRow.id,
        target: userRow.id,
        action: 'admin.login_denied',
        ip,
        details: 'Non-admin attempted admin console login',
      });
      throw authError('invalid_credentials', 'Invalid administrator credentials.', 401);
    }

    const nowIso = new Date().toISOString();
    stmts.updateLastLogin.run(nowIso, userRow.id);
    if (!requireAdmin) {
      stmts.upsertPresence.run(userRow.id, nowIso);
    }
    logAudit({
      actor: userRow.id,
      target: userRow.id,
      action: requireAdmin ? 'admin.session' : 'user.login',
      ip,
      details: requireAdmin ? 'Administrator authenticated' : 'User signed in',
    });

    const refreshed = stmts.findById.get(userRow.id);
    const scope = requireAdmin ? 'admin' : 'user';
    const session = issueSession(userRow.id, scope, remember);
    return {
      user: toSafeUser(refreshed, { includeAdminFields: requireAdmin }),
      session,
    };
  }

  function getUserBySession(rawToken, { scope = null, requireAdmin = false } = {}) {
    if (!rawToken || typeof rawToken !== 'string' || rawToken.length < 16 || rawToken.length > 256) {
      return null;
    }
    purgeExpired();
    const row = stmts.findSession.get(hashToken(rawToken));
    if (!row) return null;
    if (row.expires_at <= Date.now()) {
      stmts.deleteSession.run(row.token_hash);
      return null;
    }
    if (scope && row.scope !== scope) return null;
    if (row.suspended) return null;
    if (requireAdmin && row.role !== 'admin') return null;
    return {
      user: toSafeUser(row, { includeAdminFields: true }),
      scope: row.scope,
    };
  }

  function revokeSession(rawToken, { ip = null, action = 'user.logout' } = {}) {
    if (!rawToken || typeof rawToken !== 'string') return;
    const tokenHash = hashToken(rawToken);
    const existing = stmts.findSession.get(tokenHash);
    stmts.deleteSession.run(tokenHash);
    if (existing) {
      logAudit({
        actor: existing.id,
        target: existing.id,
        action,
        ip,
        details: existing.scope === 'admin' ? 'Admin session ended' : 'User signed out',
      });
    }
  }

  function touchPresence(userId) {
    stmts.upsertPresence.run(userId, new Date().toISOString());
  }

  function updateProfile(userId, { fullName, avatarUrl }, { ip = null } = {}) {
    const cleanName = validateName(fullName);
    const cleanAvatar = validateAvatarUrl(avatarUrl);
    const existing = stmts.findById.get(userId);
    if (!existing || existing.suspended) {
      throw authError('user_banned', 'Account unavailable.', 403);
    }
    stmts.updateProfile.run(cleanName, cleanAvatar, userId);
    logAudit({ actor: userId, target: userId, action: 'user.profile_update', ip, details: 'Profile updated' });
    return toSafeUser(stmts.findById.get(userId));
  }

  function changePassword(userId, { currentPassword, newPassword, requireCurrent = false }, { ip = null } = {}) {
    const existing = stmts.findById.get(userId);
    if (!existing || existing.suspended) {
      throw authError('user_banned', 'Account unavailable.', 403);
    }
    if (requireCurrent && (!currentPassword || typeof currentPassword !== 'string')) {
      throw authError('validation_failed', 'Current password is required.', 400);
    }
    if (typeof currentPassword === 'string' && currentPassword.length > 0) {
      if (!bcrypt.compareSync(currentPassword, existing.password_hash)) {
        throw authError('invalid_credentials', 'Current password is incorrect.', 400);
      }
    }
    const cleanNew = validatePassword(newPassword, { label: 'New password' });
    if (bcrypt.compareSync(cleanNew, existing.password_hash)) {
      throw authError('same_password', 'Choose a password you haven’t used for this account before.', 400);
    }
    stmts.updatePassword.run(bcrypt.hashSync(cleanNew, BCRYPT_ROUNDS), userId);
    logAudit({ actor: userId, target: userId, action: 'user.password_change', ip, details: 'Password updated' });
    return { ok: true };
  }

  function requestPasswordReset(email, { ip = null } = {}) {
    const cleanEmail = validateEmail(email);
    const existing = stmts.findByEmail.get(cleanEmail);
    logAudit({
      actor: existing ? existing.id : null,
      target: existing ? existing.id : null,
      action: 'auth.password_reset_requested',
      ip,
      details: existing ? 'Reset requested (no outbound email in local mode)' : 'Reset requested for unknown email',
    });
    return { ok: true };
  }

  function setSuspension({ actorId, targetId, suspended, ip = null }) {
    if (!UUID_RE.test(String(targetId)) || typeof suspended !== 'boolean' || actorId === targetId) {
      throw authError('validation_failed', 'Invalid account change request.', 400);
    }
    const tx = db.transaction(() => {
      const actor = stmts.findById.get(actorId);
      if (!actor || actor.role !== 'admin' || actor.suspended) {
        throw authError('denied', 'Unauthorized.', 404);
      }
      const target = stmts.findById.get(targetId);
      if (!target) {
        throw authError('not_found', 'Account not found.', 404);
      }
      if (target.role === 'admin') {
        throw authError('protected', 'Administrator accounts cannot be suspended from this console.', 400);
      }
      const info = stmts.updateSuspension.run(suspended ? 1 : 0, targetId);
      if (info.changes === 0) {
        throw authError('protected', 'Account could not be updated.', 400);
      }
      if (suspended) {
        stmts.deleteUserSessions.run(targetId);
      }
      logAudit({
        actor: actorId,
        target: targetId,
        action: suspended ? 'account.suspend' : 'account.reactivate',
        ip,
        details: suspended ? 'Account suspended and sessions revoked' : 'Account reactivated',
      });
    });
    tx();
    return { ok: true };
  }

  function getOverview() {
    purgeExpired();
    const now = Date.now();
    const rows = stmts.listUsers.all();
    const users = rows.map(row => {
      const lastSeenMs = row.last_seen ? Date.parse(row.last_seen) : 0;
      const online = !row.suspended && lastSeenMs > 0 && (now - lastSeenMs) < ONLINE_WINDOW_MS;
      return {
        id: row.id,
        email: row.email,
        name: row.full_name || '',
        role: row.role === 'admin' ? 'admin' : 'user',
        suspended: Boolean(row.suspended),
        online,
        created_at: row.created_at,
        last_sign_in_at: row.last_sign_in_at || null,
        last_seen: row.last_seen || null,
      };
    });
    const events = stmts.listAudit.all();
    const activeSessions = stmts.countActiveSessions.get(now).count;
    return {
      users,
      events,
      stats: {
        total: users.length,
        active: users.filter(u => !u.suspended).length,
        online: users.filter(u => u.online).length,
        suspended: users.filter(u => u.suspended).length,
        admins: users.filter(u => u.role === 'admin').length,
        activeSessions,
      },
    };
  }

  function createOrPromoteAdmin({ email, password, fullName = 'System Administrator', updatePassword = false }) {
    const cleanEmail = validateEmail(email);
    const existing = stmts.findByEmail.get(cleanEmail);
    if (existing) {
      stmts.promoteRole.run('admin', existing.id);
      if (existing.suspended) {
        db.prepare('UPDATE users SET suspended = 0 WHERE id = ?').run(existing.id);
      }
      if (updatePassword && password) {
        const cleanPass = validatePassword(password, { label: 'Admin password' });
        stmts.updatePassword.run(bcrypt.hashSync(cleanPass, BCRYPT_ROUNDS), existing.id);
      }
      logAudit({ target: existing.id, action: 'admin.promoted', details: 'Role set to admin via server CLI/env' });
      return toSafeUser(stmts.findById.get(existing.id), { includeAdminFields: true });
    }
    const cleanPass = validatePassword(password, { label: 'Admin password' });
    const cleanName = validateName(fullName);
    const id = crypto.randomUUID();
    const nowIso = new Date().toISOString();
    stmts.insertUser.run(id, cleanEmail, cleanName, bcrypt.hashSync(cleanPass, BCRYPT_ROUNDS), 'admin', nowIso, null);
    logAudit({ target: id, action: 'admin.seeded', details: 'Admin account created via server CLI/env' });
    return toSafeUser(stmts.findById.get(id), { includeAdminFields: true });
  }

  function seedAdminFromEnv() {
    // Provision from Render secrets only when the selected database has no admin.
    // Never promote or reset an account on later deploys.
    if (stmts.countAdmins.get().count > 0) return { status: 'already_exists' };
    if (!env.ADMIN_EMAIL || !env.ADMIN_PASSWORD) return { status: 'configuration_missing' };
    try {
      createOrPromoteAdmin({
          email: env.ADMIN_EMAIL,
          password: env.ADMIN_PASSWORD,
          fullName: env.ADMIN_NAME || 'System Administrator',
        updatePassword: false,
      });
      return { status: 'created' };
    } catch (err) {
      console.error('[auth] Admin initialization failed:', err.code || 'configuration_error');
      return { status: 'failed' };
    }
  }

  function updateAdminCredentials({ adminId, currentPassword, newEmail, newPassword, confirmPassword, ip = null }) {
    if (!currentPassword || typeof currentPassword !== 'string') {
      throw authError('validation_failed', 'Current password is required to save changes.', 400);
    }

    const adminCheck = stmts.findById.get(adminId);
    if (!adminCheck || adminCheck.role !== 'admin' || adminCheck.suspended) {
      throw authError('denied', 'Unauthorized.', 404);
    }

    if (!bcrypt.compareSync(currentPassword, adminCheck.password_hash)) {
      logAudit({
        actor: adminId,
        target: adminId,
        action: 'admin.credentials_failed',
        ip,
        details: 'Incorrect current password during settings update',
      });
      throw authError('invalid_credentials', 'Current password is incorrect.', 400);
    }

    const tx = db.transaction(() => {
      const admin = stmts.findById.get(adminId);
      if (!admin || admin.role !== 'admin' || admin.suspended) {
        throw authError('denied', 'Unauthorized.', 404);
      }

      const rawEmail = typeof newEmail === 'string' ? newEmail.trim() : '';
      const rawPassword = typeof newPassword === 'string' ? newPassword : '';

      let changedEmail = false;
      let finalEmail = admin.email;
      if (rawEmail) {
        const validatedEmail = validateEmail(rawEmail);
        if (validatedEmail !== admin.email.toLowerCase()) {
          const dup = stmts.findByEmail.get(validatedEmail);
          if (dup && dup.id !== adminId) {
            throw authError('email_exists', 'That email address is already registered to another account.', 409);
          }
          finalEmail = validatedEmail;
          changedEmail = true;
        }
      }

      let changedPassword = false;
      let nextHash = admin.password_hash;
      if (rawPassword) {
        const validatedPassword = validatePassword(rawPassword, { label: 'New password' });
        if (confirmPassword !== undefined && validatedPassword !== confirmPassword) {
          throw authError('validation_failed', 'New password and confirmation do not match.', 400);
        }
        if (bcrypt.compareSync(validatedPassword, admin.password_hash)) {
          throw authError('same_password', 'Choose a password you haven’t used for this account before.', 400);
        }
        nextHash = bcrypt.hashSync(validatedPassword, BCRYPT_ROUNDS);
        changedPassword = true;
      }

      if (!changedEmail && !changedPassword) {
        throw authError('validation_failed', 'Enter a new email address or a new password to update.', 400);
      }

      db.prepare('UPDATE users SET email = ?, password_hash = ? WHERE id = ?').run(finalEmail, nextHash, adminId);

      // Invalidate every active session for this administrator immediately.
      stmts.deleteUserSessions.run(adminId);

      const summary = changedEmail && changedPassword
        ? 'Admin email address and password updated'
        : changedEmail
          ? 'Admin email address updated'
          : 'Admin password updated';
      logAudit({
        actor: adminId,
        target: adminId,
        action: 'admin.credentials_updated',
        ip,
        details: summary,
      });

      return { ok: true, email: finalEmail, changedEmail, changedPassword };
    });

    return tx();
  }

  function hasAdmin() {
    return stmts.countAdmins.get().count > 0;
  }

  const adminInitialization = seedAdminFromEnv();

  return {
    adminInitialization,
    MIN_PASSWORD_LENGTH,
    dbPath: resolvedPath,
    register,
    login,
    getUserBySession,
    revokeSession,
    touchPresence,
    updateProfile,
    changePassword,
    requestPasswordReset,
    setSuspension,
    getOverview,
    createOrPromoteAdmin,
    updateAdminCredentials,
    issueSessionForUser: (userId, scope, remember = false) => issueSession(userId, scope, remember),
    hasAdmin,
    close: () => db.close(),
  };
}

module.exports = {
  createLocalAuthStore,
  MIN_PASSWORD_LENGTH,
  MAX_PASSWORD_LENGTH,
  validateEmail,
  validatePassword,
  validateName,
  validateAvatarUrl,
};
