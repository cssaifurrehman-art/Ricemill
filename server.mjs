import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { createHash, randomBytes, scryptSync, timingSafeEqual } from 'node:crypto';
import { resolve, sep } from 'node:path';
import { DatabaseSync } from 'node:sqlite';

const root = import.meta.dirname;
const databasePath = process.env.GRAINFLOW_DB_PATH || resolve(root, 'grainflow.sqlite3');
const host = process.env.HOST || '127.0.0.1';
const port = Number(process.env.PORT || 8000);
const maxBodyBytes = 8 * 1024 * 1024;
const sessionLifetimeMs = 12 * 60 * 60 * 1000;
const collections = ['parties', 'purchases', 'milling', 'sales', 'payments', 'expenses'];
const database = new DatabaseSync(databasePath);

database.exec(`
  PRAGMA journal_mode = WAL;
  PRAGMA foreign_keys = ON;
  CREATE TABLE IF NOT EXISTS mills (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    invite_hash TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
  );
  CREATE TABLE IF NOT EXISTS app_state (
    mill_id INTEGER PRIMARY KEY REFERENCES mills(id) ON DELETE CASCADE,
    state_json TEXT NOT NULL,
    revision INTEGER NOT NULL DEFAULT 1,
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
  );
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    mill_id INTEGER NOT NULL REFERENCES mills(id),
    name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('admin', 'member')),
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
  );
  CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
  );
  CREATE TABLE IF NOT EXISTS admin_password_resets (
    user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL,
    expires_at TEXT NOT NULL
  );
`);

const millSql = database.prepare("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'mills'")
  .get()?.sql || '';
const legacyAppStateColumns = database.prepare('PRAGMA table_info(app_state)').all().map(column => column.name);
const legacySessionColumns = database.prepare('PRAGMA table_info(sessions)').all().map(column => column.name);
if (millSql.includes('CHECK (id = 1)') || !legacyAppStateColumns.includes('mill_id')) {
  const legacyRevisionExpression = legacyAppStateColumns.includes('revision') ? 'COALESCE(revision, 1)' : '1';
  const legacySessionActivityExpression = legacySessionColumns.includes('last_seen_at')
    ? 'COALESCE(last_seen_at, created_at)'
    : 'created_at';
  database.exec('PRAGMA foreign_keys = OFF');
  database.exec('BEGIN IMMEDIATE');
  try {
    database.exec(`
      CREATE TABLE mills_tenant_new (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        invite_hash TEXT NOT NULL,
        created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
      );
      INSERT INTO mills_tenant_new (id, name, invite_hash, created_at)
      SELECT id, name, invite_hash, created_at FROM mills;
    `);
    database.exec(`
      CREATE TABLE users_tenant_new (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        mill_id INTEGER NOT NULL REFERENCES mills_tenant_new(id),
        name TEXT NOT NULL,
        email TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL CHECK (role IN ('admin', 'member')),
        created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
      );
      INSERT INTO users_tenant_new (id, mill_id, name, email, password_hash, role, created_at)
      SELECT id, mill_id, name, email, password_hash, role, created_at FROM users;

      CREATE TABLE sessions_tenant_new (
        token_hash TEXT PRIMARY KEY,
        user_id INTEGER NOT NULL REFERENCES users_tenant_new(id) ON DELETE CASCADE,
        expires_at TEXT NOT NULL,
        last_seen_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
        created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
      );
      INSERT INTO sessions_tenant_new (token_hash, user_id, expires_at, last_seen_at, created_at)
      SELECT token_hash, user_id, expires_at, ${legacySessionActivityExpression}, created_at FROM sessions;

      CREATE TABLE admin_password_resets_tenant_new (
        user_id INTEGER PRIMARY KEY REFERENCES users_tenant_new(id) ON DELETE CASCADE,
        token_hash TEXT NOT NULL,
        expires_at TEXT NOT NULL
      );
      INSERT INTO admin_password_resets_tenant_new (user_id, token_hash, expires_at)
      SELECT user_id, token_hash, expires_at FROM admin_password_resets;

      CREATE TABLE app_state_tenant_new (
        mill_id INTEGER PRIMARY KEY REFERENCES mills_tenant_new(id) ON DELETE CASCADE,
        state_json TEXT NOT NULL,
        revision INTEGER NOT NULL DEFAULT 1,
        updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
      );
      INSERT INTO app_state_tenant_new (mill_id, state_json, revision, updated_at)
      SELECT 1, state_json, ${legacyRevisionExpression}, updated_at
      FROM app_state
      WHERE id = 1;
    `);
    database.exec(`
      DROP TABLE app_state;
      DROP TABLE admin_password_resets;
      DROP TABLE sessions;
      DROP TABLE users;
      DROP TABLE mills;
      ALTER TABLE mills_tenant_new RENAME TO mills;
      ALTER TABLE users_tenant_new RENAME TO users;
      ALTER TABLE sessions_tenant_new RENAME TO sessions;
      ALTER TABLE admin_password_resets_tenant_new RENAME TO admin_password_resets;
      ALTER TABLE app_state_tenant_new RENAME TO app_state;
    `);
    database.exec('COMMIT');
  } catch (error) {
    database.exec('ROLLBACK');
    throw error;
  } finally {
    database.exec('PRAGMA foreign_keys = ON');
  }
}

const sessionColumns = database.prepare('PRAGMA table_info(sessions)').all().map(column => column.name);
if (!sessionColumns.includes('last_seen_at')) {
  database.exec("ALTER TABLE sessions ADD COLUMN last_seen_at TEXT NOT NULL DEFAULT ''");
  database.exec("UPDATE sessions SET last_seen_at = created_at WHERE last_seen_at = ''");
}

const appStateColumns = database.prepare('PRAGMA table_info(app_state)').all().map(column => column.name);
if (!appStateColumns.includes('revision')) {
  database.exec('ALTER TABLE app_state ADD COLUMN revision INTEGER NOT NULL DEFAULT 1');
}

function sendJson(response, status, payload, headers = {}) {
  const body = JSON.stringify(payload);
  response.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    'Cache-Control': 'no-store',
    ...headers
  });
  response.end(body);
}

async function readJson(request) {
  const chunks = [];
  let length = 0;
  for await (const chunk of request) {
    length += chunk.length;
    if (length > maxBodyBytes) {
      const error = new Error('Request body exceeds 8 MB');
      error.statusCode = 413;
      throw error;
    }
    chunks.push(chunk);
  }
  try {
    return JSON.parse(Buffer.concat(chunks).toString('utf8'));
  } catch {
    const error = new Error('Request body must be valid JSON');
    error.statusCode = 400;
    throw error;
  }
}

const sha256 = value => createHash('sha256').update(value).digest('hex');
const normalizeEmail = value => String(value || '').trim().toLowerCase();

function hashPassword(password) {
  const salt = randomBytes(16).toString('base64url');
  const key = scryptSync(password, salt, 64).toString('base64url');
  return `scrypt$${salt}$${key}`;
}

function verifyPassword(password, encoded) {
  const [scheme, salt, storedKey] = String(encoded || '').split('$');
  if (scheme !== 'scrypt' || !salt || !storedKey) {
    scryptSync(password, 'grainflow-invalid-account', 64);
    return false;
  }
  const expected = Buffer.from(storedKey, 'base64url');
  const actual = scryptSync(password, salt, expected.length);
  return expected.length === actual.length && timingSafeEqual(expected, actual);
}

function issueSession(userId) {
  const token = randomBytes(32).toString('base64url');
  const expiresAt = new Date(Date.now() + sessionLifetimeMs).toISOString();
  const now = new Date().toISOString();
  database.prepare('INSERT INTO sessions (token_hash, user_id, expires_at, last_seen_at) VALUES (?, ?, ?, ?)')
    .run(sha256(token), userId, expiresAt, now);
  return token;
}

function sessionCookie(token, request) {
  const secure = request.socket.encrypted || (process.env.TRUST_PROXY === '1' && request.headers['x-forwarded-proto'] === 'https') ? '; Secure' : '';
  return `grainflow_session=${token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${Math.floor(sessionLifetimeMs / 1000)}${secure}`;
}

function clearSessionCookie(request) {
  const secure = request.socket.encrypted || (process.env.TRUST_PROXY === '1' && request.headers['x-forwarded-proto'] === 'https') ? '; Secure' : '';
  return `grainflow_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0${secure}`;
}

function getSession(request) {
  const cookie = request.headers.cookie || '';
  const match = cookie.match(/(?:^|;\s*)grainflow_session=([A-Za-z0-9_-]+)/);
  if (!match) return null;
  const tokenHash = sha256(match[1]);
  const row = database.prepare(`
    SELECT users.id, users.name, users.email, users.role, users.mill_id, mills.name AS mill_name
    FROM sessions
    JOIN users ON users.id = sessions.user_id
    JOIN mills ON mills.id = users.mill_id
    WHERE sessions.token_hash = ? AND sessions.expires_at > ?
  `).get(tokenHash, new Date().toISOString());
  if (row) {
    const now = new Date();
    const activityCutoff = new Date(now.getTime() - 30_000).toISOString();
    database.prepare('UPDATE sessions SET last_seen_at = ? WHERE token_hash = ? AND last_seen_at < ?')
      .run(now.toISOString(), tokenHash, activityCutoff);
  }
  return row || null;
}

function publicUser(user) {
  return {
    id: user.id,
    name: user.name,
    email: user.email,
    role: user.role,
    millId: user.mill_id,
    millName: user.mill_name
  };
}

const authFailures = new Map();
function authRateLimited(address) {
  const now = Date.now();
  const recent = (authFailures.get(address) || []).filter(time => now - time < 15 * 60 * 1000);
  authFailures.set(address, recent);
  return recent.length >= 10;
}

function recordAuthFailure(address) {
  const recent = authFailures.get(address) || [];
  recent.push(Date.now());
  authFailures.set(address, recent);
}

const server = createServer(async (request, response) => {
  const url = new URL(request.url || '/', 'http://127.0.0.1');
  const clientAddress = request.socket.remoteAddress || 'unknown';

  if (request.method === 'GET' && url.pathname === '/api/health') {
    try {
      database.prepare('SELECT 1').get();
      sendJson(response, 200, { ok: true, database: 'sqlite' });
    } catch (error) {
      sendJson(response, 503, { ok: false, error: error.message });
    }
    return;
  }

  if (request.method === 'GET' && url.pathname === '/api/auth/status') {
    const users = database.prepare('SELECT COUNT(*) AS count FROM users').get().count;
    sendJson(response, 200, { setupRequired: users === 0 });
    return;
  }

  if (request.method === 'POST' && url.pathname === '/api/auth/signup') {
    if (authRateLimited(clientAddress)) {
      sendJson(response, 429, { error: 'Too many registration attempts. Try again in 15 minutes.' });
      return;
    }
    try {
      const payload = await readJson(request);
      const name = String(payload?.name || '').trim();
      const email = normalizeEmail(payload?.email);
      const password = String(payload?.password || '');
      const millName = String(payload?.millName || '').trim();
      const inviteCode = String(payload?.inviteCode || '').trim().toUpperCase();

      if (name.length < 2 || name.length > 80 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) {
        recordAuthFailure(clientAddress);
        sendJson(response, 400, { error: 'Enter a valid name and email address.' });
        return;
      }
      if (password.length < 12 || password.length > 256) {
        recordAuthFailure(clientAddress);
        sendJson(response, 400, { error: 'Use a password with at least 12 characters.' });
        return;
      }
      if (database.prepare('SELECT id FROM users WHERE email = ?').get(email)) {
        recordAuthFailure(clientAddress);
        sendJson(response, 409, { error: 'An account with that email already exists.' });
        return;
      }

      let mill;
      let role;
      let passwordHash;

      if (millName) {
        if (millName.length < 2 || millName.length > 100) {
          recordAuthFailure(clientAddress);
          sendJson(response, 400, { error: 'Enter a valid mill or company name.' });
          return;
        }
        role = 'admin';
        passwordHash = hashPassword(password);
        database.exec('BEGIN IMMEDIATE');
        try {
          const initialInviteCode = randomBytes(8).toString('base64url').toUpperCase();
          const millResult = database.prepare(
            'INSERT INTO mills (name, invite_hash) VALUES (?, ?)'
          ).run(millName, sha256(initialInviteCode));
          const newMillId = Number(millResult.lastInsertRowid);
          const result = database.prepare(
            'INSERT INTO users (mill_id, name, email, password_hash, role) VALUES (?, ?, ?, ?, ?)'
          ).run(newMillId, name, email, passwordHash, role);
          const session = issueSession(Number(result.lastInsertRowid));
          database.exec('COMMIT');
          authFailures.delete(clientAddress);
          sendJson(response, 201, {
            user: { id: Number(result.lastInsertRowid), name, email, role, millId: newMillId, millName },
          }, { 'Set-Cookie': sessionCookie(session, request) });
        } catch (error) {
          database.exec('ROLLBACK');
          throw error;
        }
        return;
      }

      if (!inviteCode) {
        recordAuthFailure(clientAddress);
        sendJson(response, 403, { error: 'Ask your mill administrator for an invite code.' });
        return;
      }
      mill = database.prepare('SELECT id, name FROM mills WHERE invite_hash = ?').get(sha256(inviteCode));
      if (!mill) {
        recordAuthFailure(clientAddress);
        sendJson(response, 403, { error: 'That invite code is not valid. Ask your administrator for a fresh code.' });
        return;
      }
      role = 'member';
      passwordHash = hashPassword(password);
      const result = database.prepare(
        'INSERT INTO users (mill_id, name, email, password_hash, role) VALUES (?, ?, ?, ?, ?)'
      ).run(mill.id, name, email, passwordHash, role);
      const session = issueSession(Number(result.lastInsertRowid));
      authFailures.delete(clientAddress);
      sendJson(response, 201, {
        user: { id: Number(result.lastInsertRowid), name, email, role, millId: mill.id, millName: mill.name }
      }, { 'Set-Cookie': sessionCookie(session, request) });
    } catch (error) {
      if (error.statusCode) {
        sendJson(response, error.statusCode, { error: error.message });
      } else {
        console.error('Signup failed:', error);
        sendJson(response, 500, { error: 'Unable to create account right now.' });
      }
    }
    return;
  }

  if (request.method === 'POST' && url.pathname === '/api/auth/login') {
    if (authRateLimited(clientAddress)) {
      sendJson(response, 429, { error: 'Too many sign-in attempts. Try again in 15 minutes.' });
      return;
    }
    try {
      const payload = await readJson(request);
      const email = normalizeEmail(payload?.email);
      const password = String(payload?.password || '');
      const expectedRole = payload?.role;
      if (email.length > 254 || password.length > 256 || !['admin', 'member'].includes(expectedRole)) {
        recordAuthFailure(clientAddress);
        sendJson(response, 401, { error: 'Email or password is incorrect.' });
        return;
      }
      const account = database.prepare('SELECT * FROM users WHERE email = ?').get(email);
      const validPassword = verifyPassword(password, account?.password_hash);
      if (!account || !validPassword || account.role !== expectedRole) {
        recordAuthFailure(clientAddress);
        sendJson(response, 401, { error: 'Email or password is incorrect for the selected account type.' });
        return;
      }
      const user = database.prepare('SELECT name FROM mills WHERE id = ?').get(account.mill_id);
      const session = issueSession(account.id);
      authFailures.delete(clientAddress);
      sendJson(response, 200, {
        user: {
          id: account.id,
          name: account.name,
          email: account.email,
          role: account.role,
          millId: account.mill_id,
          millName: user.name
        }
      }, { 'Set-Cookie': sessionCookie(session, request) });
    } catch (error) {
      if (error.statusCode) sendJson(response, error.statusCode, { error: error.message });
      else {
        console.error('Login failed:', error);
        sendJson(response, 500, { error: 'Unable to sign in right now.' });
      }
    }
    return;
  }

  if (request.method === 'POST' && url.pathname === '/api/auth/admin-password-reset') {
    if (authRateLimited(clientAddress)) {
      sendJson(response, 429, { error: 'Too many recovery attempts. Try again in 15 minutes.' });
      return;
    }
    try {
      const payload = await readJson(request);
      const email = normalizeEmail(payload?.email);
      const token = String(payload?.token || '');
      const password = String(payload?.password || '');
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254 || token.length > 128) {
        recordAuthFailure(clientAddress);
        sendJson(response, 400, { error: 'The reset code is invalid or expired.' });
        return;
      }
      if (password.length < 12 || password.length > 256) {
        sendJson(response, 400, { error: 'Use a password with at least 12 characters.' });
        return;
      }

      database.exec('BEGIN IMMEDIATE');
      try {
        const reset = database.prepare(`
          SELECT users.id, admin_password_resets.token_hash, admin_password_resets.expires_at
          FROM users
          JOIN admin_password_resets ON admin_password_resets.user_id = users.id
          WHERE users.email = ? AND users.role = 'admin'
        `).get(email);
        const suppliedHash = Buffer.from(sha256(token), 'hex');
        const storedHash = reset ? Buffer.from(reset.token_hash, 'hex') : Buffer.alloc(0);
        const tokenMatches = reset
          && reset.expires_at > new Date().toISOString()
          && storedHash.length === suppliedHash.length
          && timingSafeEqual(storedHash, suppliedHash);
        if (!tokenMatches) {
          database.exec('ROLLBACK');
          recordAuthFailure(clientAddress);
          sendJson(response, 400, { error: 'The reset code is invalid or expired.' });
          return;
        }

        database.prepare('UPDATE users SET password_hash = ? WHERE id = ?')
          .run(hashPassword(password), reset.id);
        database.prepare('DELETE FROM sessions WHERE user_id = ?').run(reset.id);
        database.prepare('DELETE FROM admin_password_resets WHERE user_id = ?').run(reset.id);
        database.exec('COMMIT');
        authFailures.delete(clientAddress);
        sendJson(response, 200, { ok: true });
      } catch (error) {
        database.exec('ROLLBACK');
        throw error;
      }
    } catch (error) {
      if (error.statusCode) sendJson(response, error.statusCode, { error: error.message });
      else {
        console.error('Administrator password reset failed:', error);
        sendJson(response, 500, { error: 'Unable to reset the administrator password right now.' });
      }
    }
    return;
  }

  if (request.method === 'POST' && url.pathname === '/api/auth/logout') {
    const cookie = request.headers.cookie || '';
    const match = cookie.match(/(?:^|;\s*)grainflow_session=([A-Za-z0-9_-]+)/);
    if (match) database.prepare('DELETE FROM sessions WHERE token_hash = ?').run(sha256(match[1]));
    sendJson(response, 200, { ok: true }, { 'Set-Cookie': clearSessionCookie(request) });
    return;
  }

  if (request.method === 'GET' && url.pathname === '/api/auth/me') {
    const user = getSession(request);
    if (!user) {
      sendJson(response, 200, { user: null });
      return;
    }
    sendJson(response, 200, { user: publicUser(user) });
    return;
  }

  if (request.method === 'GET' && url.pathname === '/api/auth/team') {
    const user = getSession(request);
    if (!user) {
      sendJson(response, 401, { error: 'Sign in to continue.' });
      return;
    }
    const now = new Date().toISOString();
    const onlineCutoff = new Date(Date.now() - 2 * 60 * 1000).toISOString();
    const members = database.prepare(`
      SELECT users.id, users.name, users.role,
        MAX(CASE WHEN sessions.last_seen_at >= ? THEN 1 ELSE 0 END) AS online
      FROM users
      LEFT JOIN sessions ON sessions.user_id = users.id AND sessions.expires_at > ?
      WHERE users.mill_id = ?
      GROUP BY users.id
      ORDER BY online DESC, CASE users.role WHEN 'admin' THEN 0 ELSE 1 END, LOWER(users.name)
    `).all(onlineCutoff, now, user.mill_id);
    sendJson(response, 200, {
      users: members.map(member => ({
        id: member.id,
        name: member.name,
        role: member.role,
        online: Boolean(member.online)
      }))
    });
    return;
  }

  const teamMemberMatch = url.pathname.match(/^\/api\/auth\/team\/(\d+)$/);
  if (request.method === 'DELETE' && teamMemberMatch) {
    const user = getSession(request);
    if (!user) {
      sendJson(response, 401, { error: 'Sign in to continue.' });
      return;
    }
    if (user.role !== 'admin') {
      sendJson(response, 403, { error: 'Only a mill administrator can delete a team account.' });
      return;
    }
    const memberId = Number(teamMemberMatch[1]);
    if (!Number.isSafeInteger(memberId) || memberId < 1) {
      sendJson(response, 400, { error: 'Invalid team member account.' });
      return;
    }

    database.exec('BEGIN IMMEDIATE');
    try {
      const target = database.prepare('SELECT id, role FROM users WHERE id = ? AND mill_id = ?')
        .get(memberId, user.mill_id);
      if (!target) {
        database.exec('ROLLBACK');
        sendJson(response, 404, { error: 'That team account was not found in your mill.' });
        return;
      }
      if (Number(target.id) === Number(user.id)) {
        database.exec('ROLLBACK');
        sendJson(response, 400, { error: 'You cannot delete the account you are currently using.' });
        return;
      }
      if (target.role === 'admin') {
        const adminCount = database.prepare("SELECT COUNT(*) AS count FROM users WHERE mill_id = ? AND role = 'admin'")
          .get(user.mill_id).count;
        if (adminCount <= 1) {
          database.exec('ROLLBACK');
          sendJson(response, 409, { error: 'The last administrator account cannot be deleted.' });
          return;
        }
      }
      database.prepare('DELETE FROM users WHERE id = ? AND mill_id = ?').run(memberId, user.mill_id);
      database.exec('COMMIT');
      sendJson(response, 200, { ok: true });
    } catch (error) {
      database.exec('ROLLBACK');
      console.error('Team account deletion failed:', error);
      sendJson(response, 500, { error: 'Unable to delete that team account right now.' });
    }
    return;
  }

  if (request.method === 'POST' && url.pathname === '/api/auth/admin/users') {
    const user = getSession(request);
    if (!user) {
      sendJson(response, 401, { error: 'Sign in to continue.' });
      return;
    }
    if (user.role !== 'admin') {
      sendJson(response, 403, { error: 'Only the mill administrator can create another administrator.' });
      return;
    }
    try {
      const payload = await readJson(request);
      const name = String(payload?.name || '').trim();
      const email = normalizeEmail(payload?.email);
      const password = String(payload?.password || '');
      if (name.length < 2 || name.length > 80 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) {
        sendJson(response, 400, { error: 'Enter a valid name and email address.' });
        return;
      }
      if (password.length < 12 || password.length > 256) {
        sendJson(response, 400, { error: 'Use a password with at least 12 characters.' });
        return;
      }

      database.exec('BEGIN IMMEDIATE');
      try {
        if (database.prepare('SELECT id FROM users WHERE email = ?').get(email)) {
          database.exec('ROLLBACK');
          sendJson(response, 409, { error: 'An account with that email already exists.' });
          return;
        }
        const result = database.prepare(
          'INSERT INTO users (mill_id, name, email, password_hash, role) VALUES (?, ?, ?, ?, ?)'
        ).run(user.mill_id, name, email, hashPassword(password), 'admin');
        database.exec('COMMIT');
        sendJson(response, 201, {
          user: {
            id: Number(result.lastInsertRowid),
            name,
            email,
            role: 'admin',
            millId: user.mill_id,
            millName: user.mill_name
          }
        });
      } catch (error) {
        database.exec('ROLLBACK');
        throw error;
      }
    } catch (error) {
      if (error.statusCode) sendJson(response, error.statusCode, { error: error.message });
      else {
        console.error('Administrator account creation failed:', error);
        sendJson(response, 500, { error: 'Unable to create the administrator account right now.' });
      }
    }
    return;
  }

  if (request.method === 'POST' && url.pathname === '/api/auth/invite') {
    const user = getSession(request);
    if (!user) {
      sendJson(response, 401, { error: 'Sign in to continue.' });
      return;
    }
    if (user.role !== 'admin') {
      sendJson(response, 403, { error: 'Only the mill administrator can generate invite codes.' });
      return;
    }
    const inviteCode = randomBytes(8).toString('base64url').toUpperCase();
    database.prepare('UPDATE mills SET invite_hash = ? WHERE id = ?').run(sha256(inviteCode), user.mill_id);
    sendJson(response, 200, { inviteCode });
    return;
  }

  if (url.pathname === '/api/state' && (request.method === 'GET' || request.method === 'PUT')) {
    const user = getSession(request);
    if (!user) {
      sendJson(response, 401, { error: 'Sign in to continue.' });
      return;
    }
    if (request.method === 'GET') {
      try {
        const row = database.prepare('SELECT state_json, updated_at, revision FROM app_state WHERE mill_id = ?').get(user.mill_id);
        sendJson(response, 200, row
          ? { state: JSON.parse(row.state_json), updated_at: row.updated_at, revision: row.revision }
          : { state: null, revision: 0 });
      } catch (error) {
        console.error('Unable to read SQLite state:', error);
        sendJson(response, 500, { error: 'Unable to read mill data.' });
      }
      return;
    }

    try {
      const payload = await readJson(request);
      const state = payload?.state;
      const revision = payload?.revision;
      if (!state || typeof state !== 'object' || Array.isArray(state) || !Number.isInteger(revision) || revision < 0) {
        sendJson(response, 400, { error: 'Expected a mill state and its current revision.' });
        return;
      }
      for (const collection of collections) {
        if (!Array.isArray(state[collection]) || state[collection].some(item => !item || typeof item !== 'object' || Array.isArray(item))) {
          sendJson(response, 400, { error: `"${collection}" must be an array of records.` });
          return;
        }
      }

      const encodedState = JSON.stringify(state);
      if (!encodedState) {
        sendJson(response, 400, { error: 'Mill state could not be serialized.' });
        return;
      }
      database.exec('BEGIN IMMEDIATE');
      try {
        const current = database.prepare('SELECT revision, state_json FROM app_state WHERE mill_id = ?').get(user.mill_id);
        const currentRevision = current?.revision || 0;
        if (revision !== currentRevision) {
          database.exec('ROLLBACK');
          sendJson(response, 409, {
            error: 'Mill data changed in another session.',
            revision: currentRevision,
            state: current ? JSON.parse(current.state_json) : null
          });
          return;
        }

        const nextRevision = currentRevision + 1;
        database.prepare(`
          INSERT INTO app_state (mill_id, state_json, revision, updated_at)
          VALUES (?, ?, ?, strftime('%Y-%m-%dT%H:%M:%fZ','now'))
          ON CONFLICT(mill_id) DO UPDATE SET
            state_json = excluded.state_json,
            revision = excluded.revision,
            updated_at = excluded.updated_at
        `).run(user.mill_id, encodedState, nextRevision);
        database.exec('COMMIT');
        sendJson(response, 200, { ok: true, revision: nextRevision });
      } catch (error) {
        database.exec('ROLLBACK');
        throw error;
      }
    } catch (error) {
      if (error.statusCode) sendJson(response, error.statusCode, { error: error.message });
      else {
        console.error('Unable to save SQLite state:', error);
        sendJson(response, 500, { error: 'Unable to save mill data.' });
      }
    }
    return;
  }

  if (url.pathname.startsWith('/api/')) {
    sendJson(response, 404, { error: 'API route not found.' });
    return;
  }

  if (request.method !== 'GET' && request.method !== 'HEAD') {
    sendJson(response, 405, { error: 'Method not allowed.' });
    return;
  }

  let filePath;
  try {
    filePath = resolve(root, `.${decodeURIComponent(url.pathname === '/' ? '/index.html' : url.pathname)}`);
  } catch {
    sendJson(response, 400, { error: 'Invalid URL path.' });
    return;
  }
  if (filePath !== resolve(root, 'index.html') || !filePath.startsWith(root + sep)) {
    sendJson(response, 404, { error: 'Not found.' });
    return;
  }

  try {
    const html = await readFile(filePath);
    response.writeHead(200, {
      'Content-Type': 'text/html; charset=utf-8',
      'Content-Length': html.length,
      'Cache-Control': 'no-cache'
    });
    response.end(request.method === 'HEAD' ? undefined : html);
  } catch (error) {
    console.error('Unable to serve app:', error);
    sendJson(response, 500, { error: 'Unable to serve the app.' });
  }
});

if (process.argv[2] === '--issue-admin-reset') {
  const requestedEmail = normalizeEmail(process.argv[3]);
  const admin = requestedEmail
    ? database.prepare("SELECT id, email FROM users WHERE role = 'admin' AND email = ?").get(requestedEmail)
    : database.prepare("SELECT id, email FROM users WHERE role = 'admin' ORDER BY id LIMIT 1").get();
  if (!admin) {
    console.error(requestedEmail
      ? 'No administrator account with that email exists in this database.'
      : 'No administrator account exists in this database.');
    database.close();
    process.exitCode = 1;
  } else {
    const token = randomBytes(32).toString('base64url');
    const expiresAt = new Date(Date.now() + 15 * 60 * 1000).toISOString();
    database.prepare(`
      INSERT INTO admin_password_resets (user_id, token_hash, expires_at)
      VALUES (?, ?, ?)
      ON CONFLICT(user_id) DO UPDATE SET
        token_hash = excluded.token_hash,
        expires_at = excluded.expires_at
    `).run(admin.id, sha256(token), expiresAt);
    console.log(`Administrator reset code for ${admin.email} (expires in 15 minutes): ${token}`);
    database.close();
  }
} else {
  server.listen(port, host, () => {
    console.log(`GrainFlow is running at http://${host}:${port}/`);
    console.log(`SQLite database: ${databasePath}`);
  });

  function shutdown() {
    server.close(() => {
      database.close();
      process.exit(0);
    });
  }

  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}
