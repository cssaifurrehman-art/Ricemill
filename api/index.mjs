import { createHash, randomBytes, scryptSync, timingSafeEqual } from 'node:crypto';
import { ensureSchema, getPool } from '../lib/neon-db.mjs';

const maxBodyBytes = 4 * 1024 * 1024;
const sessionLifetimeMs = 12 * 60 * 60 * 1000;
const collections = ['parties', 'purchases', 'milling', 'sales', 'payments', 'expenses'];
const authFailures = new Map();
const sha256 = value => createHash('sha256').update(value).digest('hex');
const normalizeEmail = value => String(value || '').trim().toLowerCase();

function json(payload, status = 200, headers = {}) {
  return Response.json(payload, {
    status,
    headers: { 'Cache-Control': 'no-store', ...headers }
  });
}

async function readJson(request) {
  const text = await request.text();
  if (Buffer.byteLength(text) > maxBodyBytes) {
    const error = new Error('Request body exceeds 4 MB.');
    error.statusCode = 413;
    throw error;
  }
  try {
    return JSON.parse(text);
  } catch {
    const error = new Error('Request body must be valid JSON.');
    error.statusCode = 400;
    throw error;
  }
}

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

function sessionCookie(token, request) {
  const secure = new URL(request.url).protocol === 'https:'
    || request.headers.get('x-forwarded-proto') === 'https';
  return `grainflow_session=${token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${Math.floor(sessionLifetimeMs / 1000)}${secure ? '; Secure' : ''}`;
}

function clearSessionCookie(request) {
  const secure = new URL(request.url).protocol === 'https:'
    || request.headers.get('x-forwarded-proto') === 'https';
  return `grainflow_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0${secure ? '; Secure' : ''}`;
}

function sessionToken(request) {
  const match = (request.headers.get('cookie') || '').match(/(?:^|;\s*)grainflow_session=([A-Za-z0-9_-]+)/);
  return match ? match[1] : null;
}

async function getSession(request, database) {
  const token = sessionToken(request);
  if (!token) return null;
  const tokenHash = sha256(token);
  const result = await database.query(`
    SELECT users.id, users.name, users.email, users.role, users.mill_id, mills.name AS mill_name
    FROM sessions
    JOIN users ON users.id = sessions.user_id
    JOIN mills ON mills.id = users.mill_id
    WHERE sessions.token_hash = $1 AND sessions.expires_at > NOW()
  `, [tokenHash]);
  const user = result.rows[0];
  if (user) {
    await database.query(`
      UPDATE sessions
      SET last_seen_at = NOW()
      WHERE token_hash = $1 AND last_seen_at < NOW() - INTERVAL '30 seconds'
    `, [tokenHash]);
  }
  return user || null;
}

async function issueSession(queryable, userId) {
  const token = randomBytes(32).toString('base64url');
  const expiresAt = new Date(Date.now() + sessionLifetimeMs);
  await queryable.query(
    'INSERT INTO sessions (token_hash, user_id, expires_at, last_seen_at) VALUES ($1, $2, $3, NOW())',
    [sha256(token), userId, expiresAt]
  );
  return token;
}

function publicUser(user) {
  return {
    id: Number(user.id),
    name: user.name,
    email: user.email,
    role: user.role,
    millId: Number(user.mill_id),
    millName: user.mill_name
  };
}

function clientAddress(request) {
  return (request.headers.get('x-forwarded-for') || request.headers.get('x-real-ip') || 'unknown')
    .split(',')[0]
    .trim();
}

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

async function signup(request, database, address) {
  if (authRateLimited(address)) {
    return json({ error: 'Too many registration attempts. Try again in 15 minutes.' }, 429);
  }

  const payload = await readJson(request);
  const name = String(payload?.name || '').trim();
  const email = normalizeEmail(payload?.email);
  const password = String(payload?.password || '');
  const millName = String(payload?.millName || '').trim();
  const inviteCode = String(payload?.inviteCode || '').trim().toUpperCase();
  if (name.length < 2 || name.length > 80 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) {
    recordAuthFailure(address);
    return json({ error: 'Enter a valid name and email address.' }, 400);
  }
  if (password.length < 12 || password.length > 256) {
    recordAuthFailure(address);
    return json({ error: 'Use a password with at least 12 characters.' }, 400);
  }

  const client = await database.connect();
  let inTransaction = false;
  try {
    await client.query('BEGIN');
    inTransaction = true;
    await client.query('LOCK TABLE users IN SHARE ROW EXCLUSIVE MODE');
    if ((await client.query('SELECT id FROM users WHERE email = $1', [email])).rows.length) {
      await client.query('ROLLBACK');
      inTransaction = false;
      recordAuthFailure(address);
      return json({ error: 'An account with that email already exists.' }, 409);
    }

    const userCount = Number((await client.query('SELECT COUNT(*) AS count FROM users')).rows[0].count);
    let mill;
    let role;
    if (userCount === 0) {
      if (millName.length < 2 || millName.length > 100) {
        await client.query('ROLLBACK');
        inTransaction = false;
        recordAuthFailure(address);
        return json({ error: 'Enter the mill or company name.' }, 400);
      }
      const initialInviteHash = sha256(randomBytes(32).toString('base64url'));
      await client.query(
        'INSERT INTO mills (id, name, invite_hash) VALUES (1, $1, $2)',
        [millName, initialInviteHash]
      );
      mill = { id: 1, name: millName };
      role = 'admin';
    } else {
      if (!inviteCode) {
        await client.query('ROLLBACK');
        inTransaction = false;
        recordAuthFailure(address);
        return json({ error: 'Ask your mill administrator for an invite code.' }, 403);
      }
      const result = await client.query(
        'SELECT id, name FROM mills WHERE invite_hash = $1',
        [sha256(inviteCode)]
      );
      mill = result.rows[0];
      if (!mill) {
        await client.query('ROLLBACK');
        inTransaction = false;
        recordAuthFailure(address);
        return json({ error: 'That invite code is not valid. Ask your administrator for a fresh code.' }, 403);
      }
      role = 'member';
    }

    const result = await client.query(`
      INSERT INTO users (mill_id, name, email, password_hash, role)
      VALUES ($1, $2, $3, $4, $5)
      RETURNING id
    `, [mill.id, name, email, hashPassword(password), role]);
    const userId = result.rows[0].id;
    const token = await issueSession(client, userId);
    await client.query('COMMIT');
    inTransaction = false;
    authFailures.delete(address);
    return json({
      user: { id: Number(userId), name, email, role, millId: Number(mill.id), millName: mill.name }
    }, 201, { 'Set-Cookie': sessionCookie(token, request) });
  } catch (error) {
    if (inTransaction) {
      try {
        await client.query('ROLLBACK');
      } catch (rollbackError) {
        console.error('Signup transaction rollback failed:', rollbackError);
      }
    }
    if (error.code === '23505') {
      recordAuthFailure(address);
      return json({ error: 'An account with that email already exists.' }, 409);
    }
    throw error;
  } finally {
    client.release();
  }
}

async function login(request, database, address) {
  if (authRateLimited(address)) {
    return json({ error: 'Too many sign-in attempts. Try again in 15 minutes.' }, 429);
  }
  const payload = await readJson(request);
  const email = normalizeEmail(payload?.email);
  const password = String(payload?.password || '');
  const expectedRole = payload?.role;
  if (email.length > 254 || password.length > 256 || !['admin', 'member'].includes(expectedRole)) {
    recordAuthFailure(address);
    return json({ error: 'Email or password is incorrect.' }, 401);
  }
  const account = (await database.query('SELECT * FROM users WHERE email = $1', [email])).rows[0];
  const validPassword = verifyPassword(password, account?.password_hash);
  if (!account || !validPassword || account.role !== expectedRole) {
    recordAuthFailure(address);
    return json({ error: 'Email or password is incorrect for the selected account type.' }, 401);
  }
  const mill = (await database.query('SELECT name FROM mills WHERE id = $1', [account.mill_id])).rows[0];
  const token = await issueSession(database, account.id);
  authFailures.delete(address);
  return json({ user: publicUser({ ...account, mill_name: mill.name }) }, 200, {
    'Set-Cookie': sessionCookie(token, request)
  });
}

async function resetAdminPassword(request, database, address) {
  if (authRateLimited(address)) {
    return json({ error: 'Too many recovery attempts. Try again in 15 minutes.' }, 429);
  }
  const payload = await readJson(request);
  const email = normalizeEmail(payload?.email);
  const token = String(payload?.token || '');
  const password = String(payload?.password || '');
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254 || token.length > 128) {
    recordAuthFailure(address);
    return json({ error: 'The reset code is invalid or expired.' }, 400);
  }
  if (password.length < 12 || password.length > 256) {
    return json({ error: 'Use a password with at least 12 characters.' }, 400);
  }

  const client = await database.connect();
  let inTransaction = false;
  try {
    await client.query('BEGIN');
    inTransaction = true;
    const result = await client.query(`
      SELECT users.id, admin_password_resets.token_hash, admin_password_resets.expires_at
      FROM users
      JOIN admin_password_resets ON admin_password_resets.user_id = users.id
      WHERE users.email = $1 AND users.role = 'admin'
      FOR UPDATE OF admin_password_resets
    `, [email]);
    const reset = result.rows[0];
    const suppliedHash = Buffer.from(sha256(token), 'hex');
    const storedHash = reset ? Buffer.from(reset.token_hash, 'hex') : Buffer.alloc(0);
    const tokenMatches = reset
      && new Date(reset.expires_at).getTime() > Date.now()
      && storedHash.length === suppliedHash.length
      && timingSafeEqual(storedHash, suppliedHash);
    if (!tokenMatches) {
      await client.query('ROLLBACK');
      inTransaction = false;
      recordAuthFailure(address);
      return json({ error: 'The reset code is invalid or expired.' }, 400);
    }

    await client.query('UPDATE users SET password_hash = $1 WHERE id = $2', [hashPassword(password), reset.id]);
    await client.query('DELETE FROM sessions WHERE user_id = $1', [reset.id]);
    await client.query('DELETE FROM admin_password_resets WHERE user_id = $1', [reset.id]);
    await client.query('COMMIT');
    inTransaction = false;
    authFailures.delete(address);
    return json({ ok: true });
  } catch (error) {
    if (inTransaction) {
      try {
        await client.query('ROLLBACK');
      } catch (rollbackError) {
        console.error('Password reset transaction rollback failed:', rollbackError);
      }
    }
    throw error;
  } finally {
    client.release();
  }
}

async function createAdmin(request, database) {
  const currentUser = await getSession(request, database);
  if (!currentUser) return json({ error: 'Sign in to continue.' }, 401);
  if (currentUser.role !== 'admin') {
    return json({ error: 'Only the mill administrator can create another administrator.' }, 403);
  }
  const payload = await readJson(request);
  const name = String(payload?.name || '').trim();
  const email = normalizeEmail(payload?.email);
  const password = String(payload?.password || '');
  if (name.length < 2 || name.length > 80 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) {
    return json({ error: 'Enter a valid name and email address.' }, 400);
  }
  if (password.length < 12 || password.length > 256) {
    return json({ error: 'Use a password with at least 12 characters.' }, 400);
  }

  try {
    const result = await database.query(`
      INSERT INTO users (mill_id, name, email, password_hash, role)
      VALUES ($1, $2, $3, $4, 'admin')
      RETURNING id
    `, [currentUser.mill_id, name, email, hashPassword(password)]);
    return json({
      user: {
        id: Number(result.rows[0].id),
        name,
        email,
        role: 'admin',
        millId: Number(currentUser.mill_id),
        millName: currentUser.mill_name
      }
    }, 201);
  } catch (error) {
    if (error.code === '23505') {
      return json({ error: 'An account with that email already exists.' }, 409);
    }
    throw error;
  }
}

async function inviteTeam(request, database) {
  const user = await getSession(request, database);
  if (!user) return json({ error: 'Sign in to continue.' }, 401);
  if (user.role !== 'admin') {
    return json({ error: 'Only the mill administrator can generate invite codes.' }, 403);
  }
  const inviteCode = randomBytes(8).toString('base64url').toUpperCase();
  await database.query('UPDATE mills SET invite_hash = $1 WHERE id = $2', [sha256(inviteCode), user.mill_id]);
  return json({ inviteCode });
}

async function deleteTeamMember(request, database, rawMemberId) {
  const currentUser = await getSession(request, database);
  if (!currentUser) return json({ error: 'Sign in to continue.' }, 401);
  if (currentUser.role !== 'admin') {
    return json({ error: 'Only a mill administrator can delete a team account.' }, 403);
  }
  const memberId = Number(rawMemberId);
  if (!Number.isSafeInteger(memberId) || memberId < 1) {
    return json({ error: 'Invalid team member account.' }, 400);
  }

  const client = await database.connect();
  let transactionStarted = false;
  try {
    await client.query('BEGIN');
    transactionStarted = true;
    await client.query('SELECT id FROM mills WHERE id = $1 FOR UPDATE', [currentUser.mill_id]);
    const targetResult = await client.query(
      'SELECT id, role FROM users WHERE id = $1 AND mill_id = $2 FOR UPDATE',
      [memberId, currentUser.mill_id]
    );
    const target = targetResult.rows[0];
    if (!target) {
      await client.query('ROLLBACK');
      transactionStarted = false;
      return json({ error: 'That team account was not found in your mill.' }, 404);
    }
    if (String(target.id) === String(currentUser.id)) {
      await client.query('ROLLBACK');
      transactionStarted = false;
      return json({ error: 'You cannot delete the account you are currently using.' }, 400);
    }
    if (target.role === 'admin') {
      const countResult = await client.query(
        "SELECT COUNT(*) AS count FROM users WHERE mill_id = $1 AND role = 'admin'",
        [currentUser.mill_id]
      );
      if (Number(countResult.rows[0].count) <= 1) {
        await client.query('ROLLBACK');
        transactionStarted = false;
        return json({ error: 'The last administrator account cannot be deleted.' }, 409);
      }
    }
    await client.query('DELETE FROM users WHERE id = $1 AND mill_id = $2', [memberId, currentUser.mill_id]);
    await client.query('COMMIT');
    transactionStarted = false;
    return json({ ok: true });
  } catch (error) {
    if (transactionStarted) {
      try {
        await client.query('ROLLBACK');
      } catch (rollbackError) {
        console.error('Team account deletion rollback failed:', rollbackError);
      }
    }
    throw error;
  } finally {
    client.release();
  }
}

function validMillState(state, revision) {
  if (!state || typeof state !== 'object' || Array.isArray(state) || !Number.isInteger(revision) || revision < 0) {
    return 'Expected a mill state and its current revision.';
  }
  for (const collection of collections) {
    if (!Array.isArray(state[collection]) || state[collection].some(item => !item || typeof item !== 'object' || Array.isArray(item))) {
      return `"${collection}" must be an array of records.`;
    }
  }
  return null;
}

async function handleState(request, database) {
  const user = await getSession(request, database);
  if (!user) return json({ error: 'Sign in to continue.' }, 401);
  if (request.method === 'GET') {
    const row = (await database.query(
      'SELECT state_json, updated_at, revision FROM app_state WHERE id = 1'
    )).rows[0];
    return json(row
      ? { state: row.state_json, updated_at: row.updated_at, revision: row.revision }
      : { state: null, revision: 0 });
  }
  if (request.method !== 'PUT') return json({ error: 'Method not allowed.' }, 405);

  const payload = await readJson(request);
  const state = payload?.state;
  const revision = payload?.revision;
  const validationError = validMillState(state, revision);
  if (validationError) return json({ error: validationError }, 400);
  let encodedState;
  try {
    encodedState = JSON.stringify(state);
  } catch {
    return json({ error: 'Mill state could not be serialized.' }, 400);
  }
  if (!encodedState) return json({ error: 'Mill state could not be serialized.' }, 400);

  const client = await database.connect();
  let inTransaction = false;
  try {
    await client.query('BEGIN');
    inTransaction = true;
    await client.query('LOCK TABLE app_state IN SHARE ROW EXCLUSIVE MODE');
    const current = (await client.query(
      'SELECT revision, state_json FROM app_state WHERE id = 1'
    )).rows[0];
    const currentRevision = current ? Number(current.revision) : 0;
    if (revision !== currentRevision) {
      await client.query('ROLLBACK');
      inTransaction = false;
      return json({
        error: 'Mill data changed in another session.',
        revision: currentRevision,
        state: current ? current.state_json : null
      }, 409);
    }

    const nextRevision = currentRevision + 1;
    const saved = await client.query(`
      INSERT INTO app_state (id, state_json, revision, updated_at)
      VALUES (1, $1::jsonb, $2, NOW())
      ON CONFLICT(id) DO UPDATE SET
        state_json = EXCLUDED.state_json,
        revision = EXCLUDED.revision,
        updated_at = EXCLUDED.updated_at
      RETURNING revision
    `, [encodedState, nextRevision]);
    await client.query('COMMIT');
    inTransaction = false;
    return json({ ok: true, revision: Number(saved.rows[0].revision) });
  } catch (error) {
    if (inTransaction) {
      try {
        await client.query('ROLLBACK');
      } catch (rollbackError) {
        console.error('State transaction rollback failed:', rollbackError);
      }
    }
    throw error;
  } finally {
    client.release();
  }
}

async function handleRequest(request) {
  const url = new URL(request.url);
  const address = clientAddress(request);
  const routedPath = url.searchParams.get('_route');
  const pathname = routedPath === null ? url.pathname : `/api/${routedPath.replace(/^\/+/, '')}`;

  if (pathname === '/api/health' && request.method === 'GET') {
    try {
      await ensureSchema();
      await getPool().query('SELECT 1');
      return json({ ok: true, database: 'postgres' });
    } catch (error) {
      console.error('Neon database health check failed:', error);
      return json({ ok: false, error: 'Database is unavailable. Check the DATABASE_URL environment variable.' }, 503);
    }
  }

  if (!pathname.startsWith('/api/')) return json({ error: 'API route not found.' }, 404);
  try {
    await ensureSchema();
    const database = getPool();
    if (pathname === '/api/auth/status' && request.method === 'GET') {
      const users = Number((await database.query('SELECT COUNT(*) AS count FROM users')).rows[0].count);
      return json({ setupRequired: users === 0 });
    }
    if (pathname === '/api/auth/signup' && request.method === 'POST') {
      return await signup(request, database, address);
    }
    if (pathname === '/api/auth/login' && request.method === 'POST') {
      return await login(request, database, address);
    }
    if (pathname === '/api/auth/admin-password-reset' && request.method === 'POST') {
      return await resetAdminPassword(request, database, address);
    }
    if (pathname === '/api/auth/logout' && request.method === 'POST') {
      const token = sessionToken(request);
      if (token) await database.query('DELETE FROM sessions WHERE token_hash = $1', [sha256(token)]);
      return json({ ok: true }, 200, { 'Set-Cookie': clearSessionCookie(request) });
    }
    if (pathname === '/api/auth/me' && request.method === 'GET') {
      const user = await getSession(request, database);
      return json({ user: user ? publicUser(user) : null });
    }
    if (pathname === '/api/auth/team' && request.method === 'GET') {
      const user = await getSession(request, database);
      if (!user) return json({ error: 'Sign in to continue.' }, 401);
      const members = await database.query(`
        SELECT users.id, users.name, users.role,
          EXISTS (
            SELECT 1 FROM sessions
            WHERE sessions.user_id = users.id
              AND sessions.expires_at > NOW()
              AND sessions.last_seen_at >= NOW() - INTERVAL '2 minutes'
          ) AS online
        FROM users
        WHERE users.mill_id = $1
        ORDER BY online DESC, CASE WHEN users.role = 'admin' THEN 0 ELSE 1 END, LOWER(users.name)
      `, [user.mill_id]);
      return json({
        users: members.rows.map(member => ({
          id: Number(member.id),
          name: member.name,
          role: member.role,
          online: Boolean(member.online)
        }))
      });
    }
    const teamMemberMatch = pathname.match(/^\/api\/auth\/team\/(\d+)$/);
    if (request.method === 'DELETE' && teamMemberMatch) {
      return await deleteTeamMember(request, database, teamMemberMatch[1]);
    }
    if (pathname === '/api/auth/admin/users' && request.method === 'POST') {
      return await createAdmin(request, database);
    }
    if (pathname === '/api/auth/invite' && request.method === 'POST') {
      return await inviteTeam(request, database);
    }
    if (pathname === '/api/state') return await handleState(request, database);
    return json({ error: 'API route not found.' }, 404);
  } catch (error) {
    if (error.statusCode) return json({ error: error.message }, error.statusCode);
    console.error('Vercel API request failed:', error);
    if (error.message === 'DATABASE_URL is not configured.') {
      return json({ error: 'Database is unavailable. Check the DATABASE_URL environment variable.' }, 503);
    }
    let message = 'Unable to process the request right now.';
    if (pathname === '/api/auth/signup') message = 'Unable to create account right now.';
    else if (pathname === '/api/auth/login') message = 'Unable to sign in right now.';
    else if (pathname === '/api/auth/admin-password-reset') message = 'Unable to reset the administrator password right now.';
    else if (pathname === '/api/auth/admin/users') message = 'Unable to create the administrator account right now.';
    else if (pathname.startsWith('/api/auth/team/')) message = 'Unable to delete that team account right now.';
    else if (pathname === '/api/state' && request.method === 'GET') message = 'Unable to read mill data.';
    else if (pathname === '/api/state' && request.method === 'PUT') message = 'Unable to save mill data.';
    return json({ error: message }, 500);
  }
}

export default {
  fetch: handleRequest
};
