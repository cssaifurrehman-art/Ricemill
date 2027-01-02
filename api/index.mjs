import { createHash, randomBytes, randomUUID, scryptSync, timingSafeEqual } from 'node:crypto';
import * as webpush from 'web-push';
import { createRequestPool, ensureSchema } from '../lib/neon-db.mjs';

const maxBodyBytes = 4 * 1024 * 1024;
const sessionLifetimeMs = 12 * 60 * 60 * 1000;
const collections = ['parties', 'purchases', 'milling', 'sales', 'payments', 'expenses'];
const authFailures = new Map();
const sha256 = value => createHash('sha256').update(value).digest('hex');
const normalizeEmail = value => String(value || '').trim().toLowerCase();
const ownerEmail = normalizeEmail(process.env.GRAINFLOW_OWNER_EMAIL || 'saifurrehman6948@gmail.com');

function isOwner(user) {
  return normalizeEmail(user?.email) === ownerEmail;
}

function configureWebPush() {
  const publicKey = process.env.GRAINFLOW_VAPID_PUBLIC_KEY;
  const privateKey = process.env.GRAINFLOW_VAPID_PRIVATE_KEY;
  if (!publicKey || !privateKey) {
    throw new Error('Laptop notifications are not configured. Set the VAPID public and private keys in the deployment environment.');
  }
  webpush.setVapidDetails(`mailto:${ownerEmail}`, publicKey, privateKey);
}

function ownerDeviceToken(request) {
  const cookie = (request.headers.get('cookie') || '')
    .split(';')
    .map(value => value.trim())
    .find(value => value.startsWith('grainflow_owner_device='));
  return cookie ? cookie.slice('grainflow_owner_device='.length) : '';
}

function ownerDeviceCookie(token, request) {
  const secure = new URL(request.url).protocol === 'https:'
    || request.headers.get('x-forwarded-proto') === 'https';
  return `grainflow_owner_device=${token}; HttpOnly; SameSite=Strict; Path=/api/owner; Max-Age=31536000${secure ? '; Secure' : ''}`;
}

function matchesOwnerDevice(token, tokenHash) {
  if (!token || !tokenHash) return false;
  const actual = Buffer.from(sha256(token), 'hex');
  const expected = Buffer.from(tokenHash, 'hex');
  return actual.length === expected.length && timingSafeEqual(actual, expected);
}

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
    millName: user.mill_name,
    isOwner: isOwner(user)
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

    let mill;
    let role;
    if (millName) {
      if (millName.length < 2 || millName.length > 100) {
        await client.query('ROLLBACK');
        inTransaction = false;
        recordAuthFailure(address);
        return json({ error: 'Enter a valid mill or company name.' }, 400);
      }
      const userCount = Number((await client.query('SELECT COUNT(*) AS count FROM users')).rows[0].count);
      if (userCount > 0) {
        await client.query('LOCK TABLE mill_creation_requests IN SHARE ROW EXCLUSIVE MODE');
        const pending = (await client.query(
          "SELECT id FROM mill_creation_requests WHERE requester_email = $1 AND status = 'pending'",
          [email]
        )).rows[0];
        if (pending) {
          await client.query('ROLLBACK');
          inTransaction = false;
          return json({ error: 'A mill creation request for this email is already awaiting approval.' }, 409);
        }
        const requestId = randomUUID();
        await client.query(`
          INSERT INTO mill_creation_requests
            (id, mill_name, requester_name, requester_email, password_hash)
          VALUES ($1, $2, $3, $4, $5)
        `, [requestId, millName, name, email, hashPassword(password)]);
        await client.query('COMMIT');
        inTransaction = false;
        authFailures.delete(address);
        const pushStatus = await notifyOwnerOfMillRequest(requestId, database);
        return json({
          approvalRequired: true,
          pushSent: pushStatus,
          message: 'Your request was sent to the GrainFlow owner. You can sign in after it is approved.'
        }, 202);
      }
      if (email !== ownerEmail) {
        await client.query('ROLLBACK');
        inTransaction = false;
        return json({ error: 'The service owner must create the initial owner account before new mills can request access.' }, 403);
      }
      const initialInviteHash = sha256(randomBytes(32).toString('base64url'));
      const millResult = await client.query(
        'INSERT INTO mills (name, invite_hash) VALUES ($1, $2) RETURNING id, name',
        [millName, initialInviteHash]
      );
      mill = millResult.rows[0];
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
      user: { id: Number(userId), name, email, role, millId: Number(mill.id), millName: mill.name, isOwner: isOwner({ email }) }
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

async function notifyOwnerOfMillRequest(requestId, database) {
  try {
    const registered = (await database.query(
      'SELECT subscription FROM owner_push_subscription WHERE id = 1'
    )).rows[0];
    if (!registered) return 'not_registered';
    configureWebPush();
    await webpush.sendNotification(registered.subscription, JSON.stringify({
      title: 'New mill approval request',
      body: 'A new mill creation request needs your review.',
      url: '/?owner-requests=1'
    }));
    return 'sent';
  } catch (error) {
    if (error.statusCode === 404 || error.statusCode === 410) {
      try {
        await database.query('DELETE FROM owner_push_subscription WHERE id = 1');
      } catch (deleteError) {
        console.error('Unable to remove expired owner push subscription:', deleteError);
      }
    }
    console.error('Unable to deliver owner mill-request notification:', error);
    return 'failed';
  }
}

async function ownerSession(request, database, requireRegisteredDevice = false) {
  const user = await getSession(request, database);
  if (!user) return { response: json({ error: 'Sign in to continue.' }, 401) };
  if (!isOwner(user)) return { response: json({ error: 'Only the configured GrainFlow owner can manage mill approvals.' }, 403) };
  if (requireRegisteredDevice) {
    const device = (await database.query(
      'SELECT token_hash FROM owner_approval_device WHERE id = 1'
    )).rows[0];
    if (!device || !matchesOwnerDevice(ownerDeviceToken(request), device.token_hash)) {
      return { response: json({ error: 'Mill approvals are available only from the registered owner laptop browser.' }, 403) };
    }
  }
  return { user };
}

async function registerOwnerDevice(request, database) {
  const owner = await ownerSession(request, database);
  if (owner.response) return owner.response;
  const client = await database.connect();
  let inTransaction = false;
  let newDeviceToken = '';
  try {
    await client.query('BEGIN');
    inTransaction = true;
    await client.query('LOCK TABLE owner_approval_device IN SHARE ROW EXCLUSIVE MODE');
    const device = (await client.query(
      'SELECT token_hash FROM owner_approval_device WHERE id = 1'
    )).rows[0];
    if (device) {
      if (!matchesOwnerDevice(ownerDeviceToken(request), device.token_hash)) {
        await client.query('ROLLBACK');
        inTransaction = false;
        return json({ error: 'An owner laptop browser is already registered. Only that browser can manage mill approvals.' }, 409);
      }
    } else {
      newDeviceToken = randomBytes(32).toString('base64url');
      await client.query(
        'INSERT INTO owner_approval_device (id, token_hash) VALUES (1, $1)',
        [sha256(newDeviceToken)]
      );
    }
    await client.query('COMMIT');
    inTransaction = false;
    return json({ ok: true }, 200, newDeviceToken
      ? { 'Set-Cookie': ownerDeviceCookie(newDeviceToken, request) }
      : {});
  } catch (error) {
    if (inTransaction) {
      try {
        await client.query('ROLLBACK');
      } catch (rollbackError) {
        console.error('Owner device registration rollback failed:', rollbackError);
      }
    }
    throw error;
  } finally {
    client.release();
  }
}

async function listMillRequests(request, database) {
  const owner = await ownerSession(request, database, true);
  if (owner.response) return owner.response;
  const result = await database.query(`
    SELECT id, mill_name, requester_name, requester_email, created_at
    FROM mill_creation_requests
    WHERE status = 'pending'
    ORDER BY created_at ASC
  `);
  return json({ requests: result.rows });
}

async function listOwnerMills(request, database) {
  const owner = await ownerSession(request, database, true);
  if (owner.response) return owner.response;
  const result = await database.query(`
    SELECT mills.id::TEXT AS id, mills.name, mills.created_at,
      COUNT(DISTINCT users.id)::INTEGER AS user_count,
      COUNT(DISTINCT sessions.user_id) FILTER (
        WHERE sessions.expires_at > NOW()
          AND sessions.last_seen_at >= NOW() - INTERVAL '2 minutes'
      )::INTEGER AS active_users,
      COALESCE(BOOL_OR(LOWER(users.email) = $1), FALSE) AS has_owner_account,
      MAX(sessions.last_seen_at) FILTER (WHERE sessions.expires_at > NOW()) AS last_active_at,
      MAX(app_state.updated_at) AS last_data_update
    FROM mills
    LEFT JOIN users ON users.mill_id = mills.id
    LEFT JOIN sessions ON sessions.user_id = users.id
    LEFT JOIN app_state ON app_state.mill_id = mills.id
    GROUP BY mills.id, mills.name, mills.created_at
    ORDER BY active_users DESC, last_active_at DESC NULLS LAST, LOWER(mills.name)
  `, [ownerEmail]);
  return json({ mills: result.rows });
}

async function deleteOwnerMill(request, database, rawMillId) {
  const owner = await ownerSession(request, database, true);
  if (owner.response) return owner.response;
  const millId = Number(rawMillId);
  if (!Number.isSafeInteger(millId) || millId < 1) {
    return json({ error: 'Invalid mill.' }, 400);
  }
  const payload = await readJson(request);
  const confirmation = typeof payload?.confirmation === 'string' ? payload.confirmation : '';
  if (!confirmation) return json({ error: 'Type the mill name to confirm deletion.' }, 400);

  const client = await database.connect();
  let inTransaction = false;
  try {
    await client.query('BEGIN');
    inTransaction = true;
    const result = await client.query(
      'SELECT id, name FROM mills WHERE id = $1 FOR UPDATE',
      [millId]
    );
    const mill = result.rows[0];
    if (!mill) {
      await client.query('ROLLBACK');
      inTransaction = false;
      return json({ error: 'That mill was not found.' }, 404);
    }
    if (confirmation !== mill.name) {
      await client.query('ROLLBACK');
      inTransaction = false;
      return json({ error: 'The confirmation did not match the mill name.' }, 409);
    }
    const ownerAccount = await client.query(
      'SELECT 1 FROM users WHERE mill_id = $1 AND LOWER(email) = $2 LIMIT 1',
      [millId, ownerEmail]
    );
    if (ownerAccount.rows.length) {
      await client.query('ROLLBACK');
      inTransaction = false;
      return json({ error: 'The workspace containing the owner account cannot be deleted here.' }, 409);
    }
    await client.query('DELETE FROM users WHERE mill_id = $1', [millId]);
    await client.query('DELETE FROM mills WHERE id = $1', [millId]);
    await client.query('COMMIT');
    inTransaction = false;
    return json({ ok: true, millName: mill.name });
  } catch (error) {
    if (inTransaction) {
      try {
        await client.query('ROLLBACK');
      } catch (rollbackError) {
        console.error('Mill deletion rollback failed:', rollbackError);
      }
    }
    throw error;
  } finally {
    client.release();
  }
}

async function registerOwnerPush(request, database) {
  const owner = await ownerSession(request, database, true);
  if (owner.response) return owner.response;
  configureWebPush();
  const payload = await readJson(request);
  const subscription = payload?.subscription;
  const endpoint = String(subscription?.endpoint || '');
  const p256dh = String(subscription?.keys?.p256dh || '');
  const auth = String(subscription?.keys?.auth || '');
  if (!endpoint.startsWith('https://') || endpoint.length > 2048 || !p256dh || !auth) {
    return json({ error: 'A valid browser push subscription is required.' }, 400);
  }
  const currentSubscription = (await database.query(
    'SELECT endpoint FROM owner_push_subscription WHERE id = 1'
  )).rows[0];
  if (currentSubscription && currentSubscription.endpoint !== endpoint) {
    return json({ error: 'Notifications are already registered to another browser. Contact the service administrator to change the registered laptop.' }, 409);
  }
  await database.query(`
    INSERT INTO owner_push_subscription (id, endpoint, subscription, updated_at)
    VALUES (1, $1, $2::jsonb, NOW())
    ON CONFLICT (id) DO UPDATE SET
      subscription = EXCLUDED.subscription,
      updated_at = NOW()
  `, [endpoint, JSON.stringify(subscription)]);
  return json({ ok: true });
}

async function reviewMillRequest(request, database, requestId, decision) {
  const owner = await ownerSession(request, database, true);
  if (owner.response) return owner.response;
  if (!/^[0-9a-f-]{36}$/i.test(requestId)) return json({ error: 'Invalid mill request.' }, 400);
  const client = await database.connect();
  let inTransaction = false;
  try {
    await client.query('BEGIN');
    inTransaction = true;
    const result = await client.query(
      "SELECT * FROM mill_creation_requests WHERE id = $1 AND status = 'pending' FOR UPDATE",
      [requestId]
    );
    const pending = result.rows[0];
    if (!pending) {
      await client.query('ROLLBACK');
      inTransaction = false;
      return json({ error: 'This mill request is no longer pending.' }, 409);
    }
    if (decision === 'approve') {
      const inviteHash = sha256(randomBytes(32).toString('base64url'));
      const mill = (await client.query(
        'INSERT INTO mills (name, invite_hash) VALUES ($1, $2) RETURNING id',
        [pending.mill_name, inviteHash]
      )).rows[0];
      await client.query(`
        INSERT INTO users (mill_id, name, email, password_hash, role)
        VALUES ($1, $2, $3, $4, 'admin')
      `, [mill.id, pending.requester_name, pending.requester_email, pending.password_hash]);
    }
    await client.query(
      "UPDATE mill_creation_requests SET status = $2, password_hash = '', reviewed_at = NOW() WHERE id = $1",
      [requestId, decision === 'approve' ? 'approved' : 'rejected']
    );
    await client.query('COMMIT');
    inTransaction = false;
    return json({ ok: true, status: decision === 'approve' ? 'approved' : 'rejected' });
  } catch (error) {
    if (inTransaction) {
      try {
        await client.query('ROLLBACK');
      } catch (rollbackError) {
        console.error('Mill request review rollback failed:', rollbackError);
      }
    }
    throw error;
  } finally {
    client.release();
  }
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
      'SELECT state_json, updated_at, revision FROM app_state WHERE mill_id = $1',
      [user.mill_id]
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
      'SELECT revision, state_json FROM app_state WHERE mill_id = $1',
      [user.mill_id]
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
      INSERT INTO app_state (mill_id, state_json, revision, updated_at)
      VALUES ($1, $2::jsonb, $3, NOW())
      ON CONFLICT(mill_id) DO UPDATE SET
        state_json = EXCLUDED.state_json,
        revision = EXCLUDED.revision,
        updated_at = EXCLUDED.updated_at
      RETURNING revision
    `, [user.mill_id, encodedState, nextRevision]);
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
    let database;
    try {
      database = createRequestPool();
      await ensureSchema(database);
      await database.query('SELECT 1');
      return json({ ok: true, database: 'postgres' });
    } catch (error) {
      console.error('Neon database health check failed:', error);
      return json({ ok: false, error: 'Database is unavailable. Check the DATABASE_URL environment variable.' }, 503);
    } finally {
      if (database) {
        try {
          await database.end();
        } catch (error) {
          console.error('Unable to close Neon health-check pool:', error);
        }
      }
    }
  }

  if (!pathname.startsWith('/api/')) return json({ error: 'API route not found.' }, 404);
  let database;
  try {
    database = createRequestPool();
    await ensureSchema(database);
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
    if (pathname === '/api/owner/push-key' && request.method === 'GET') {
      const owner = await ownerSession(request, database);
      if (owner.response) return owner.response;
      configureWebPush();
      return json({ publicKey: process.env.GRAINFLOW_VAPID_PUBLIC_KEY });
    }
    if (pathname === '/api/owner/register-device' && request.method === 'POST') {
      return await registerOwnerDevice(request, database);
    }
    if (pathname === '/api/owner/push-subscription' && request.method === 'POST') {
      return await registerOwnerPush(request, database);
    }
    if (pathname === '/api/owner/mill-requests' && request.method === 'GET') {
      return await listMillRequests(request, database);
    }
    if (pathname === '/api/owner/mills' && request.method === 'GET') {
      return await listOwnerMills(request, database);
    }
    const ownerMillMatch = pathname.match(/^\/api\/owner\/mills\/(\d+)$/);
    if (request.method === 'DELETE' && ownerMillMatch) {
      return await deleteOwnerMill(request, database, ownerMillMatch[1]);
    }
    const millRequestMatch = pathname.match(/^\/api\/owner\/mill-requests\/([0-9a-f-]{36})\/(approve|reject)$/i);
    if (millRequestMatch && request.method === 'POST') {
      return await reviewMillRequest(request, database, millRequestMatch[1], millRequestMatch[2].toLowerCase());
    }
    if (pathname === '/api/state') return await handleState(request, database);
    return json({ error: 'API route not found.' }, 404);
  } catch (error) {
    if (error.statusCode) return json({ error: error.message }, error.statusCode);
    console.error('Vercel API request failed:', error);
    if (error.message.startsWith('Laptop notifications are not configured.')) {
      return json({ error: error.message }, 503);
    }
    if (error.message === 'DATABASE_URL is not configured.') {
      return json({ error: 'Database is unavailable. Check the DATABASE_URL environment variable.' }, 503);
    }
    let message = 'Unable to process the request right now.';
    if (pathname === '/api/auth/signup') message = 'Unable to create account right now.';
    else if (pathname === '/api/auth/login') message = 'Unable to sign in right now.';
    else if (pathname === '/api/auth/admin-password-reset') message = 'Unable to reset the administrator password right now.';
    else if (pathname === '/api/auth/admin/users') message = 'Unable to create the administrator account right now.';
    else if (pathname.startsWith('/api/auth/team/')) message = 'Unable to delete that team account right now.';
    else if (pathname.startsWith('/api/owner/mills/')) message = 'Unable to delete that mill right now.';
    else if (pathname === '/api/state' && request.method === 'GET') message = 'Unable to read mill data.';
    else if (pathname === '/api/state' && request.method === 'PUT') message = 'Unable to save mill data.';
    return json({ error: message }, 500);
  } finally {
    if (database) {
      try {
        await database.end();
      } catch (error) {
        console.error('Unable to close Neon request pool:', error);
      }
    }
  }
}

export default {
  fetch: handleRequest
};
