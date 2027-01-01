import { createHash, randomBytes } from 'node:crypto';
import { closePool, ensureSchema, getPool } from '../lib/neon-db.mjs';

const email = String(process.argv[2] || '').trim().toLowerCase();
if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
  console.error('Usage: npm run admin-reset -- admin@example.com');
  process.exitCode = 1;
} else {
  try {
    await ensureSchema();
    const database = getPool();
    const admin = (await database.query(
      "SELECT id, email FROM users WHERE role = 'admin' AND email = $1",
      [email]
    )).rows[0];
    if (!admin) {
      console.error(`No administrator account with that email exists in the Neon database: ${email}`);
      process.exitCode = 1;
    } else {
      const token = randomBytes(32).toString('base64url');
      const tokenHash = createHash('sha256').update(token).digest('hex');
      const expiresAt = new Date(Date.now() + 15 * 60 * 1000);
      await database.query(`
        INSERT INTO admin_password_resets (user_id, token_hash, expires_at)
        VALUES ($1, $2, $3)
        ON CONFLICT(user_id) DO UPDATE SET
          token_hash = EXCLUDED.token_hash,
          expires_at = EXCLUDED.expires_at
      `, [admin.id, tokenHash, expiresAt]);
      console.log(`Administrator reset code for ${admin.email} (expires in 15 minutes): ${token}`);
    }
  } catch (error) {
    console.error('Unable to issue the administrator reset code:', error);
    process.exitCode = 1;
  } finally {
    await closePool();
  }
}
