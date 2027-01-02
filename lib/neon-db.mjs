import { Pool } from '@neondatabase/serverless';

let pool;
let schemaPromise;

const schemaStatements = [
  `CREATE TABLE IF NOT EXISTS mills (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    name TEXT NOT NULL,
    invite_hash TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )`,
  `CREATE TABLE IF NOT EXISTS users (
    id BIGSERIAL PRIMARY KEY,
    mill_id INTEGER NOT NULL REFERENCES mills(id),
    name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('admin', 'member')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )`,
  `CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at TIMESTAMPTZ NOT NULL,
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )`,
  'ALTER TABLE sessions ADD COLUMN IF NOT EXISTS last_seen_at TIMESTAMPTZ',
  'UPDATE sessions SET last_seen_at = created_at WHERE last_seen_at IS NULL',
  `CREATE TABLE IF NOT EXISTS admin_password_resets (
    user_id BIGINT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS app_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    state_json JSONB NOT NULL,
    revision INTEGER NOT NULL DEFAULT 1,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )`
];

export function getPool() {
  const connectionString = process.env.DATABASE_URL;
  if (!connectionString) {
    throw new Error('DATABASE_URL is not configured.');
  }
  if (!pool) {
    pool = new Pool({ connectionString, max: 1 });
  }
  return pool;
}

export async function ensureSchema() {
  const database = getPool();
  if (!schemaPromise) {
    schemaPromise = (async () => {
      for (const statement of schemaStatements) {
        await database.query(statement);
      }
    })().catch(error => {
      schemaPromise = null;
      throw error;
    });
  }
  await schemaPromise;
}

export async function closePool() {
  if (!pool) return;
  const activePool = pool;
  pool = null;
  schemaPromise = null;
  await activePool.end();
}
