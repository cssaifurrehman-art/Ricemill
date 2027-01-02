import { Pool } from '@neondatabase/serverless';

let pool;
let schemaPromise;
const schemaVersion = 1;
const schemaLockKey = 746352119;

const schemaStatements = [
  `CREATE TABLE IF NOT EXISTS mills (
    id BIGSERIAL PRIMARY KEY,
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
    mill_id INTEGER PRIMARY KEY REFERENCES mills(id) ON DELETE CASCADE,
    state_json JSONB NOT NULL,
    revision INTEGER NOT NULL DEFAULT 1,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )`,
  `CREATE TABLE IF NOT EXISTS mill_creation_requests (
    id TEXT PRIMARY KEY,
    mill_name TEXT NOT NULL,
    requester_name TEXT NOT NULL,
    requester_email TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'rejected')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    reviewed_at TIMESTAMPTZ
  )`,
  `CREATE UNIQUE INDEX IF NOT EXISTS mill_creation_requests_pending_email
    ON mill_creation_requests (requester_email) WHERE status = 'pending'`,
  `CREATE TABLE IF NOT EXISTS owner_push_subscription (
    id SMALLINT PRIMARY KEY CHECK (id = 1),
    endpoint TEXT NOT NULL UNIQUE,
    subscription JSONB NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )`,
  `CREATE TABLE IF NOT EXISTS owner_approval_device (
    id SMALLINT PRIMARY KEY CHECK (id = 1),
    token_hash TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )`,
  `DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'mills_id_check') THEN
      ALTER TABLE mills DROP CONSTRAINT mills_id_check;
    END IF;
    IF (SELECT column_default FROM information_schema.columns
        WHERE table_schema = current_schema() AND table_name = 'mills' AND column_name = 'id') IS NULL THEN
      CREATE SEQUENCE IF NOT EXISTS mills_id_seq;
      PERFORM setval('mills_id_seq', GREATEST(COALESCE((SELECT MAX(id) FROM mills), 0), 1), true);
      ALTER TABLE mills ALTER COLUMN id SET DEFAULT nextval('mills_id_seq');
    END IF;
  END $$`,
  `DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM information_schema.columns
        WHERE table_schema = current_schema() AND table_name = 'app_state' AND column_name = 'id') THEN
      ALTER TABLE app_state DROP CONSTRAINT IF EXISTS app_state_pkey;
      ALTER TABLE app_state DROP CONSTRAINT IF EXISTS app_state_id_check;
      ALTER TABLE app_state ADD COLUMN IF NOT EXISTS mill_id INTEGER;
      UPDATE app_state SET mill_id = 1 WHERE mill_id IS NULL;
      ALTER TABLE app_state ALTER COLUMN mill_id SET NOT NULL;
      ALTER TABLE app_state DROP COLUMN id;
      ALTER TABLE app_state ADD PRIMARY KEY (mill_id);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'app_state_mill_id_fkey') THEN
      ALTER TABLE app_state ADD CONSTRAINT app_state_mill_id_fkey
        FOREIGN KEY (mill_id) REFERENCES mills(id) ON DELETE CASCADE;
    END IF;
  END $$`
];

export function getPool() {
  if (!pool) {
    pool = createRequestPool();
  }
  return pool;
}

export function createRequestPool() {
  const connectionString = process.env.DATABASE_URL;
  if (!connectionString) {
    throw new Error('DATABASE_URL is not configured.');
  }
  return new Pool({ connectionString, max: 1 });
}

export async function ensureSchema(database = getPool()) {
  if (!schemaPromise) {
    schemaPromise = (async () => {
      const client = await database.connect();
      let inTransaction = false;
      try {
        await client.query('BEGIN');
        inTransaction = true;
        await client.query('SELECT pg_advisory_xact_lock($1)', [schemaLockKey]);
        await client.query(`
          CREATE TABLE IF NOT EXISTS grainflow_schema_migrations (
            version INTEGER PRIMARY KEY,
            applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
          )
        `);
        const applied = await client.query(
          'SELECT version FROM grainflow_schema_migrations ORDER BY version DESC LIMIT 1'
        );
        if (Number(applied.rows[0]?.version || 0) >= schemaVersion) {
          await client.query('COMMIT');
          inTransaction = false;
          return;
        }
        for (const statement of schemaStatements) {
          await client.query(statement);
        }
        await client.query(
          'INSERT INTO grainflow_schema_migrations (version) VALUES ($1) ON CONFLICT (version) DO NOTHING',
          [schemaVersion]
        );
        await client.query('COMMIT');
        inTransaction = false;
      } catch (error) {
        if (inTransaction) {
          try {
            await client.query('ROLLBACK');
          } catch (rollbackError) {
            console.error('Schema migration rollback failed:', rollbackError);
          }
        }
        throw error;
      } finally {
        client.release();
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
