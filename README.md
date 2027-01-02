# GrainFlow Rice Mill

GrainFlow is a rice-mill operations and accounts app. It includes paddy inward/weighbridge entries, moisture and impurity deductions, variety-wise paddy stock, milling recovery and by-product yields, rice/by-product dispatch invoices, party ledgers, payment entries, operating expenses, dashboards, printable gate passes/invoices, and JSON/CSV exports.

## Multiple independent mill workspaces

Each mill has its own account, users, invite code, and application data. Mill administrators can invite employees to their workspace. Mill state is stored separately by `mill_id` in both SQLite and deployed PostgreSQL databases, so records from one mill are not shared with another mill.

Creating a mill after the first owner workspace submits an approval request instead of creating it immediately. Only the configured `GRAINFLOW_OWNER_EMAIL` account can approve or reject requests. By default, this is `saifurrehman6948@gmail.com`.

The registered owner device also shows a mill-usage overview with account counts, recent activity, and the time each mill last saved data. A mill is marked active when at least one member session was active within the last two minutes. From that device, the owner can permanently delete a mill; this removes its accounts and saved server data. The owner account's own workspace is protected. Deletion requires typing the exact mill name and cannot be undone.

### Owner laptop notifications

The owner can register one browser for push alerts from **Mill Team → Enable laptop alerts**. Browser permission must be granted on the laptop. The first registered browser is bound as the owner device; only that browser receives notifications and can view or approve requests. Set `GRAINFLOW_VAPID_PUBLIC_KEY` and `GRAINFLOW_VAPID_PRIVATE_KEY` in the Vercel project's Production environment variables before enabling alerts. Generate a key pair with `npx web-push generate-vapid-keys`; copy the public and private values into those variables and keep the private key secret. Redeploy after setting them. The approval inbox remains available on the registered device even if push delivery is unavailable.

## Run locally with SQLite

Node.js 26.x is required; the local backend uses Node's built-in SQLite module.

From this folder, run:

```powershell
node server.mjs
```

Open [http://127.0.0.1:8000](http://127.0.0.1:8000). The server creates `grainflow.sqlite3` in this folder and persists the app's complete state there. Set `PORT` or `GRAINFLOW_DB_PATH` before starting if you want a different port or database location.

## Deploy on Vercel with Neon

Vercel runs the web API as serverless functions, so the deployed app uses a fresh Neon PostgreSQL database. The local SQLite database is not uploaded or migrated.

1. Make sure the project is pushed to [the GitHub repository](https://github.com/cssaifurrehman-art/Ricemill). The `.gitignore` excludes local SQLite files, `.env` files, and `node_modules`.
2. Sign in to [Vercel](https://vercel.com), choose **Add New → Project**, import `cssaifurrehman-art/Ricemill`, and deploy the `main` branch. Keep the project root as the root directory. The repository's `vercel.json` selects Vercel's **Other** preset, builds the frontend into `dist`, and routes API requests to the function under `api/` instead of starting the local SQLite server.
3. In Vercel, open **Storage/Marketplace** and add a Neon PostgreSQL database (or connect an existing fresh Neon project). Use a pooled Neon connection string and make sure Vercel has it in the `DATABASE_URL` environment variable for **Production**. Do not paste the connection string into source code or commit it.
4. Redeploy after adding the database environment variable. Visit `https://YOUR-PROJECT.vercel.app/api/health`; a healthy deployment responds with `{"ok":true,"database":"postgres"}`. The first API request creates the required tables automatically.
5. Open the Vercel app URL and create the first administrator and mill workspace. The hosted database starts empty. Existing records in `grainflow.sqlite3` stay on your computer.

If `api/health` reports that the database is unavailable, check Vercel **Settings → Environment Variables** and confirm `DATABASE_URL` is set for Production, then redeploy. Keep the Neon database credentials private.

## Accounts and shared access

The first person to open the app creates the mill workspace and administrator account without displaying an invite code. A signed-in administrator can use **Add admin** to create another administrator account without an invite code. To add coworkers as employees, the administrator can use **Invite team** to generate a code; employees register with that code and work against the same mill records. Invite codes are shown once, and generating a replacement invalidates the previous code. Sign in using the matching **Administrator** or **Employee** option; the server checks the account role as well as the credentials. The **Mill Team** page lists administrator and employee names for the current mill; it marks a member online when their authenticated session has been active within the last two minutes and refreshes the list every 30 seconds. Administrators can delete employee or other administrator accounts from this page; employees cannot. Account deletion removes that person's access and sessions but keeps mill records, and self-deletion or deletion of the last administrator is blocked. Passwords are stored as salted scrypt hashes, login and recovery attempts are rate-limited, and sessions use HTTP-only cookies. Shared data refreshes every five seconds; simultaneous record additions are merged with revision checks. From Parties & Khata, users can delete individual ledger transactions; party records can be deleted only after their linked purchases, sales, and payments are removed.

### Recover the administrator password

There is no email service configured, so a deployed Vercel app's reset code is issued from a trusted computer with access to the Vercel project's production environment:

1. Install the Vercel CLI with `npm install --global vercel`, sign in with `vercel login`, and link the local project with `vercel link`.
2. From the project folder run `npm ci` to install the Neon driver.
3. Pull the production environment into the ignored local file: `vercel env pull .env.local --environment=production`.
4. Run `npm run admin-reset -- admin@mill.com`, replacing the address with the administrator's email. The one-time code is printed in the terminal; enter it on **Forgot administrator password?**

The code expires after 15 minutes and is invalidated after use or when a new code is issued. Resetting the password signs out all existing sessions. Keep `.env.local` private; it contains the database credential and is excluded from Git.

For local SQLite recovery, run `node server.mjs --issue-admin-reset admin@mill.com`. This command affects only the local SQLite database, not the Vercel database.

## Alternative: Render with persistent SQLite

The root `render.yaml` defines a Node web service with a persistent disk for a fresh SQLite database. Render's free service filesystem is temporary and must not be used for this database. Create a Blueprint in Render from this repository, confirm the paid disk-backed plan, and create the first administrator after it becomes live. This is separate from the Vercel/Neon deployment and does not share its database.

The default local server listens on localhost. To make it reachable on a trusted local network, set `HOST=0.0.0.0` and configure the host firewall. Do not send passwords or session cookies over an untrusted network; use an HTTPS reverse proxy and set `TRUST_PROXY=1` only when requests reach the app through that trusted proxy.

This local starter does not include email-based password recovery, user removal/role management, automated off-device backups, tax/e-invoicing integration, or external weighbridge hardware integration. Keep a separate copy of the JSON backup.

For local use, sign-in and shared SQLite data require opening the app through `node server.mjs`; opening `index.html` directly is not supported. For the deployed version, use the Vercel project URL.
