# GrainFlow Rice Mill

GrainFlow is a local rice-mill operations and accounts app. It includes paddy inward/weighbridge entries, moisture and impurity deductions, variety-wise paddy stock, milling recovery and by-product yields, rice/by-product dispatch invoices, party ledgers, payment entries, operating expenses, dashboards, printable gate passes/invoices, and JSON/CSV exports.

## Run with the SQLite backend

Node.js 26 or newer is required; the backend uses Node's built-in SQLite module and needs no package install.

From this folder, run:

```powershell
node server.mjs
```

Open [http://127.0.0.1:8000](http://127.0.0.1:8000). The server creates `grainflow.sqlite3` in this folder and persists the app's complete state there. Set `PORT` or `GRAINFLOW_DB_PATH` before starting if you want a different port or database location.

## Deploy on Render

The root `render.yaml` defines a single Node web service with a 1 GB persistent disk for a **fresh** SQLite database. The Blueprint uses a paid disk-backed plan; Render's free service filesystem is temporary and must not be used for this database.

1. Keep `grainflow.sqlite3` out of source control; the root `.gitignore` excludes the database and its SQLite journal files.
2. Push the project to a Git provider repository that your Render account can access. This workspace is not currently connected to a Git repository.
3. In Render, choose **New → Blueprint**, connect that repository, and apply `render.yaml`. Confirm the paid plan and persistent disk shown in the Blueprint.
4. When the deployment is live, open its `onrender.com` URL and create the first administrator and mill workspace. The deployed database starts empty; the local database is not copied.

Render must receive the repository to build the service. Do not add a local `.env` file or SQLite database to the repository. After setup, keep an independent backup of important mill records in addition to the persistent disk.

## Accounts and shared access

The first person to open the app creates the mill workspace and administrator account without displaying an invite code. A signed-in administrator can use **Add admin** to create another administrator account without an invite code. To add coworkers as employees, the administrator can use **Invite team** to generate a code; employees register with that code and work against the same mill records. Invite codes are shown once, and generating a replacement invalidates the previous code. Sign in using the matching **Administrator** or **Employee** option; the server checks the account role as well as the credentials. Passwords are stored as salted scrypt hashes, login and recovery attempts are rate-limited, and sessions use HTTP-only cookies. Shared data refreshes every five seconds; simultaneous record additions are merged with revision checks.

### Recover the administrator password

There is no email service configured, so password recovery requires access to the computer hosting the mill server. From the app folder, run `node server.mjs --issue-admin-reset admin@mill.com` with the administrator's email (set `GRAINFLOW_DB_PATH` first if the app uses a non-default database). Enter the one-time code printed in the terminal on **Forgot administrator password?** The code expires after 15 minutes and is invalidated after use or when a new code is generated. Resetting the password signs out all existing sessions.

The default server listens on localhost. To make it reachable on a trusted local network, set `HOST=0.0.0.0` and configure the host firewall. Do not send passwords or session cookies over an untrusted network; use an HTTPS reverse proxy and set `TRUST_PROXY=1` only when requests reach the app through that trusted proxy.

This local starter does not include email-based password recovery, user removal/role management, automated off-device backups, tax/e-invoicing integration, or external weighbridge hardware integration. Keep a separate copy of the JSON backup.

Sign-in and shared SQLite data require opening the app through the server; opening `index.html` directly is not supported.
