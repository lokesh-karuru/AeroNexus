# Admin console deployment and verification

## Configure Supabase

1. Run `supabase/schema.sql` if not already applied, then run `supabase/admin.sql` once using the Supabase SQL editor. This adds account roles, suspension checks, audit records and presence. Backfilled and newly registered users always start as `user` regardless of signup metadata.
2. Set the server-only `SUPABASE_SERVICE_ROLE_KEY` in `.env` or your hosting secret manager. Keep `SUPABASE_URL` and `SUPABASE_PUBLISHABLE_KEY` from the authentication setup. Only the public key is returned by `/auth-config`.
3. Set `APP_ORIGIN` to the exact browser origin, e.g. `http://127.0.0.1:3000` locally. Production requires `NODE_ENV=production`, an HTTPS `APP_ORIGIN`, and an HTTPS reverse proxy forwarding to this localhost server. Secure admin cookies will not work over plain HTTP in production.
4. Enable TOTP in Supabase Authentication MFA settings. Create and verify the intended administrator through normal signup. Promote that specific account from the trusted SQL editor, never from browser code:

   ```sql
   update public.account_access
   set role = 'admin'
   where user_id = 'REPLACE_WITH_VERIFIED_ACCOUNT_UUID';
   ```

   To revoke access, set the role back to `user`. Every protected request queries the current database role. No role management API is exposed.
5. Restart `npm start`. Visit `/admin/login` directly using a dedicated browser profile (normal signed-in users receive 404). Enter the admin credentials and enroll or verify an authenticator. Only a verified AAL2 session can establish the HttpOnly route cookie and retrieve `/admin/dashboard` or its APIs. The Supabase client uses separate sessionStorage for the admin session and refreshes its route cookie after token refresh; never put tokens into URLs.

## Access controls and behavior

- The normal UI has no admin menu, component, link or role selector. Legacy `operations.html?page=admin`, protected assets, and unauthorized API requests return 404.
- The login entry point must be publicly reachable so administrators can authenticate. A normal user with the application's authenticated identity cookie receives 404 there; a signed-out browser sees the login form. A hidden URL is not a security boundary.
- Database role, presence and audit tables have RLS enabled and no anon/authenticated grants. Only the server service role accesses them. Profile RLS also rejects suspended accounts. Apply equivalent active-account policies to any future application tables.
- Suspension is recorded transactionally with its audit entry, then synchronized with Supabase Auth's ban API. Partial Auth synchronization failures are reported and should be retried. Existing access tokens are denied by application APIs and profile RLS immediately; the browser clears its normal UI within the next 30-second heartbeat. Static simulated data is not confidential and cannot be retroactively removed from a loaded browser.
- Admin accounts cannot be suspended from this console. Use the trusted database and Supabase Auth dashboard to manage administrator access and recovery.
- Successful logins are captured from `auth.users.last_sign_in_at`. Failed-password attempts remain in Supabase Auth logs, not this feed. Audit retention and export should be configured for your deployment.
- Activity and notifications update every five seconds (polling, not a streaming transport). Online means an authenticated browser heartbeat in the last 90 seconds; closing a tab becomes offline after that interval. This is presence estimation, not a guarantee of user attention. Counts summarize registered, online and suspended accounts. User search is client-side.
- Mutating admin requests require a same-origin JSON request. Admin cookies contain opaque server-side session identifiers, not access tokens, and are HttpOnly, SameSite=Strict and Secure in production. Logout deletes the server session immediately. Sessions live in this server process and expire after one hour unless renewed; a restart requires sign-in again. Use sticky routing with one instance or replace this store with a shared, access-controlled session store before multi-instance deployment. Mutation requests are rate-limited per connection IP; configure trusted proxy-side limits for a multi-instance deployment. Supabase independently handles password/MFA rate limiting.

## Verification

`npm test` runs isolated RBAC and HTTP-route tests with dependency-injected test doubles, never mock authentication in the application. It covers normal users, missing MFA, valid admin MFA, suspension, invalid identities, database failures, cookie routing, CSRF and absent normal-user controls.

After configuring the real project, test with one normal and one administrator account:

1. Confirm normal signup creates `role=user`, including attempts to supply admin role metadata. Direct REST reads/writes to the role/audit/presence tables must fail.
2. Confirm normal-account `/admin/login`, `/admin/dashboard`, API requests and legacy admin query route return 404. Signed-out `/admin/dashboard` must return 404.
3. Confirm an admin at AAL1 cannot fetch dashboard/API data; enroll and verify TOTP, then confirm access at AAL2.
4. Sign in another user and watch the login notification and heartbeat status. Close its tab and verify offline status after 90 seconds.
5. Suspend and reactivate a normal user. Verify API and profile RLS denial for its existing session, Supabase login ban, and audit entries. Retry any reported Auth synchronization failure.
6. Revoke an admin role or suspend it through the trusted database while its dashboard is open. The next backend request must return 404.
7. Verify logout, expired sessions, token refresh, HTTPS cookie flags and cross-origin POST rejection.

Live Supabase database, MFA, suspension, and cross-account RLS tests require your project credentials; they cannot be validated against an unconfigured project.


## Render SQLite persistence

Render services have ephemeral filesystems unless a persistent disk is attached. Attach a Render disk mounted at `/var/data` and set `AUTH_DB_PATH=/var/data/aeronexus.db`; ensure only one service instance writes this SQLite file. Keep `NODE_ENV=production` so session cookies include Secure. Set `APP_ORIGIN=https://YOUR-RENDER-SERVICE.onrender.com` to the exact deployed origin (no trailing slash). If APP_ORIGIN is unset, the backend derives expected origin from the Host header and Render X-Forwarded-Proto. No CORS is needed because frontend API calls use same-origin relative paths.

## Render local-SQLite administrator initialization

The local SQLite authentication store creates its schema before administrator initialization. At startup it reads the Render environment variables below and creates an administrator only when that database contains no administrator. Passwords are bcrypt-hashed. If an administrator already exists, startup leaves that account and password unchanged.

Set these in the existing Render web service's **Environment** settings, then save and deploy:

| Variable | Value |
| --- | --- |
| `ADMIN_EMAIL` | Email address for the first administrator. |
| `ADMIN_PASSWORD` | A private, strong password (at least 6 characters under the current local-demo validation). Enter it only in Render's secret environment-variable field, never in chat or source control. |
| `NODE_ENV` | `production` to mark HTTPS session cookies Secure. |

Render provides `PORT`. Do not commit `ADMIN_*` values. The app uses the same SQLite store for initialization and admin login. If `AUTH_DB_PATH` is unset, the database is `data/aeronexus.db` under the application directory. Startup logs only the initialization status and never the password.

The free web service can run this SQLite implementation without a paid disk, but its filesystem is ephemeral. On a fresh instance the administrator can be recreated from the environment values; user accounts, audit records, and database changes can be lost after a restart, redeploy, or instance replacement. The app does not reset a database it can see. Durable account data requires an external persistent database (such as the already-supported Supabase mode) or persistent storage. Supabase needs its own project credentials.

The admin login page remains `/admin/login`; successful admin authentication redirects to `/admin/dashboard`. Signed-out and normal-user requests to protected admin routes remain denied.
