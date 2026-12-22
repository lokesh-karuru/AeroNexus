# AeroNexus

**Enterprise Airport Operations & Safety Intelligence Platform**

AeroNexus is a full-stack web application combining a cinematic aviation landing experience, an interactive simulated Airport Operations Command Centre, the **Strength Within** 12-module safety intelligence suite, secure authentication, and a role-protected **Admin Console**.

> **Note:** Airport telemetry, flight schedules, and safety datasets displayed in the operations UI are simulated for demonstration and research purposes.

---

## Core Features

### Public Landing & Pre-Login Experience
- **Curtain Intro Animation** (`#opening`) revealing the AeroNexus brand identity.
- **Full-Screen Video Hero** with responsive desktop/mobile navigation and quick links into operations modules.
- **Interactive North America Flight Map Overlay** with animated SVG zones, pulsing nodes, and story slides.

### Authentication & Account Security
- **Dual-mode backend:** Works immediately out of the box using **local SQLite + bcryptjs**, and automatically switches to **Supabase Auth (with RLS & TOTP MFA)** when Supabase credentials are configured in `.env`.
- **Transparent glassmorphic sign-in & registration UI** over an animated dusk airport backdrop.
- **Consistent frontend & backend validation:** Email format checks, required full name, duplicate-email protection, confirm-password checks, and a **6-character minimum password policy** with a live strength indicator.
- **Secure session management:** Opaque random session tokens stored hashed (SHA-256) in SQLite, delivered via `HttpOnly; SameSite=Strict` cookies (`Secure` in production), with rate limiting and same-origin CSRF checks on mutating endpoints.
- **Profile management & password changes** requiring current password verification in local mode.

### Operations Command Centre (18+ Modules)
- **Command Dashboard:** Live FIDS ticker, KPI cards with animated counters, Chart.js analytics, weather panel, and quick actions.
- **Flight Management:** Search, filter, status updates, add/edit/inspect 50 simulated flights.
- **Disruption Detection & Alert Centre:** Live AI scan simulation, severity filtering, read/resolve workflow.
- **AI Recovery Planner:** Plan review, approval/rejection workflow, and optional Gemini API integration.
- **What-If Simulator & Delay Prediction:** Interactive parameter sliders with live Chart.js impact graphs.
- **Smart Gate Allocation & Weather Monitoring:** Interactive gate matrix and optional Open-Meteo live weather sync.
- **3D Digital Twin Airport:** Interactive Three.js WebGL airfield view with drag orbit and fog visualization.
- **Passenger & Resource Management, Decision Support, Reports & Analytics** (print/PDF-ready).
- **Multilingual AI Voice Assistant Chatbot** (Web Speech API input/output).
- **Strength Within Suite:** 12 connected aviation safety intelligence modules with centered photographic/chart inspector modals.

### Secure Role-Based Admin Console
- **Strict RBAC:** Public registration always assigns `role = 'user'`. Admin routes (`/admin/*`) and APIs return **`404 Not found`** to signed-out browsers and normal users.
- **Hidden from normal users:** No admin navigation links, components, or API endpoints are exposed to regular accounts.
- **User Management & Audit Log:** View registered users, online presence (90-second heartbeat window), account status, suspend/reactivate non-admin accounts (with immediate session revocation), and inspect login/security audit events—without ever exposing passwords or hashes.
- **Seamless Admin Navigation:** Authenticated admins get a **"Back to Dashboard"** button in the Admin Console header and an **"Admin Console"** option (server-gated) on the main dashboard without re-logging in.
- **Admin Settings:** Update administrator email and/or password (requires current password, bcrypt hashing, duplicate-email guard, immediate invalidation of all active admin sessions, audit logging, and redirect to login).

---

## Technology Stack

- **Runtime & Server:** Node.js (`>=18`, built-in `node:http`, `node:crypto`, `node:test`)
- **Database & Auth (Local Mode):** `better-sqlite3` (WAL mode, foreign keys) & `bcryptjs`
- **Cloud Auth (Optional):** `@supabase/supabase-js` with PostgreSQL RLS migrations & TOTP MFA
- **Configuration:** `dotenv`
- **Frontend:** React 18 (UMD + Babel Standalone), Tailwind CSS, Chart.js 4, Three.js r128, Web Speech API

---

## System Architecture

```mermaid
flowchart LR
    Browser["Browser (Desktop & Mobile)"] --> Server["Node.js Server (server.cjs)"]
    Server --> Public["Landing (index.html) & Operations (operations.html)"]
    Server --> AuthAPI["Auth & Presence API (/api/*)"]
    Server --> AdminRoutes["Protected Admin Console (/admin/*)"]
    AuthAPI --> Handler["admin/handler.cjs"]
    AdminRoutes --> Handler
    Handler -->|Default Local Mode| SQLite["auth/local-store.cjs + SQLite (data/aeronexus.db)"]
    Handler -->|Optional Cloud Mode| Supabase["Supabase Auth, RLS & TOTP MFA"]
```

### Project Structure

```text
AeroNexus/
├── index.html               # Landing page (curtain intro, video hero, Flight Map)
├── operations.html          # Main Operations Command Centre & Strength Within suite
├── auth-ui.jsx              # Glassmorphic auth UI, ProfilePage & client adapter
├── server.cjs               # HTTP server, explicit route allowlist & /auth-config
├── auth/
│   └── local-store.cjs      # SQLite schema, bcrypt hashing, sessions, RBAC & audit store
├── admin/
│   ├── access.cjs           # Supabase config check & RBAC/MFA verifier
│   ├── handler.cjs          # API/admin route handlers (local & Supabase modes)
│   ├── login.html           # Admin login page (email/password or Supabase TOTP MFA)
│   └── dashboard.html       # Admin Console & Admin Settings modal
├── scripts/
│   └── create-admin.cjs     # CLI helper to create or promote an admin account
├── supabase/
│   ├── schema.sql           # Profiles table & RLS policies
│   └── admin.sql            # Roles, suspension, presence, audit & triggers
├── tests/
│   ├── admin.test.cjs       # Supabase RBAC/MFA/CSRF tests
│   └── local-auth.test.cjs  # Local auth, RBAC, navigation & Admin Settings tests
├── AUTH_SETUP.md            # Supabase authentication setup guide
├── ADMIN_SETUP.md           # Supabase admin MFA deployment guide
└── .env.example             # Safe environment variable template
```

---

## Installation & Setup

### Prerequisites
- [Node.js](https://nodejs.org/) v18 or later (tested on Node v22)
- npm

### 1. Clone & Install Dependencies

```bash
git clone https://github.com/lokesh-karuru/AeroNexus.git
cd AeroNexus
npm install
```

### 2. Configure Environment Variables

Copy `.env.example` to `.env` (optional for local SQLite mode):

```bash
cp .env.example .env
```

On Windows PowerShell:

```powershell
Copy-Item .env.example .env
```

| Variable | Description | Default |
|---|---|---|
| `PORT` | Local HTTP server port | `3000` |
| `NODE_ENV` | `development` or `production` (`Secure` cookies in production) | `development` |
| `APP_ORIGIN` | Exact browser origin used for CSRF validation | `http://127.0.0.1:3000` |
| `AUTH_DB_PATH` | Optional custom path for local SQLite database | `data/aeronexus.db` |
| `ADMIN_EMAIL` | Optional email to seed an initial admin account on boot | *(empty)* |
| `ADMIN_PASSWORD` | Optional password (min 6 chars) for initial admin seeding | *(empty)* |
| `ADMIN_NAME` | Optional display name for the seeded admin account | `System Administrator` |
| `SUPABASE_URL` | Optional Supabase project URL (switches to cloud auth mode) | placeholder |
| `SUPABASE_PUBLISHABLE_KEY` | Optional Supabase public publishable/anon key | placeholder |
| `SUPABASE_SERVICE_ROLE_KEY` | Server-only Supabase service-role key (never exposed to browser) | *(empty)* |

> **Database Initialization:**
> - **Local SQLite mode:** The database and tables (`users`, `sessions`, `user_presence`, `admin_audit`) are initialized automatically on first server start.
> - **Supabase mode:** Run `supabase/schema.sql` followed by `supabase/admin.sql` in the Supabase SQL Editor. See [AUTH_SETUP.md](./AUTH_SETUP.md) and [ADMIN_SETUP.md](./ADMIN_SETUP.md).

### 3. Create an Administrator Account (Local Mode)

```bash
npm run admin:create admin@example.com YourStrongPassword "Admin Name"
```

Or promote an existing registered user:

```bash
node scripts/create-admin.cjs promote existing-user@example.com
```

### 4. Run the Application

```bash
npm start
```

Open:
- **Landing Page & Intro:** `http://127.0.0.1:3000/`
- **Login / Register / User Dashboard:** `http://127.0.0.1:3000/operations.html`
- **Admin Console Login:** `http://127.0.0.1:3000/admin/login` *(use a signed-out browser session or log in as an admin)*

### 5. Run Tests

```bash
npm test
```

Runs automated Node.js unit and HTTP route tests covering local SQLite auth, Supabase RBAC/MFA, CSRF protection, session invalidation, suspension, bidirectional admin navigation, and Admin Settings credential updates.

---

## Security Notes
- Never commit `.env`, `data/*.db`, API keys, or real admin credentials.
- Public registration always assigns `role = 'user'`; client-supplied roles are ignored.
- All passwords are hashed with `bcryptjs`; plaintext passwords and hashes are never returned by APIs or written to audit logs.
- Use HTTPS, `NODE_ENV=production`, and an exact HTTPS `APP_ORIGIN` before deploying publicly.

---

## Author

**Lokesh Karuru**
- GitHub: [https://github.com/lokesh-karuru](https://github.com/lokesh-karuru)
- Repository: [https://github.com/lokesh-karuru/AeroNexus](https://github.com/lokesh-karuru/AeroNexus)
