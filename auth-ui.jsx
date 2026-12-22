const AUTH_UNAVAILABLE = 'Sign-in is temporarily unavailable. Please try again shortly.';
const DEFAULT_MIN_PASSWORD_LENGTH = 6;
const EMAIL_FORMAT_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

let authConfigCache = null;
let authConfigPromise = null;
let authClient = null;
let authMode = 'loading';
let minPasswordLength = DEFAULT_MIN_PASSWORD_LENGTH;

function loadAuthConfig() {
  if (authConfigPromise) return authConfigPromise;
  authConfigPromise = fetch('/auth-config', { credentials: 'same-origin' })
    .then(async r => {
      if (!r.ok) throw new Error(AUTH_UNAVAILABLE);
      const cfg = await r.json();
      authConfigCache = cfg;
      minPasswordLength = Number(cfg.minPasswordLength) || DEFAULT_MIN_PASSWORD_LENGTH;
      authMode = cfg.mode === 'supabase' ? 'supabase' : 'local';
      return cfg;
    })
    .catch(err => {
      authConfigPromise = null;
      throw err;
    });
  return authConfigPromise;
}

function createLocalAuthClient() {
  const listeners = new Set();
  let currentUser = null;
  let currentConsoleNav = null;

  const emit = (event, session) => {
    listeners.forEach(cb => {
      try { cb(event, session); } catch {}
    });
  };

  const toSession = user => user ? { access_token: 'cookie', user: { id: user.id, email: user.email, user_metadata: { full_name: user.full_name || '', avatar_url: user.avatar_url || '' } } } : null;

  const postJson = async (url, body) => {
    const res = await fetch(url, {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body || {}),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const err = new Error(data.error || 'We couldn’t complete that request. Please try again.');
      err.code = data.code || (res.status === 401 ? 'invalid_credentials' : res.status === 403 ? 'user_banned' : res.status === 429 ? 'over_request_rate_limit' : 'unknown');
      err.status = res.status;
      return { data: null, error: err };
    }
    return { data, error: null };
  };

  const fetchSessionUser = async () => {
    try {
      const res = await fetch('/api/auth/session', { credentials: 'same-origin', cache: 'no-store' });
      if (!res.ok) { currentConsoleNav = null; return null; }
      const data = await res.json();
      currentUser = data.user || null;
      currentConsoleNav = data.consoleNav || null;
      return currentUser;
    } catch {
      currentConsoleNav = null;
      return null;
    }
  };

  const api = {
    __mode: 'local',
    getConsoleNav: () => currentConsoleNav,
    auth: {
      async getSession() {
        if (!currentUser) await fetchSessionUser();
        return { data: { session: toSession(currentUser) }, error: null };
      },
      async getUser() {
        const user = await fetchSessionUser();
        if (!user) return { data: { user: null }, error: Object.assign(new Error('Not authenticated'), { code: 'session_not_found' }) };
        return {
          data: {
            user: {
              id: user.id,
              email: user.email,
              user_metadata: { full_name: user.full_name || '', avatar_url: user.avatar_url || '' },
            },
          },
          error: null,
        };
      },
      async signInWithPassword({ email, password }) {
        const remember = localStorage.getItem('aero-remember') !== 'false';
        const { data, error } = await postJson('/api/auth/login', { email, password, remember });
        if (error) return { data: { user: null, session: null }, error };
        currentUser = data.user;
        const session = toSession(currentUser);
        emit('SIGNED_IN', session);
        return { data: { user: session.user, session }, error: null };
      },
      async signUp({ email, password, options }) {
        const full_name = options?.data?.full_name || '';
        const { data, error } = await postJson('/api/auth/register', { email, password, full_name });
        if (error) return { data: { user: null, session: null }, error };
        currentUser = data.user;
        const session = toSession(currentUser);
        emit('SIGNED_IN', session);
        return { data: { user: session.user, session }, error: null };
      },
      async resetPasswordForEmail(email) {
        const { data, error } = await postJson('/api/auth/forgot', { email });
        if (error) return { data: null, error };
        return { data, error: null };
      },
      async updateUser({ password, current_password }) {
        const { data, error } = await postJson('/api/auth/password', { password, current_password });
        if (error) return { data: { user: null }, error };
        return { data: { user: currentUser ? toSession(currentUser).user : null }, error: null };
      },
      async signInWithOAuth() {
        return { data: null, error: Object.assign(new Error('Google sign-in is only available when Supabase OAuth is configured.'), { code: 'oauth_unavailable' }) };
      },
      async signOut() {
        await postJson('/api/session/logout', {});
        currentUser = null;
        currentConsoleNav = null;
        emit('SIGNED_OUT', null);
        return { error: null };
      },
      onAuthStateChange(callback) {
        listeners.add(callback);
        fetchSessionUser().then(user => {
          callback('INITIAL_SESSION', toSession(user));
        });
        return {
          data: {
            subscription: {
              unsubscribe: () => listeners.delete(callback),
            },
          },
        };
      },
    },
    from(table) {
      if (table !== 'profiles') {
        throw new Error(`Unsupported table: ${table}`);
      }
      return {
        select() {
          return {
            eq() {
              return {
                async maybeSingle() {
                  const user = await fetchSessionUser();
                  return {
                    data: user ? { id: user.id, full_name: user.full_name || '', avatar_url: user.avatar_url || '' } : null,
                    error: null,
                  };
                },
              };
            },
          };
        },
        update(payload) {
          return {
            async eq() {
              const { data, error } = await postJson('/api/profile', {
                full_name: payload.full_name,
                avatar_url: payload.avatar_url,
              });
              if (error) return { data: null, error };
              currentUser = data.user;
              return { data: data.user, error: null };
            },
          };
        },
      };
    },
  };
  return api;
}

async function getAuthClient() {
  if (authClient) return authClient;
  const config = await loadAuthConfig();
  if (config.mode === 'local') {
    authClient = createLocalAuthClient();
    return authClient;
  }
  if (!config.url || !config.key || config.url.includes('YOUR_PROJECT') || config.key.includes('YOUR_PUBLISHABLE')) {
    throw new Error(AUTH_UNAVAILABLE);
  }
  const storage = {
    getItem: key => localStorage.getItem(key) ?? sessionStorage.getItem(key),
    setItem: (key, value) => {
      const persistent = localStorage.getItem('aero-remember') !== 'false';
      (persistent ? localStorage : sessionStorage).setItem(key, value);
      (persistent ? sessionStorage : localStorage).removeItem(key);
    },
    removeItem: key => { localStorage.removeItem(key); sessionStorage.removeItem(key); },
  };
  authClient = supabase.createClient(config.url, config.key, {
    auth: { flowType: 'pkce', storage, persistSession: true, autoRefreshToken: true, detectSessionInUrl: true },
  });
  authClient.__mode = 'supabase';
  return authClient;
}

const authInput = 'w-full px-3 py-2.5 rounded-xl bg-navy-950/90 border border-slate-700 text-sm text-white';

function friendlyAuthError(error) {
  const code = /^[a-zA-Z0-9_]{1,80}$/.test(error?.code || '') ? error.code : 'unknown';
  fetch('/auth-diagnostic', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ code }),
  }).catch(() => {});
  const messages = {
    invalid_credentials: 'The email or password doesn’t look right. Please try again.',
    email_not_confirmed: 'Please verify your email before signing in. Check your inbox for the confirmation link.',
    over_request_rate_limit: 'Too many attempts. Please wait a moment and try again.',
    over_email_send_rate_limit: 'Please wait a few minutes before requesting another email.',
    weak_password: `Please choose a stronger password with at least ${minPasswordLength} characters.`,
    same_password: 'Choose a password you haven’t used for this account before.',
    email_exists: 'An account with this email already exists. Try signing in instead.',
    user_already_exists: 'An account with this email already exists. Try signing in instead.',
    invalid_email: 'Please enter a valid email address.',
    session_not_found: 'Your link may have expired. Please request a new password reset email.',
    otp_expired: 'Your link has expired. Please request a new one.',
    user_banned: 'We couldn’t access your account. Please contact support.',
    oauth_unavailable: 'Google sign-in is not configured for this local deployment.',
    validation_failed: error?.message || 'Please check your input and try again.',
  };
  return messages[error?.code] || 'We couldn’t complete that request. Please try again in a moment.';
}

const authStyles = `
.aero-auth{min-height:100vh;min-height:100svh;position:relative;display:flex;align-items:center;justify-content:center;padding:24px 20px;color:#f1f5f9;font-family:Inter,sans-serif}
.aero-auth-card{position:relative;z-index:10;width:100%;max-width:450px;padding:26px 30px;background:rgba(9,24,43,.46);backdrop-filter:blur(16px);-webkit-backdrop-filter:blur(16px);border:1px solid rgba(207,233,248,.2);border-radius:24px;box-shadow:0 24px 80px rgba(0,8,22,.32),inset 0 1px 0 rgba(255,255,255,.08)}
.aero-auth-brand{display:flex;justify-content:space-between;align-items:center;gap:16px;margin-bottom:18px}
.aero-auth-heading{margin-bottom:18px}.aero-auth-eyebrow{font-size:9px;letter-spacing:.2em;font-weight:600;color:#9bdcec}.aero-auth-heading h2{font-size:24px;font-weight:600;letter-spacing:-.7px;line-height:1.2;margin:6px 0}.aero-auth-heading p{font-size:13px;line-height:1.5;color:#c1cedd;margin:0}
.aero-auth-form{display:flex;flex-direction:column;gap:13px}.aero-auth-field{display:block;font-size:12px;font-weight:500;color:#dce6f1;letter-spacing:.01em}.aero-auth-input{display:block;width:100%;margin-top:6px;padding:11px 13px;min-height:44px;border-radius:12px;background:rgba(255,255,255,.025);border:1px solid rgba(202,223,242,.22);font-size:13px;font-weight:400;color:#f8fafc;outline:none;transition:border-color .2s,box-shadow .2s,background .2s}.aero-auth-input::placeholder{color:#a6b6c8}.aero-auth-input:hover{border-color:rgba(202,223,242,.4)}.aero-auth-input:focus{border-color:#79cfe0;box-shadow:0 0 0 3px rgba(103,210,231,.1);background:rgba(255,255,255,.045)}
.aero-auth-password{position:relative}.aero-auth-password input{padding-right:49px}.aero-auth-eye{position:absolute;right:3px;top:3px;height:42px;width:42px;display:grid;place-items:center;color:#b5cbdc;border-radius:9px;background:transparent;border:0;cursor:pointer}.aero-auth-eye svg{width:19px;height:19px}.aero-auth-eye:hover{color:#a5edfa;background:rgba(255,255,255,.05)}
.aero-auth-options{display:flex;align-items:center;justify-content:space-between;gap:12px}.aero-auth-check{display:flex;align-items:flex-start;gap:9px;color:#c6d2e0;font-size:12px;line-height:1.6;cursor:pointer}.aero-auth-check input{accent-color:#79d3e6;width:15px;height:15px;margin-top:2px;flex-shrink:0}.aero-auth-link{font-size:12px;font-weight:500;color:#9dddea;cursor:pointer;background:none;border:0;padding:0;text-decoration:none;transition:color .2s}.aero-auth-link:hover{color:#d3f8ff;text-decoration:underline;text-underline-offset:4px}
.aero-auth-primary,.aero-auth-google{width:100%;min-height:48px;border-radius:12px;display:flex;align-items:center;justify-content:center;gap:12px;font-size:13px;font-weight:600;cursor:pointer;transition:transform .2s,box-shadow .2s,background .2s}.aero-auth-primary{background:linear-gradient(120deg,#89d5e3,#69b7ce);color:#092333;border:1px solid rgba(186,236,248,.45);box-shadow:0 6px 20px rgba(45,155,184,.12)}.aero-auth-primary span{font-size:18px}.aero-auth-primary:hover:not(:disabled){transform:translateY(-2px);box-shadow:0 9px 24px rgba(45,155,184,.24)}.aero-auth-primary:disabled,.aero-auth-google:disabled{opacity:.5;cursor:not-allowed}.aero-auth-google{background:rgba(255,255,255,.025);border:1px solid rgba(202,223,242,.22);color:#e2eaf3}.aero-auth-google:hover:not(:disabled){background:rgba(255,255,255,.07);transform:translateY(-1px)}
.aero-auth-divider{display:flex;align-items:center;gap:14px;font-size:10px;color:#a6b6c8}.aero-auth-divider:before,.aero-auth-divider:after{content:'';height:1px;flex:1;background:rgba(202,223,242,.15)}.aero-auth-footer{text-align:center;font-size:12px;color:#b7c6d7;padding-top:4px}.aero-auth-notice{font-size:12px;line-height:1.6;color:#ffd0d9;border:1px solid rgba(251,146,165,.18);background:rgba(157,42,66,.1);border-radius:10px;padding:11px 13px;margin:0}.aero-auth-notice.success{color:#acedd6;border-color:rgba(110,231,183,.2);background:rgba(16,104,74,.1)}
.aero-auth-strength{margin-top:-6px;font-size:10px;line-height:1.4;color:#b5c6d7}.aero-auth-strength-bars{display:flex;gap:5px;margin-bottom:7px}.aero-auth-strength-bars span{height:3px;flex:1;border-radius:10px;background:rgba(202,223,242,.16)}.aero-auth-strength-bars .filled{background:#86cedd}.aero-auth button:focus-visible,.aero-auth a:focus-visible,.aero-auth input[type=checkbox]:focus-visible{outline:2px solid #a5e5f2;outline-offset:4px}
@media(max-width:520px){.aero-auth{padding:20px 14px}.aero-auth-card{padding:27px 23px;border-radius:20px}.aero-auth-brand{margin-bottom:28px}.aero-auth-heading h2{font-size:25px}.aero-auth-options{gap:8px}.aero-auth-heading{margin-bottom:24px}}
@media(prefers-reduced-motion:reduce){.aero-auth *{transition:none!important;animation:none!important}}
`;

function Authentication({ client, view, setView, onAuthenticated, configError, onClearError }) {
  const [email, setEmail] = React.useState('');
  const [name, setName] = React.useState('');
  const [password, setPassword] = React.useState('');
  const [confirm, setConfirm] = React.useState('');
  const [show, setShow] = React.useState(false);
  const [remember, setRemember] = React.useState(true);
  const [terms, setTerms] = React.useState(false);
  const [busy, setBusy] = React.useState(false);
  const [message, setMessage] = React.useState('');
  const [error, setError] = React.useState('');

  const minLen = minPasswordLength;
  const isSupabase = client?.__mode === 'supabase';
  const strength = [
    password.length >= minLen,
    password.length >= 10 || (/[a-z]/.test(password) && /[A-Z]/.test(password)),
    /\d/.test(password),
    /[^A-Za-z0-9]/.test(password),
  ].filter(Boolean).length;
  const redirect = location.origin + '/operations.html';

  async function submit(e) {
    e.preventDefault();
    setError('');
    setMessage('');
    onClearError?.();

    if (!client) return setError(AUTH_UNAVAILABLE);

    const trimmedEmail = email.trim().toLowerCase();
    const trimmedName = name.trim();

    if (view !== 'recovery' && (!trimmedEmail || !EMAIL_FORMAT_RE.test(trimmedEmail))) {
      return setError('Please enter a valid email address.');
    }
    if (view === 'register' && !trimmedName) {
      return setError('Enter your full name to continue.');
    }
    if (view === 'login' && !password) {
      return setError('Please enter your password.');
    }
    if ((view === 'register' || view === 'recovery') && password.length < minLen) {
      return setError(`Use at least ${minLen} characters for your password.`);
    }
    if ((view === 'register' || view === 'recovery') && password !== confirm) {
      return setError('Your passwords don’t match. Please try again.');
    }
    if (view === 'register' && !terms) {
      return setError('Please accept the Terms and Conditions to continue.');
    }

    setBusy(true);
    try {
      let result;
      if (view === 'login') {
        localStorage.setItem('aero-remember', String(remember));
        result = await client.auth.signInWithPassword({ email: trimmedEmail, password });
      }
      if (view === 'register') {
        localStorage.setItem('aero-remember', 'true');
        result = await client.auth.signUp({
          email: trimmedEmail,
          password,
          options: { data: { full_name: trimmedName }, emailRedirectTo: redirect },
        });
      }
      if (view === 'forgot') {
        result = await client.auth.resetPasswordForEmail(trimmedEmail, { redirectTo: redirect });
      }
      if (view === 'recovery') {
        result = await client.auth.updateUser({ password });
      }
      if (result.error) throw result.error;

      if (view === 'forgot') {
        setMessage(
          result.data?.message ||
          'If an account exists for that email, a reset link has been sent.'
        );
      } else if (view === 'register' && !result.data.session) {
        setMessage('Check your email for a verification link before signing in.');
      } else if (view === 'recovery') {
        setMessage('Password updated.');
        onAuthenticated(result.data.user);
      } else if (result.data.session) {
        onAuthenticated(result.data.user);
      }
    } catch (err) {
      setError(friendlyAuthError(err));
    } finally {
      setBusy(false);
    }
  }

  async function google() {
    if (!client) return setError(AUTH_UNAVAILABLE);
    setBusy(true);
    setError('');
    onClearError?.();
    try {
      localStorage.setItem('aero-remember', String(remember));
      const { error: oauthErr } = await client.auth.signInWithOAuth({ provider: 'google', options: { redirectTo: redirect } });
      if (oauthErr) throw oauthErr;
    } catch (err) {
      setError(friendlyAuthError(err));
      setBusy(false);
    }
  }

  function changeView(next) {
    setView(next);
    setPassword('');
    setConfirm('');
    setShow(false);
    setError('');
    setMessage('');
    onClearError?.();
  }

  const titles = {
    login: 'Welcome back',
    register: 'Create your account',
    forgot: 'Forgot your password?',
    recovery: 'Set a new password',
  };
  const subtitles = {
    login: 'Sign in to your Aero Nexus workspace.',
    register: 'Your journey with Aero Nexus starts here.',
    forgot: 'We’ll help you regain access to your account.',
    recovery: 'Choose a strong password to keep your account safe.',
  };

  return (
    <div className="aero-auth">
      <style>{authStyles}</style>
      <PhotorealisticBackdrop sectionKey="auth" weatherMode="clear" animationsEnabled={true} />
      <div className="aero-auth-card animate-enter">
        <div className="aero-auth-brand">
          <a href="/" aria-label="Aero Nexus home"><AeroNexusLogo /></a>
          <a href="/" className="aero-auth-link">← Home</a>
        </div>
        <div className="aero-auth-heading">
          <span className="aero-auth-eyebrow">YOUR CONNECTED SKY</span>
          <h2>{titles[view]}</h2>
          <p>{subtitles[view]}</p>
        </div>
        <form onSubmit={submit} className="aero-auth-form" aria-busy={busy} noValidate>
          {view === 'register' && (
            <label className="aero-auth-field">
              Full Name
              <input
                className="aero-auth-input"
                placeholder="Your full name"
                autoComplete="name"
                maxLength={120}
                required
                value={name}
                onChange={e => setName(e.target.value)}
              />
            </label>
          )}
          {view !== 'recovery' && (
            <label className="aero-auth-field">
              Email Address
              <input
                className="aero-auth-input"
                type="email"
                placeholder="you@example.com"
                autoComplete="email"
                required
                value={email}
                onChange={e => setEmail(e.target.value)}
              />
            </label>
          )}
          {view !== 'forgot' && (
            <label className="aero-auth-field" htmlFor="auth-password">
              Password
              <div className="aero-auth-password">
                <input
                  id="auth-password"
                  className="aero-auth-input"
                  type={show ? 'text' : 'password'}
                  placeholder={view === 'login' ? 'Enter your password' : `At least ${minLen} characters`}
                  autoComplete={view === 'login' ? 'current-password' : 'new-password'}
                  minLength={view === 'login' ? undefined : minLen}
                  required
                  value={password}
                  onChange={e => setPassword(e.target.value)}
                />
                <button
                  type="button"
                  className="aero-auth-eye"
                  aria-label={show ? 'Hide password' : 'Show password'}
                  aria-pressed={show}
                  onClick={() => setShow(!show)}
                >
                  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" aria-hidden="true">
                    <path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12Z" />
                    <circle cx="12" cy="12" r="3" />
                    {show && <path d="m3 3 18 18" />}
                  </svg>
                </button>
              </div>
            </label>
          )}
          {(view === 'register' || view === 'recovery') && (
            <>
              <div className="aero-auth-strength">
                <div className="aero-auth-strength-bars" aria-hidden="true">
                  {[1, 2, 3, 4].map(n => <span key={n} className={password && strength >= n ? 'filled' : ''} />)}
                </div>
                <span>Password strength: {password ? ['Very weak', 'Weak', 'Fair', 'Good', 'Strong'][strength] : `Use ${minLen} or more characters`}</span>
              </div>
              <label className="aero-auth-field">
                Confirm Password
                <input
                  className="aero-auth-input"
                  type={show ? 'text' : 'password'}
                  placeholder="Re-enter your password"
                  autoComplete="new-password"
                  minLength={minLen}
                  required
                  value={confirm}
                  onChange={e => setConfirm(e.target.value)}
                />
              </label>
            </>
          )}
          {view === 'register' && (
            <label className="aero-auth-check">
              <input type="checkbox" required checked={terms} onChange={e => setTerms(e.target.checked)} />
              <span>I agree to the Terms and Conditions.</span>
            </label>
          )}
          {view === 'login' && (
            <div className="aero-auth-options">
              <label className="aero-auth-check">
                <input type="checkbox" checked={remember} onChange={e => setRemember(e.target.checked)} />
                Remember me
              </label>
              <button type="button" className="aero-auth-link" onClick={() => changeView('forgot')}>Forgot password?</button>
            </div>
          )}
          {(error || configError) && (
            <p role="alert" className="aero-auth-notice">
              {error || (configError.includes('unavailable') ? configError : AUTH_UNAVAILABLE)}
            </p>
          )}
          {message && <p role="status" className="aero-auth-notice success">{message}</p>}
          <button disabled={busy || !client} className="aero-auth-primary">
            {busy ? 'Please wait…' : view === 'login' ? 'Sign In' : view === 'register' ? 'Create Account' : view === 'forgot' ? 'Send Reset Request' : 'Update Password'}
            <span aria-hidden="true">→</span>
          </button>
          {view === 'login' && isSupabase && (
            <>
              <div className="aero-auth-divider"><span>or continue with</span></div>
              <button type="button" disabled={busy || !client} onClick={google} className="aero-auth-google">
                <svg viewBox="0 0 24 24" width="18" height="18" aria-hidden="true">
                  <path fill="currentColor" d="M21.6 12.2c0-.7-.1-1.4-.2-2.1H12v4h5.4c-.3 1.3-1 2.4-2.1 3.1v2.6h3.4c2-1.8 2.9-4.4 2.9-7.6ZM12 22c2.7 0 5-1 6.7-2.5l-3.4-2.6c-.9.6-2 1-3.3 1-2.6 0-4.8-1.8-5.6-4.1H2.9v2.7C4.6 19.8 8 22 12 22ZM6.4 13.8a6 6 0 0 1 0-3.6V7.5H2.9a10 10 0 0 0 0 9l3.5-2.7ZM12 6.1c1.4 0 2.7.5 3.7 1.5l3-3A9.6 9.6 0 0 0 12 2a10 10 0 0 0-9.1 5.5l3.5 2.7C7.2 7.9 9.4 6.1 12 6.1Z" />
                </svg>
                Continue with Google
              </button>
            </>
          )}
          {view !== 'recovery' && (
            <div className="aero-auth-footer">
              {view === 'login' && <span>New to Aero Nexus? </span>}
              <button type="button" className="aero-auth-link" onClick={() => changeView(view === 'login' ? 'register' : 'login')}>
                {view === 'login' ? 'Create account' : '← Back to Login'}
              </button>
            </div>
          )}
        </form>
      </div>
    </div>
  );
}

function ProfilePage({ client, user, onChanged, onLogout }) {
  const [name, setName] = React.useState(user.name || '');
  const [avatar, setAvatar] = React.useState(user.avatar || '');
  const [currentPassword, setCurrentPassword] = React.useState('');
  const [password, setPassword] = React.useState('');
  const [confirmPassword, setConfirmPassword] = React.useState('');
  const [busy, setBusy] = React.useState(false);
  const [notice, setNotice] = React.useState({ text: '', error: false });

  const minLen = minPasswordLength;
  const isLocal = client?.__mode === 'local';
  const initial = ((name || user.name || user.email || '?').trim().slice(0, 1) || '?').toUpperCase();

  async function save(e) {
    e.preventDefault();
    setBusy(true);
    setNotice({ text: '', error: false });
    try {
      if (!name.trim()) throw new Error('Name is required.');
      if (avatar && !/^https:\/\//i.test(avatar.trim())) throw new Error('Avatar URL must use HTTPS.');
      const { error } = await client.from('profiles').update({ full_name: name.trim(), avatar_url: avatar.trim() || null }).eq('id', user.id);
      if (error) throw error;
      onChanged({ ...user, name: name.trim(), avatar: avatar.trim() });
      setNotice({ text: 'Profile saved.', error: false });
    } catch (err) {
      setNotice({ text: err.message || 'Could not save profile.', error: true });
    } finally {
      setBusy(false);
    }
  }

  async function changePassword(e) {
    e.preventDefault();
    setBusy(true);
    setNotice({ text: '', error: false });
    try {
      if (isLocal && !currentPassword) throw new Error('Please enter your current password.');
      if (password.length < minLen) throw new Error(`Password must contain at least ${minLen} characters.`);
      if (password !== confirmPassword) throw new Error('New passwords do not match.');
      const payload = isLocal ? { password, current_password: currentPassword } : { password };
      const { error } = await client.auth.updateUser(payload);
      if (error) throw error;
      setCurrentPassword('');
      setPassword('');
      setConfirmPassword('');
      setNotice({ text: 'Password updated.', error: false });
    } catch (err) {
      setNotice({ text: err.message || 'Could not update password.', error: true });
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="max-w-xl space-y-4">
      <h2 className="text-xl font-bold">Account Settings</h2>
      <form onSubmit={save} className="glass-panel rounded-2xl p-5 space-y-3">
        <div className="flex items-center gap-3">
          {avatar ? (
            <img src={avatar} alt="Profile avatar" className="w-12 h-12 rounded-full object-cover" />
          ) : (
            <div className="w-12 h-12 rounded-full bg-sky-600 text-white flex items-center justify-center font-bold">{initial}</div>
          )}
          <div>
            <b>{user.name || user.email}</b>
            <div className="text-xs text-slate-400">{user.email}</div>
          </div>
        </div>
        <label className="block text-xs">
          Full name
          <input className={authInput + ' mt-1'} value={name} maxLength={120} onChange={e => setName(e.target.value)} required />
        </label>
        <label className="block text-xs">
          Avatar image URL
          <input className={authInput + ' mt-1'} type="url" value={avatar} onChange={e => setAvatar(e.target.value)} placeholder="https://" />
        </label>
        <button disabled={busy} className="btn-smooth px-4 py-2 rounded-xl bg-sky-600 text-white text-sm font-semibold disabled:opacity-50">Save Profile</button>
      </form>

      <form onSubmit={changePassword} className="glass-panel rounded-2xl p-5 space-y-3">
        <h3 className="font-bold">Change Password</h3>
        {isLocal && (
          <input
            className={authInput}
            type="password"
            autoComplete="current-password"
            placeholder="Current password"
            required
            value={currentPassword}
            onChange={e => setCurrentPassword(e.target.value)}
          />
        )}
        <input
          className={authInput}
          type="password"
          autoComplete="new-password"
          placeholder={`New password (${minLen}+ characters)`}
          minLength={minLen}
          required
          value={password}
          onChange={e => setPassword(e.target.value)}
        />
        <input
          className={authInput}
          type="password"
          autoComplete="new-password"
          placeholder="Confirm new password"
          minLength={minLen}
          required
          value={confirmPassword}
          onChange={e => setConfirmPassword(e.target.value)}
        />
        <button disabled={busy} className="btn-smooth px-4 py-2 rounded-xl bg-sky-600 text-white text-sm font-semibold disabled:opacity-50">Update Password</button>
      </form>

      {notice.text && (
        <p role="status" className={`text-sm font-medium ${notice.error ? 'text-rose-400' : 'text-emerald-400'}`}>
          {notice.text}
        </p>
      )}
      <button onClick={onLogout} className="btn-smooth px-4 py-2 rounded-xl bg-rose-600 text-white text-sm font-semibold">Logout</button>
    </div>
  );
}
