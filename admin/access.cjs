const { createClient } = require('@supabase/supabase-js');

function isSupabaseConfigured(env = process.env) {
  const url = env.SUPABASE_URL || '';
  const pub = env.SUPABASE_PUBLISHABLE_KEY || '';
  const srv = env.SUPABASE_SERVICE_ROLE_KEY || '';
  if (!url || !pub || !srv) return false;
  if (url.includes('YOUR_PROJECT') || pub.includes('YOUR_PUBLISHABLE') || srv.includes('YOUR_SERVICE')) return false;
  return true;
}

function createAccess(env = process.env, clientFactory = createClient) {
  const configured = isSupabaseConfigured(env);
  const service = configured
    ? clientFactory(env.SUPABASE_URL, env.SUPABASE_SERVICE_ROLE_KEY, {
        auth: { persistSession: false, autoRefreshToken: false },
      })
    : null;

  async function identify(token, admin = false, mfa = true) {
    if (!service || !token) return null;
    const client = clientFactory(env.SUPABASE_URL, env.SUPABASE_PUBLISHABLE_KEY, {
      auth: { persistSession: false, autoRefreshToken: false },
      global: { headers: { Authorization: `Bearer ${token}` } },
    });
    const { data, error } = await client.auth.getUser(token);
    if (error || !data.user) return null;
    const { data: account, error: accountError } = await service
      .from('account_access')
      .select('role,suspended')
      .eq('user_id', data.user.id)
      .single();
    if (accountError || !account || account.suspended || (admin && account.role !== 'admin')) return null;
    if (admin && mfa) {
      const { data: aal, error: aalError } = await client.auth.mfa.getAuthenticatorAssuranceLevel(token);
      if (aalError || aal?.currentLevel !== 'aal2' || aal?.nextLevel !== 'aal2') return null;
    }
    return { user: data.user, account, client };
  }

  return { service, identify, configured };
}

module.exports = { createAccess, isSupabaseConfigured };
