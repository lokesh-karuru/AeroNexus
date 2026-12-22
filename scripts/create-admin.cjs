require('dotenv').config({ quiet: true });
const { createLocalAuthStore, MIN_PASSWORD_LENGTH } = require('../auth/local-store.cjs');

const args = process.argv.slice(2);
const store = createLocalAuthStore();

try {
  if (args[0] === 'promote') {
    const email = args[1];
    if (!email) {
      console.error('Usage: node scripts/create-admin.cjs promote <email>');
      process.exit(1);
    }
    const admin = store.createOrPromoteAdmin({ email });
    console.log(`Promoted ${admin.email} (id: ${admin.id}) to admin.`);
  } else {
    const email = args[0] || process.env.ADMIN_EMAIL;
    const password = args[1] || process.env.ADMIN_PASSWORD;
    const fullName = args[2] || process.env.ADMIN_NAME || 'System Administrator';
    if (!email || !password) {
      console.error(
        `Usage:\n` +
        `  node scripts/create-admin.cjs <email> <password (min ${MIN_PASSWORD_LENGTH} chars)> [full name]\n` +
        `  node scripts/create-admin.cjs promote <existing-user-email>\n` +
        `Or set ADMIN_EMAIL and ADMIN_PASSWORD in .env.`
      );
      process.exit(1);
    }
    const admin = store.createOrPromoteAdmin({ email, password, fullName, updatePassword: true });
    console.log(`Admin account ready: ${admin.email} (id: ${admin.id})`);
  }
} catch (err) {
  console.error('Failed:', err.message);
  process.exit(1);
} finally {
  store.close();
}
