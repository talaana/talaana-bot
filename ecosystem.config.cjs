module.exports = {
  apps: [{
    name: 'talana-bot',
    script: 'dist-server/openmausbot.js',
    args: 'serve',
    // The Phase-2 tree runs beside the live one and only this line moves, so rollback is the previous file plus a
    // restart (`pm2 delete` + `pm2 start <abs path>` — `pm2 restart <config>` refreshes env but never cwd). The data
    // dir and logs stay on the old path: the customer's state does not move.
    //
    // DO NOT START THIS FILE ALONE. From this commit on, every session Talana mints carries its synthetic address, and
    // revalidateEmailSessions() (server/sessions.ts) revokes an emailed session whose address no list admits — about a
    // second after sign-in, so the exchange itself still answers 200. Two seeds must already be in the bot's config:
    // OMB_SIGNIN_EMAILS below (admins; pinning it here is what provisioning's guardAdmins() leans on) and one
    // `@t-<slug>.talana.local` per live store in signIn.members, which only the provisioning route writes, and only for
    // an admin session — which needs a Talana account holding the `superadmin` role. OMB_SIGNIN_MEMBER_EMAILS stays
    // unset on purpose: a pinned members list masks every later PUT /api/config, so a store admitted next week would
    // silently never be on it. Measured 2026-11-10: the flip without those seeds left the panel's own login dead.
    cwd: '/home/talana/www/bot-19b',
    node_args: '--max-old-space-size=512',
    env: {
      NODE_ENV: 'production',
      OMB_PORT: '8799',
      OMB_BIND_ADDRESS: '127.0.0.1',
      OMB_PUBLIC_URL: 'https://bot.talaana.ir',
      OMB_SERVER_NAME: 'Talana Bot',
      TALANA_API_URL: 'https://api.talaana.ir',
      // Security: without this a credential-less request from 127.0.0.1 is treated as the owner (spec §13).
      // Service trust gates routes, not visibility (host/visibility-host.ts still hands any loopback request the
      // everything-viewer), so the reads it would have answered are closed in SERVICE_ALLOW instead:
      // GET /api/bots, a thread's messages, and an attachment need a session.
      OMB_LOOPBACK_TRUST: 'service',
      // Task 20 Step 1: the platform operators' own sign-in list, pinned so provisioning's guardAdmins() can require it
      // to survive every write. It also opens the emailed-code sign-in route (routes/email-sign-in.ts:31 refuses it
      // while both lists are empty); no SMTP is configured here, so that route can only ever answer an error.
      OMB_SIGNIN_EMAILS: '@ops.talana.local',
      OMB_DATA_DIR: '/home/talana/www/talaana-bot/data',
    },
    instances: 1,
    exec_mode: 'cluster',
    autorestart: true,
    watch: false,
    max_memory_restart: '512M',
    error_file: '/home/talana/www/talaana-bot/logs/error.log',
    out_file: '/home/talana/www/talaana-bot/logs/out.log',
    merge_logs: true,
  }],
};
