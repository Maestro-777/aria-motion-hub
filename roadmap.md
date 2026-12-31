# Roadmap

Decisions: keep current design; Android APK = the existing Expo app (not a website shell); EXE = shell of the published site.

- [x] Import the project from github.com/Maestro-777/obsidian-motion-ui (web, Expo app, Electron shell, release workflow)
- [x] Review release.yml, Electron shell and the in-app update card; EXE site address can now come from the repository variable ARIA_SITE_URL
- [ ] Connect the Aria Supabase project to THIS project (Settings → General → External Supabase) — waits on the user; blocks the items below. Never enable Lovable Cloud here.
- [ ] Telegram-only sign-in via /dashboard link (24h token), "link expired" screen (web + mobile app)
- [ ] Real data on all screens, honest empty states, remove the sample data in src/lib/store.ts and expo/lib/store.ts
- [ ] Full manual actions (create/edit/archive/delete, confirm/reject pending), backend rules, audit_events with source
- [ ] Connect GitHub for this project (creates a new repository), run the Release workflow — waits on the user
- [ ] Publish the site, then set its address for the EXE (ARIA_SITE_URL or electron/package.json ariaSiteUrl)
- [ ] Change only the /dashboard link address in aria-telegram — waits on the Supabase connection and the published address
