# finereli login

The shared Google sign-in for all finereli apps (login.finereli.com). See
README.md for the flow. Keep it small: it answers "who is this", nothing else.
No per-app registration, no consent screens, no user database.

- `src/` is the Worker. `client/` is a copy of the pwa kit's `login/` item
  (finereli/claude-skills, `pwa/kit/login/`), kept here for the tests. The kit
  is the source: change a client file there, `kit.py bump login`, then copy it
  here and into the apps (`kit.py status <app>`; 100 Shots is the first).
- Deploy (`npm run deploy`) once `npm test` and `npm run check` pass.
