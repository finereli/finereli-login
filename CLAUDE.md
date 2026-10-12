# finereli login

The shared Google sign-in for all finereli apps (login.finereli.com). See
README.md for the flow. Keep it small: it answers "who is this", nothing else.
No per-app registration, no consent screens, no user database.

- `src/` is the Worker. `client/` holds the two files apps vendor (they carry a
  `finereli-login:` header in the app; bump the version there when you change
  them here, and update the apps that use them: finereli/100habits).
- Deploy (`npm run deploy`) once `npm test` and `npm run check` pass.
