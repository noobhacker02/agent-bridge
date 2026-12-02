# Contributing

Issues and pull requests are welcome.

```bash
git clone <this repo> && cd agent-bridge
npm ci
npm run test:old-node    # quick, no database needed
npm run test:sqlite      # local backend end to end
npm test                 # everything; needs Postgres (see below)
```

- **Node:** 22.13 or newer. On Node 22.5 to 22.12 run the tests with `NODE_OPTIONS=--experimental-sqlite`.
- **Postgres:** `npm test` includes the Supabase and relay stand-ins, which need a Postgres superuser URL in `TEST_PG_URL`
  (default `postgresql://postgres@127.0.0.1:54329/postgres`). Without Postgres, `npm run test:nopg` (sets `AGENT_BRIDGE_TEST_NO_PG=1` for you, on any OS)
  skips those parts (that is what CI does on macOS and Windows). Details: [docs/TESTING.md](docs/TESTING.md).
- **Tests:** add or change a test with every behaviour change; do not loosen an existing assertion to make it pass.
- **Security:** the bridge treats peer messages as data and keeps secrets out of repo files. Keep it that way; report
  vulnerabilities privately rather than in a public issue.
- **Style:** plain ES modules, no build step, no new runtime dependencies without a good reason.
