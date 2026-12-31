# Janus Server + UI — portable bundle

No package manager required. The bundle contains the server binary, the built
dashboard (`ui/`), and the policy profiles.

```bash
tar xzf janus-server-ui-*.tar.gz     # or: unzip janus-server-ui-*.zip
cd janus-server-ui-*/
$EDITOR janus.env                    # set JANUS_COMMAND_SIGNING_KEY + JANUS_DATABASE_URL
./run.sh                             # server + dashboard on http://127.0.0.1:8080/
```

## Prerequisites

- A reachable **PostgreSQL** instance (`JANUS_DATABASE_URL`). The server runs
  its schema migrations automatically on startup.
- `JANUS_COMMAND_SIGNING_KEY` (32-byte hex — `openssl rand -hex 32`).

## Serving the dashboard

By default `janus.env` sets `JANUS_UI_DIR="ui"` (the launcher also defaults to
`ui` when the variable is unset and `./ui` exists). The server serves
`index.html` and hashed assets for non-API GET requests with SPA history
fallback, on the same origin as the API and `/api/ws`. The dashboard is public
like any frontend; API endpoints still require authentication.

Set dashboard logins in `janus.env` (`JANUS_ADMIN_PASSWORD=...` or a bcrypt
`JANUS_ADMIN_PASSWORD_HASH=...`; no default credentials) and open
`http://127.0.0.1:8080/`.

### Separate UI hosting (optional)

Set `JANUS_UI_DIR=""` in `janus.env` to serve API/gRPC only. Host `ui/` with
any SPA-capable static file server or reverse proxy (falling back to
`index.html`), for example:

```bash
npx --yes serve -s ui -l 5173
# nginx: location / { try_files $uri /index.html; }
# Arremon: static root + try_files /index.html, proxy /api to Janus
```

Then set `JANUS_CORS_ORIGIN` in `janus.env` to that origin and restart the
server so the browser can call the API (not needed when the reverse proxy
serves the UI and API on one origin).

## Production note

To keep upgrades simple, point the signing key at a location **outside** this
bundle folder before going live — set `JANUS_COMMAND_SIGNING_KEY_FILE` (a file
holding the key) in `janus.env`. Then upgrading is just "unpack the new bundle
and run"; your key is never touched.
