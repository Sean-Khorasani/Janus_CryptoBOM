# Janus Server and UI

This portable bundle contains the Linux server, production UI, policies, and
release manifest. Configure PostgreSQL and required Janus environment variables,
then run `bin/janus-server` from this directory so it can find `policies/`.
Set `JANUS_UI_DIR` to the absolute path of this bundle's `ui/` directory (for
example `/opt/janus/ui`) to serve the dashboard directly from the server with
SPA history fallback; leave it unset to serve the API/gRPC only and host `ui/`
with a separate static server or reverse proxy such as Arremon/nginx.

Never store database credentials, signing keys, or TLS private keys in the
bundle.
