# Working on geminipc-relay

Signs people in with Google and gives each computer a hostname and a Cloudflare tunnel. See [README.md](README.md) for configuration.

- This repository is public. Never commit credentials, database files, server names, cluster manifests or paths on the production server. `/deploy/` is ignored for that reason.
- Run `go vet ./...` and `go test ./...` before you finish. The tests replace Google and Cloudflare, so they never need real credentials.
- The relay must never see MCP traffic or the Gemini client secret. Tunnels only pass the paths in `allowedIngressPathRegex`. Widening it lets a page share an origin with sign-in, so ask first.
- Keep `SERVER_SALT` and the way hostnames are derived unchanged. Changing either gives every user a new address and disconnects Gemini.
- geminipc versions already installed keep calling `/v1/auth/*` and `/v1/tunnels/*`. Only add to those requests and answers.
- Requests that change a computer's tunnel check its `generation`, so an old request cannot overwrite a newer one. Keep that check in new code.
- Pushing does not deploy. Deploy only when the user asks, and check `/healthz` and a real sign-in afterwards.
