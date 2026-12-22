# geminipc-relay

This service handles Google sign-in and provisions Cloudflare tunnels for [geminipc](https://github.com/geek0609/geminipc). If you just want to connect your computer to Gemini, install the CLI. You do not need to run a relay.

The relay assigns each computer a stable hostname and configures its tunnel to forward only the MCP, OAuth, discovery and file-link routes. Gemini sends requests through Cloudflare to the computer. The relay does not handle MCP traffic or receive the Gemini client secret.

## Development

Use Go 1.26. The tests use local substitutes for Google and Cloudflare.

    go test ./...
    go vet ./...
    go build -o geminipc-relay .

The Dockerfile packages a prebuilt Linux binary. Build it for your target architecture before building the image.

## Configuration

Set these environment variables on the server. Keep credentials and the SQLite database outside the repository.

| Variable | Purpose |
| --- | --- |
| BASE_DOMAIN | DNS zone for computer hostnames, such as example.org |
| API_BASE_URL | Public HTTPS address of this service, such as https://api.example.org |
| GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET | Google web application credentials. Register the redirect URI at /auth/google/callback under the API base URL. |
| CF_ACCOUNT_ID, CF_ZONE_ID, CF_API_TOKEN | Cloudflare account and zone identifiers and a token for tunnel and DNS management |
| SERVER_SALT, COOKIE_SECRET | Two independent random secrets. Keep them stable across restarts. |
| DB_PATH | SQLite file on persistent storage. Defaults to /data/relay.db. |
| PORT | HTTP listen port, default 8080 |
| OPERATOR_NAME, CONTACT_EMAIL | Who runs this relay and a monitored address for privacy requests and abuse reports. `/privacy` and `/terms` return 404 until both are set. |

The defaults allow three computers per user and 190 active DNS records in total. Idle tunnels are reclaimed after 3 days, and a computer that returns gets the same address again. Override these values with MAX_MACHINES_PER_USER, MAX_ACTIVE_DNS_RECORDS and IDLE_REAP_DAYS.

## Operations

Use GET /healthz for a health check. `/` describes the service, and `/privacy` and `/terms` hold its policy and terms. They describe what this code does, so change them together, and read them before you publish your own relay. The part about backups describes our server, so adapt it to yours.

Users can delete their account with `geminipc delete-account`, which calls `POST /v1/account/delete`. `admin delete-user` does the same. If the account is banned, only a keyed hash of its Google account ID is kept, and `admin unban` accepts that ID. The relay retries unfinished cleanups every 15 minutes and deletes accounts after 12 months without use, except banned ones and those with a custom limit.

 Run administration commands on the server with access to the same database and configuration.

    geminipc-relay admin list
    geminipc-relay admin ban user@example.org
    geminipc-relay admin unban user@example.org
    geminipc-relay admin delete-user user@example.org
    geminipc-relay admin set-limit user@example.org 5
    geminipc-relay admin reap
