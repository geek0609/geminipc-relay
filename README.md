# geminipc-relay

This service handles Google sign-in and provisions Cloudflare tunnels for [geminipc](https://github.com/geek0609/geminipc). If you just want to connect your computer to Gemini, install the CLI. You do not need to run a relay. If you want to, see [Run your own relay](#run-your-own-relay).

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
| ALLOWED_EMAILS | Optional. Comma-separated email addresses of the only Google accounts that can sign in. Empty allows every Google account. See [who can sign in](#who-can-sign-in). |
| OPERATOR_NAME, CONTACT_EMAIL | Who runs this relay and a monitored address for privacy requests and abuse reports. `/privacy` and `/terms` return 404 until both are set. |

The defaults allow three computers per user and 190 active DNS records in total. Idle tunnels are reclaimed after 3 days, and a computer that returns gets the same address again. Override these values with MAX_MACHINES_PER_USER, MAX_ACTIVE_DNS_RECORDS and IDLE_REAP_DAYS.

## Run your own relay

You need a Linux server that stays on, with Docker, Git and OpenSSL, and a domain that uses Cloudflare. The free plan is enough. The examples use `example.org`. A domain that you use for nothing else is safest, because the relay's token can change all of its DNS records.

### 1. Google

In the [Google Cloud console](https://console.cloud.google.com/auth/overview), create a project and set up its Google Auth Platform.

1. Under Audience, choose External, then publish the app. The relay asks only for `openid` and `email`, so Google [doesn't require app verification](https://support.google.com/cloud/answer/13463073).
2. Under Clients, [create a client](https://support.google.com/cloud/answer/15549257) of type Web application. Add exactly this authorized redirect URI: `https://api.example.org/auth/google/callback`
3. Copy the client ID and secret. Google shows the full secret only once.

### 2. Cloudflare

[Copy the account ID and zone ID](https://developers.cloudflare.com/fundamentals/account/find-account-and-zone-ids/) of your domain. Then [create an API token](https://developers.cloudflare.com/fundamentals/api/get-started/create-token/) for only this account and domain, with these permissions:

- Account, Cloudflare Tunnel, Edit
- Zone, DNS, Edit

### 3. Settings

On the server:

    git clone https://github.com/geek0609/geminipc-relay
    cd geminipc-relay
    sudo install -d -m 700 -o 1000 /srv/geminipc-relay
    (umask 077; touch relay.env)

The container runs as user 1000, so that user must be able to write to the folder. Run `openssl rand -hex 32` twice to make the two secrets, then fill in `relay.env`. Don't put quotes around the values.

    BASE_DOMAIN=example.org
    API_BASE_URL=https://api.example.org
    GOOGLE_CLIENT_ID=...
    GOOGLE_CLIENT_SECRET=...
    CF_ACCOUNT_ID=...
    CF_ZONE_ID=...
    CF_API_TOKEN=...
    SERVER_SALT=first random secret
    COOKIE_SECRET=second random secret
    ALLOWED_EMAILS=you@gmail.com,friend@gmail.com

`BASE_DOMAIN` must be the domain itself, not a subdomain such as `relay.example.org`. Cloudflare's free certificate [doesn't cover deeper names](https://developers.cloudflare.com/ssl/edge-certificates/universal-ssl/limitations/) such as `pc-123.relay.example.org`.

Never change `SERVER_SALT` later. That would give every computer a new address and disconnect Gemini.

### 4. Privacy policy and terms

Read `site.html` and change what isn't true for your server, above all the hosting, the backups and how long you keep them. The pages are part of the program, so do this before you build it. Then add `OPERATOR_NAME` and `CONTACT_EMAIL` to `relay.env` to publish them.

### 5. Build and start

    docker run --rm -v "$PWD":/src -w /src -e CGO_ENABLED=0 golang:1.26 go build -buildvcs=false -o geminipc-relay .
    docker build -t geminipc-relay .
    docker run -d --name geminipc-relay --restart unless-stopped \
      --env-file relay.env -v /srv/geminipc-relay:/data \
      -p 127.0.0.1:8080:8080 geminipc-relay
    curl http://127.0.0.1:8080/healthz

The last command prints `{"status":"ok"}`. If it doesn't, run `docker logs geminipc-relay`.

After you change `relay.env`, run `docker rm -f geminipc-relay`, then the second `docker run` again. To update, run `git pull --autostash`, which keeps your changes to `site.html`, then `docker rm -f geminipc-relay` and all the commands above.

### 6. Make it reachable through Cloudflare only

[Create a tunnel](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/get-started/create-remote-tunnel/) in the Cloudflare dashboard under Networking, Tunnels, and run the install command it shows on the server. In the tunnel's Routes tab, add a published application with the subdomain `api`, your domain and the service URL `http://localhost:8080`. Then open `https://api.example.org/healthz`.

Don't open port 8080 to the internet, and keep `127.0.0.1` in the command above. The relay limits sign-in attempts by the visitor address in the `CF-Connecting-IP` header. Anyone who reaches it without Cloudflare can fake that header.

### 7. Connect a computer

geminipc uses the relay in `GEMINIPC_API_URL`. Keep the variable set, because geminipc reads it each time it starts.

On Windows, run this, then open a new terminal and run `geminipc login`:

    setx GEMINIPC_API_URL https://api.example.org

On macOS and Linux, add this line to your shell's startup file, such as `~/.zshrc` or `~/.bashrc`, then open a new terminal and run `geminipc login`:

    export GEMINIPC_API_URL=https://api.example.org

A computer that used another relay gets a new address, so add it to Gemini again.

### Who can sign in

With `ALLOWED_EMAILS`, only the listed Google accounts can sign in. Capital letters and spaces around an address don't matter. The relay doesn't start if an entry isn't an address. It has no wildcards, so list each person. Prefer Gmail and Google Workspace addresses. For others, Google [can't be sure](https://developers.google.com/identity/gsi/web/guides/verify-google-id-token) that the address still belongs to the same person.

A refused person sees the reason in the browser, and their geminipc stops waiting. It only hears that the sign-in was denied, as after Cancel.

The list only applies to new sign-ins. Removing an address doesn't disconnect that person's computers. To do that, ban the account too:

    docker exec geminipc-relay geminipc-relay admin ban friend@gmail.com

### Backups

Back up `relay.env` and the whole `/srv/geminipc-relay` folder, and store the copy encrypted. Stop the relay while you copy, because recent changes may still be in a second file next to the database. Connected computers keep working meanwhile.

    docker stop geminipc-relay
    (umask 077; sudo tar -czf ~/relay-backup.tar.gz relay.env -C /srv geminipc-relay)
    docker start geminipc-relay

Without `SERVER_SALT`, a restored relay gives every computer a new address.

## Operations

Use GET /healthz for a health check. It also reads from the database. If that fails, the answer says `"database":"failing"`, and after 3 minutes its status is 503, so a short problem doesn't restart the relay. The log has a line when the database stops working and when it works again.

`/` describes the service, and `/privacy` and `/terms` hold its policy and terms. They describe what this code does, so change them together, and read them before you publish your own relay. The part about backups describes our server, so adapt it to yours.

Users can delete their account with `geminipc delete-account`, which calls `POST /v1/account/delete`. `admin delete-user` does the same. If the account is banned, only a keyed hash of its Google account ID is kept, and `admin unban` accepts that ID. The relay retries unfinished cleanups every 15 minutes and deletes accounts after 12 months without use, except banned ones and those with a custom limit.

Run administration commands on the server with access to the same database and configuration.

    geminipc-relay admin list
    geminipc-relay admin ban user@example.org
    geminipc-relay admin unban user@example.org
    geminipc-relay admin delete-user user@example.org
    geminipc-relay admin set-limit user@example.org 5
    geminipc-relay admin reap

`admin list` ends with the number of DNS records in use. At the limit, the log says `full:` for each computer that is refused.
