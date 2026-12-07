# Configuration

The service reads its settings from environment variables with the prefix `IDENTITY_`. A double underscore `__` separates the levels of a nested name. A variable with a `_FILE` form reads its value from a file.

## Names in the Compose install

The binary reads only the names of this page. The Compose install of [`constellation-deploy`](https://github.com/techorionai/constellation-deploy/blob/v0.21.2/docs/configuration.md#names) uses other names in the `.env` file. The file `compose.yaml` maps them to the names of this page. The link gives the full table. These are the names that this service has:

| Name in `.env` | Name that the service reads |
| -------------- | --------------------------- |
| `IDENTITY_GOOGLE_CLIENT_ID` | `IDENTITY_IDP__GOOGLE__CLIENT_ID` |
| `IDENTITY_GOOGLE_ALLOWED_DOMAINS` | `IDENTITY_IDP__GOOGLE__ALLOWED_DOMAINS` |
| `IDENTITY_MICROSOFT_CLIENT_ID` | `IDENTITY_IDP__MICROSOFT__CLIENT_ID` |
| `IDENTITY_MICROSOFT_TENANT` | `IDENTITY_IDP__MICROSOFT__TENANT` |
| `IDENTITY_VALKEY_PASSWORD` | `IDENTITY_VALKEY__PASSWORD` |
| `IDENTITY_CLIENTS_PATH` | Not mapped. It is the path of the clients file on the host, for the bind mount. |

`IDENTITY_CLIENTS_PATH` and `IDENTITY_CLIENTS_FILE` are two different variables. `IDENTITY_CLIENTS_PATH` is the host path in the `.env` file. `IDENTITY_CLIENTS_FILE` is the path in the container. In the Compose install, its value is `/etc/identity/clients.yaml`.

## Variables

| Variable | Default | Rule | Use |
| -------- | ------- | ---- | --- |
| `IDENTITY_ISSUER` | required | Absolute URL with no query and no fragment. `https` is required. `http` is accepted only when the host is `localhost`, `127.0.0.1`, or `[::1]`. | Public base URL, for example `https://id.example.com`. It is the `iss` claim of all tokens. |
| `IDENTITY_LOG_LEVEL` | `INFO` | `DEBUG`, `INFO`, `WARN`, or `ERROR` | Log level. |
| `IDENTITY_HTTP__ADDR` | `:8080` | | Public listener. |
| `IDENTITY_HTTP__TRUSTED_PROXIES` | empty | Comma-separated CIDR ranges | Proxies whose `X-Forwarded-For` value the `clientinfo` middleware uses for the client IP. The rate limits and the audit entries use the same address. Each proxy must append the peer address to `X-Forwarded-For`. See [security.md](security.md). |
| `IDENTITY_ADMIN__ADDR` | `:9090` | | Listener for `/livez` and `/readyz`. Do not publish it at the edge. |
| `IDENTITY_ADMIN__CHECK_TIMEOUT` | `2s` | | Time limit of the readiness checks. |
| `IDENTITY_ADMIN__DRAIN_DELAY` | `5s` | | Time that `/readyz` is 503 before the public server stops. |
| `IDENTITY_DATABASE__URL`, `IDENTITY_DATABASE__NAME` | required | platform-go `clients/postgres` rules | PostgreSQL. Also `IDENTITY_DATABASE__URL_FILE`. |
| `IDENTITY_VALKEY__ADDRESS`, `IDENTITY_VALKEY__KEY_PREFIX` | required | [`constellation-platform-go`](https://github.com/techorionai/constellation-platform-go/tree/v0.18.0) `clients/valkey` rules | Valkey. Use the key prefix `identity`. The service keeps the login failure counters, the auth requests, the authorization codes, and the used-code markers in Valkey. The `jti` values of client assertions are in PostgreSQL. API tokens are in PostgreSQL only. The service checks Valkey in `/readyz`. The Valkey user of the service needs the audit producer selectors of `platform-go` (`AuditProducerSelectors("identity")`): `(~audit.stream:identity +xadd +xtrim)`, and the write selector of the event stream: `(~events.stream:identity +xadd +xtrim)` (the selector of `ACLSelectors("identity")`, the only event stream selector since platform-go v0.17.0). The service writes the revoke events of API tokens to `events.stream:identity`. The provisioner registers `identity` in the trusted set `audit.apps` (`SADD audit.apps identity` as admin). `Publish` sends no index command. The old selector `(~audit.streams +sadd)` can stay until all producers use `platform-go` v0.9.0. See the section "Upgrade from v0.8.0 to v0.9.0" in the [`docs/usage.md` file of `constellation-platform-go`](https://github.com/techorionai/constellation-platform-go/blob/v0.18.0/docs/usage.md). Without the stream selector, the audit relay cannot publish and the audit outbox grows. The service user must not have the reader selectors. |
| `IDENTITY_VALKEY__USERNAME`, `IDENTITY_VALKEY__PASSWORD` | empty | | User name and password of the Valkey user. They come from the Valkey client of [`constellation-platform-go`](https://github.com/techorionai/constellation-platform-go/tree/v0.18.0). The Compose install sets both. |
| `IDENTITY_SECRETS__MASTER_KEY` or `IDENTITY_SECRETS__MASTER_KEY_FILE` | required | 32 bytes, base64 | Master key for the envelope encryption of the signing keys. |
| `IDENTITY_SECRETS__MASTER_KEY_ID` | required | `^[a-z0-9-]{1,32}$` | ID of the master key. |
| `IDENTITY_SECRETS__PREVIOUS_KEYS` | empty | `<id>:<base64>` items, separated by commas | Old master keys, for master key rotation. |
| `IDENTITY_KEYS__ROTATION_PERIOD` | `2160h` (90 days) | More than `PUBLISH_DELAY` | Age of the active key before rotation. |
| `IDENTITY_KEYS__PUBLISH_DELAY` | `1h` | 20 minutes or more | Time that a new key is in the JWKS before it signs. It must be more than the refresh interval of the verifiers (10 minutes in `auth/jwt`) plus the key cache reload (1 minute) plus the JWKS `max-age` (5 minutes). |
| `IDENTITY_KEYS__RETIRE_AFTER` | `24h` | 30 minutes or more | Time that a replaced key stays in the JWKS. It must be more than the longest token life (15 minutes) plus the leeway of the verifiers. |
| `IDENTITY_SETUP__TTL` | `24h` | 10 minutes to 7 days | Life of the first-admin setup token. |
| `IDENTITY_INVITE__TTL` | `72h` | 10 minutes to 30 days | Life of an invite token. |
| `IDENTITY_SESSION__IDLE_TIMEOUT` | `12h` | 5 minutes to `SESSION__ABSOLUTE_TIMEOUT` | Idle expiry of a browser session. |
| `IDENTITY_SESSION__ABSOLUTE_TIMEOUT` | `168h` (7 days) | 1 hour to 90 days | Absolute expiry of a browser session. |
| `IDENTITY_PASSWORD__MAX_CONCURRENT` | `4` | 1 to 64 | Number of password hashes that run at the same time. Each hash uses 64 MiB of memory. |
| `IDENTITY_PASSWORD__QUEUE_TIMEOUT` | `2s` | 100 ms to 30 s | Longest wait for a hash slot. After it, the page gives status 503. |
| `IDENTITY_LOGIN__MAX_FAILURES_PER_EMAIL` | `5` | 1 to 100 | Login attempts for one email in the window. The attempt after the limit gets status 429. |
| `IDENTITY_LOGIN__MAX_FAILURES_PER_IP` | `50` | 1 to 10000 | Failed login attempts from one client IP in the window. A good login takes back its attempt. The attempt after the limit gets status 429. |
| `IDENTITY_LOGIN__FAILURE_WINDOW` | `15m` | 1 minute to 24 hours | Life of the failure counters. |
| `IDENTITY_MFA__REQUIRE_FOR_ADMINS` | `true` | `true` or `false` | The rule "MFA for admins". A user with the permission `identity:admin` must set up TOTP or a passkey. Without TOTP or a passkey, the user gets no authorization code and no refresh. |
| `IDENTITY_MFA__TOTP_ISSUER` | `Constellation` | 1 to 64 characters | The issuer name in the authenticator app. |
| `IDENTITY_MFA__MAX_FAILURES_PER_USER` | `10` | 1 to 100 | Failed second factor tries of one user in the window. The next try gets status 429. |
| `IDENTITY_MFA__FAILURE_WINDOW` | `15m` | 1 minute to 24 hours | Life of the MFA failure counter. |
| `IDENTITY_WEBAUTHN__ENABLED` | `true` | `true` or `false` | Turns passkeys on or off. An issuer with an IP address as host turns passkeys off, because WebAuthn does not accept an IP address as the RP ID. The service writes one `warn` record at start. With passkeys off, the hosted passkey pages give 404, and the four API operations of the passkeys stay. A stored passkey does not count as a second factor. Use `http://localhost:8080`, not `http://127.0.0.1:8080`, for a local use. The RP ID is the host of `IDENTITY_ISSUER`. A change of the issuer host makes all passkeys useless. |
| `IDENTITY_WEBAUTHN__RP_NAME` | `Constellation` | 1 to 64 characters | The name of the relying party that the authenticator shows. |
| `IDENTITY_IDP__GOOGLE__CLIENT_ID` | empty (off) | 1 to 256 characters | Client ID of the Google OAuth client. Setting it turns on the login with Google. The client secret is in the secrets store (`identity set-idp-secret google`). The redirect URI is `<IDENTITY_ISSUER>/login/oidc/google/callback`. |
| `IDENTITY_IDP__GOOGLE__ALLOWED_DOMAINS` | empty (all accounts) | Comma list of domain names | The Google hosted domains (claim `hd`) that can log in. |
| `IDENTITY_IDP__MICROSOFT__CLIENT_ID` | empty (off) | 1 to 256 characters | Application (client) ID of the Microsoft app registration. Setting it turns on the login with Microsoft work accounts. The client secret is in the secrets store (`identity set-idp-secret microsoft`). The redirect URI is `<IDENTITY_ISSUER>/login/oidc/microsoft/callback`. |
| `IDENTITY_IDP__MICROSOFT__TENANT` | `organizations` | A tenant GUID or `organizations` | The Microsoft tenant. `common` and `consumers` give a configuration error, because they allow personal accounts. |
| `IDENTITY_IDP__HTTP_TIMEOUT` | `10s` | 1 s to 25 s | One deadline for all outbound calls of one request to a provider. |
| `IDENTITY_RATE_LIMIT__ENABLED` | `true` | `true` or `false` | Turns the rate limits of the public endpoints on or off. With `false`, the service does not call the limiter and writes one `warn` log record at start. The login limiter does not use this setting. |
| `IDENTITY_RATE_LIMIT__<BUCKET>__LIMIT` | See [security.md](security.md) | 1 to 1000000 | Requests that one key can send in the window. `<BUCKET>` is the bucket name in upper case, for example `IDENTITY_RATE_LIMIT__TOKEN_IP__LIMIT`. The buckets are `PUBLIC_META`, `OAUTH_PUBLIC`, `OAUTH_BACKEND_IP`, `TOKEN_IP`, `INTROSPECT_IP`, `TOKEN_CLIENT`, `INTROSPECT_CLIENT`, `SETUP_INVITE`, `API_TOKEN_CREATE`, `MANIFEST_PUBLISH`, `MFA_VERIFY`, `PASSKEY`, `IDP`, `ADMIN_DENIED`, `ADMIN_DENIED_DAILY`, `TOKEN_DENIED`, `TOKEN_DENIED_DAILY`, `TOKEN_DENIED_GLOBAL`, and `TOKEN_DENIED_CLIENT`. The buckets `ADMIN_DENIED` and `ADMIN_DENIED_DAILY` limit the audit entries of denied admin requests (default 30 per minute and 1000 per 24 hours for each principal). The buckets `TOKEN_DENIED` (30 per minute), `TOKEN_DENIED_DAILY` (1000 per 24 hours), and `TOKEN_DENIED_GLOBAL` (100000 per 24 hours, one key for all clients), and `TOKEN_DENIED_CLIENT` (600 per 1 hour for each registered client) limit the denied audit entries of the token endpoint. See "Denied token requests" in [security.md](security.md). With `IDENTITY_RATE_LIMIT__ENABLED=false`, an in-process limit applies to these entries. |
| `IDENTITY_RATE_LIMIT__<BUCKET>__WINDOW` | See [security.md](security.md) | 1 second to 24 hours | Length of the window of the bucket. |
| `IDENTITY_RETENTION__TOKENS__PERIOD`, `IDENTITY_RETENTION__SESSIONS__PERIOD`, `IDENTITY_RETENTION__REFRESH_TOKENS__PERIOD`, `IDENTITY_RETENTION__REFRESH_TOKEN_FAMILIES__PERIOD` | `168h` | | Age after which the service deletes ended tokens, sessions, refresh tokens, and refresh token families. Also `INTERVAL` and `BATCH_SIZE`. The refresh token job deletes a token only after it expired, so a used token stays until its session expires and a replay still starts the reuse detection. See `retention` in [`constellation-platform-go`](https://github.com/techorionai/constellation-platform-go/tree/v0.18.0). |
| `IDENTITY_API_TOKEN__DEFAULT_TTL_DAYS` | `90` | 1 to `API_TOKEN__MAX_TTL_DAYS` | Life of a personal API token when the request has no `expiresInDays`. |
| `IDENTITY_API_TOKEN__MAX_TTL_DAYS` | `365` | 1 to 365 | Largest `expiresInDays` of a personal API token. |
| `IDENTITY_API_TOKEN__MAX_PER_USER` | `50` | 1 to 500 | Active API tokens of one user. The create also refuses a user with 10 times this number of rows (active, expired, and revoked). |
| `IDENTITY_RETENTION__API_TOKENS__PERIOD` | `168h` | | Age after which the service deletes API tokens that expired or were revoked. Also `INTERVAL` and `BATCH_SIZE`. |
| `IDENTITY_RETENTION__OUTBOX__PERIOD`, `IDENTITY_RETENTION__EVENT_STREAM__PERIOD` | `72h` | | Age after which the service deletes published rows of the table `platform_outbox` (the event outbox) and deletes old entries of the Valkey stream `events.stream:identity`. Also `INTERVAL` and `BATCH_SIZE`. A row that is not published stays. A service that uses the revocation listener of `platform-go` reads the stream with `XRANGE`, so a period of 72 hours or more is safe for a restart of a consumer. |
| `IDENTITY_EVENTS__URL` | required, no default | An `https` URL. An `http` URL needs `IDENTITY_EVENTS__ALLOW_INSECURE_HTTP`. | Base URL of the events service. The service registers its event types there at the start (see "Event types" in `architecture.md`). Only the command that runs the service (no argument) needs it. A missing URL stops this command with a message that names the variable. The subcommands do not read it. |
| `IDENTITY_EVENTS__TIMEOUT`, `IDENTITY_EVENTS__ALLOW_INSECURE_HTTP` | `10s`, `false` | | Time limit of one request to the events service. The flag allows an `http` URL. Use it only for a local Compose stack and tests. |
| `IDENTITY_EMAIL__URL` | empty | An `https` URL. An `http` URL needs `IDENTITY_EMAIL__ALLOW_INSECURE_HTTP`. | Base URL of the [email service](https://github.com/techorionai/constellation-email/tree/v0.7.0). Only `identity invite` reads it, and only without `--print-link`. The service and the other commands do not need it. A missing URL stops `identity invite` before it changes data, with a message that names the variable. |
| `IDENTITY_EMAIL__TIMEOUT`, `IDENTITY_EMAIL__ALLOW_INSECURE_HTTP` | `10s`, `false` | | Time limit of one request to the email service. The flag allows an `http` URL. Use it only for a local Compose stack and tests. |
| `IDENTITY_EMAIL__FROM` | empty | A valid email address | Address of the sender of the invite email. Required with `IDENTITY_EMAIL__URL`. An email admin must make a sender rule of the app `identity` for this address first (see [Sender rules](https://github.com/techorionai/constellation-email/blob/v0.7.0/docs/operations.md#sender-rules), `email sender-rules create --app identity --kind address --value <address>`). Without the rule, the email service refuses the send. |
| `IDENTITY_EMAIL__FROM_NAME` | empty | 0 to 100 characters, no control character | Display name of the sender. Optional. |
| `IDENTITY_RETENTION__AUDIT_OUTBOX__PERIOD`, `IDENTITY_RETENTION__AUDIT_STREAM__PERIOD` | `168h` | | Age after which the service deletes published rows of the table `platform_audit_outbox` and deletes old entries of the Valkey stream `audit.stream:identity`. Also `INTERVAL` and `BATCH_SIZE`. A row that is not published stays. Use a period that is longer than the longest stop of the audit service. The job also deletes entries that the audit service did not read. |
| `IDENTITY_OIDC__AUTH_REQUEST_TTL` | `10m` | 1 to 60 minutes | Life of an auth request. |
| `IDENTITY_OIDC__CODE_TTL` | `60s` | 10 seconds to 10 minutes | Life of an authorization code. |
| `IDENTITY_OIDC__USER_TOKEN_TTL` | `15m` | 1 to 60 minutes | Life of the access tokens and the ID tokens of users. |
| `IDENTITY_VALKEY_CALL_TIMEOUT` | `5s` | 500 ms to 8 s | Time limit of one Valkey call. The limit applies to the rate limiter and the login limiter. It also applies to the auth requests, the codes, the MFA flow, and the upstream login flow. A timeout of a fail closed bucket gives 503. See [security.md](security.md). |
| `IDENTITY_CLIENTS_FILE` | empty | | Path of the clients file. Empty means no config clients. |

A service that uses the introspection verifier of [`constellation-platform-go`](https://github.com/techorionai/constellation-platform-go/tree/v0.18.0) has the setting `MaxCallsPerSecond` (default 20). The identity buckets count the calls of all instances. Thus `MaxCallsPerSecond` x 60 x the number of service instances must be below `introspect_client` and `introspect_ip`. With the defaults (1200 calls per minute for each instance and 6000 per minute for the buckets), 5 instances are possible. An operator with more instances must increase both limits or decrease `MaxCallsPerSecond`.

Before you remove a client ID or turn off passkeys, link the users or set their passwords. A user with no login method cannot log in. At start, the service counts the active users with no login method and writes the `warn` record `identity.idp.users_without_login_method` with the count.

Telemetry uses the standard `OTEL_*` variables. See the `telemetry` package of [`constellation-platform-go`](https://github.com/techorionai/constellation-platform-go/tree/v0.18.0).

The service stops at start with a message that names the variable when a rule fails.

The session cookie has the name `__Host-constellation_session` and the flag `Secure`. A browser accepts a `Secure` cookie on `http://localhost`. Every other host needs TLS. `IDENTITY_ISSUER` has the same rule.

## The clients file

A file with data, not settings. A list of keys does not fit in environment variables, so `IDENTITY_CLIENTS_FILE` gives the path.

```yaml
clients:
  - id: helpdesk
    app: helpdesk
    name: Helpdesk service
    keys:
      - kid: helpdesk-2026-11
        jwk: { kty: EC, crv: P-256, x: "...", y: "..." }
    roles:
      - demo:agent
  - id: admin-ui
    app: identity
    type: public
    name: Admin UI
    redirect_uris:
      - https://admin.example.com/cb
    post_logout_redirect_uris:
      - https://admin.example.com/bye
```

Rules:

- `app` matches `^[a-z][a-z0-9_]{0,31}$`. `id` has the same form, and it can also have hyphens.
- A service client must not have `app: identity`. A public client can have it. An admin UI is a public client with `app: identity`.
- `type` is `service`, `public`, or missing. A missing `type` means `service`.
- A public client has no `keys` and no `roles`. It must have at least one `redirect_uris` value. The `app` of a public client is the audience of its access tokens.
- A service client must not have `redirect_uris` or `post_logout_redirect_uris`.
- Each key is a public EC P-256 JWK. A private member (`d`, `p`, `q`, `dp`, `dq`, `qi`, `k`) is an error. `kid` values are unique in a client.
- `roles` is a list of role references `<app>:<role>`. A value that does not match the form, or that occurs two times, is an error. The error names the client and the value.
- `clients: []` is valid.
- An error stops the start. The message names the client and the field.
- The client ID `identity` is reserved for the identity service. A client with this ID is an error (field `id`). The service uses this ID as `sub` and `client_id` of its internal token (see `tokens.md`). The admin API never takes an ID from the caller, so it cannot make a client with this ID.

At each start the service replaces the assignments with the source `config` of each client with the `roles` of the file. An assignment with the source `api` stays. A role that does not exist yet, because its app did not publish the manifest, is a pending assignment. It applies when the manifest arrives, so services can start in any order. Every service client also has the implicit role `identity:service`. See [manifests.md](manifests.md).

### Redirect URIs

The rules for `redirect_uris` and `post_logout_redirect_uris`, in the file and in the API:

1. The URI is absolute. The scheme is `https`, or `http` with the host `localhost`, `127.0.0.1`, or `[::1]`.
2. No fragment, no user information, and no `*`.
3. The host has only letters, digits, dots, and hyphens, or it is an IPv6 literal in brackets. The service puts the origin of the URI into the CSP header of the login page, so a character such as a semicolon, a space, or a comma is not valid.
4. At run time, the scheme, the host, the port, the path, and the query of the request must be equal to a registered URI. The host comparison ignores the case. A trailing slash is a difference.
5. Loopback exception (RFC 8252 section 7.3): a registered `http://127.0.0.1/<path>` or `http://[::1]/<path>` with no port matches any port. A registered URI with a port matches only that port. `localhost` always needs an exact port.

### CORS

The endpoints `/oauth/token`, `/oauth/revoke`, and `/oauth/userinfo` answer CORS requests from the origins of the login redirect URIs of the public clients that are not disabled. For a loopback IP URI with no port, the scheme and the host must be equal, with any port. The service reads the set from the database, with a cache of 5 seconds in each process. A change of a public client by the API is thus active on all instances in 5 seconds or less. The response has `Access-Control-Allow-Methods: GET, POST`, `Access-Control-Allow-Headers: Authorization, Content-Type`, `Access-Control-Max-Age: 600`, and `Vary: Origin`. It never has `Access-Control-Allow-Credentials`. Another origin gets no CORS header.

The only accepted audience of a client assertion is the value of `IDENTITY_ISSUER`. See [tokens.md](tokens.md).

At each start, under a database lock, the service writes each client of the file with the source `config`. A client with the source `config` that is not in the file is set to `disabled`. A client with the source `api` is not changed. If the file has the ID of an `api` client, the service ignores the file entry and writes a `warn` log record.

## Upgrade to the event outbox

An install of identity `v0.9.1` or older must do these steps before the update:

1. Set `IDENTITY_EVENTS__URL` for the service. The service does not start without it. The subcommands (`setup-link`, `unlock-login`, `set-idp-secret`, `reset-mfa`, `assign-role`, `revoke-role`, `list-roles`, `invite`) do not use the events service and do not need it. The subcommand `reset-mfa` writes the event rows to the database. The relay of the running service publishes them.
2. Give the Valkey user of the service the write selector of the event stream: `(~events.stream:identity +xadd +xtrim)`. The provisioner of [`constellation-deploy`](https://github.com/techorionai/constellation-deploy/tree/v0.21.2) gives it already. Without them, the event relay cannot publish and the event outbox grows.
3. Make sure that the events service runs, or starts later. The service does not wait for the events service at the start. It registers its event types in the background and retries.

The service runs the migrations of the event outbox (`platform_outbox`) at the start. It adds no table of its own.

## Signing key rotation

- On the first start, the service makes one active ES256 key.
- When the active key is older than `ROTATION_PERIOD`, the service makes a `pending` key. The key is in the JWKS at once. It becomes `active` after `PUBLISH_DELAY`.
- The replaced key becomes `retired`. The service deletes its private key at once. Only the public key stays in the JWKS for `RETIRE_AFTER`. Then the service deletes the row.
- Verifiers refresh the JWKS every 10 minutes. The `PUBLISH_DELAY` gives them time to know the new key before it signs.
- The first key of a new install and the key after `rotate-signing-keys --force` have no publish delay. The new key signs at once. A verifier with a cached JWKS does not know the key. It can reject new tokens for up to about 15 minutes. This is the refresh interval of the verifier (10 minutes), the cache reload of the service (1 minute), and the JWKS `max-age` (5 minutes). The tokens are valid. No forgery is possible. The verifier accepts them after its next refresh.

## Recovery after a lost master key

The private signing keys are encrypted with the master key. If the master key is lost, or the start uses another master key, the service stops with this error:

```txt
the active signing key does not decrypt with the master key `<id>`. Use the master key of the install, or run `identity rotate-signing-keys --force`.
```

The service never makes new keys silently after a master key change. To recover without the old master key, run:

```sh
docker compose run --rm --no-deps identity rotate-signing-keys --force
```

The service does not run in this case, so `docker compose exec` fails. The `run` form starts a new container. PostgreSQL (the service `postgres` in [`constellation-deploy`](https://github.com/techorionai/constellation-deploy/tree/v0.21.2)) must run, because `--no-deps` does not start it. If it is down, the command fails with `postgres: cannot connect`. On a host that has the binary, run `identity rotate-signing-keys --force` with the same environment variables as the service. See [Run a command](#run-a-command).

The command uses the same environment variables as the service. It deletes all signing keys and their secrets, and makes one new active key. All tokens that the old keys signed become invalid, and users must log in again. Without `--force`, the command prints what it will do and exits with code 2.

## Run a command

The image has no shell, and the binary is at `/identity`. Each command in the table below is `identity <command>`. Use one of these forms:

1. Compose, service runs. Run the command in the running identity container. `exec` does not use the entrypoint, so use the full path `/identity`:

   ```sh
   docker compose exec identity /identity <command>
   ```

2. Compose, service does not run or restarts again and again (for example after a lost master key). `exec` needs a running container. Use `run`. It starts a new container with the configuration of the service and the entrypoint `/identity`:

   ```sh
   docker compose run --rm --no-deps identity <command>
   ```

3. Git Bash on Windows. Git Bash changes an argument that starts with `/` to a Windows path. Put `MSYS_NO_PATHCONV=1` directly before `docker`, also after a `|`. The `run` form has no such argument and needs no prefix:

   ```sh
   MSYS_NO_PATHCONV=1 docker compose exec identity /identity <command>
   ```

4. Host with the binary. Run `identity <command>` with the same environment variables as the service.

A command that reads stdin (`set-idp-secret`) needs `-T` after `exec` or `run`. This form keeps the secret out of the process list and the shell history:

```sh
read -rs S && printf '%s\n' "$S" | docker compose exec -T identity /identity set-idp-secret google
unset S
```

In Git Bash on Windows:

```sh
read -rs S && printf '%s\n' "$S" | MSYS_NO_PATHCONV=1 docker compose exec -T identity /identity set-idp-secret google
unset S
```

## Commands

| Command | Use |
| ------- | --- |
| `identity` | Starts the server. |
| `identity healthcheck` | Sends `GET /readyz` to `127.0.0.1` on the port of `IDENTITY_ADMIN__ADDR`. Exit code 0 on 200, 1 in all other cases. The image has no shell, so Compose uses this command. |
| `identity rotate-signing-keys --force` | Replaces all signing keys. It writes the audit entries `identity:signing_key:delete`, `identity:signing_key:create`, and `identity:signing_key:force_rotate` with `details.origin` `cli`. A running service publishes them to the audit stream. |
| `identity setup-link` | Prints a new first-admin setup link. |
| `identity invite [--name <name>] [--timeout <duration>] [--print-link] <email> [<app>:<role>]` | Makes an invited user, gives the optional role, and sends the invite email through the email service. The command makes the user (status `invited`), the invite, and the role in one transaction, then sends the email. It prints `invited`. If the user exists with the status `invited`, it deletes the unused invites, makes a new invite, and prints `invited again`. This is also the way to send the email again after a failed send. The name of a new user is the text of the email before `@`. Set another name with `--name`. If the user exists, the command ignores `--name` and writes a note to stderr. The role must be in a published manifest. For the implicit role `identity:user` it writes no role row. An `active` user gives exit code 1 and no change (use `assign-role`). A `disabled` user gives exit code 1. The command needs `IDENTITY_EMAIL__URL`, `IDENTITY_EMAIL__FROM`, the `IDENTITY_SECRETS__*` variables, and an active signing key. A new install must start the service one time first. If the send fails, the user and the invite stay, and the error text tells what to do (for example a missing sender rule for the app `identity`, or an address on the suppression list). `--print-link` sends no email. It prints the invite link to stdout, as `setup-link` does, and needs no email setting and no signing key. Use it for an install with no email service. `--timeout` sets the time limit of the whole command (default `60s`, range `1s` to `10m`). The command never writes the link to a log or to stderr. It writes the audit entries `identity:user:create` (new user only), `identity:invite:create`, and `identity:user_role:assign` (new role row only) with the actor `identity` and `details.origin` `cli`, and the entry `identity:token:issue` for the token to the email service. Exit code 1 for an error, 2 for a wrong number of arguments, a wrong role format, a bad email or name, or a `--timeout` out of the range. An agent is not a user. Make an agent with `Agents_create`. |
| `identity reset-mfa <email>` | Removes the TOTP factor, the recovery codes, and all passkeys of the user with the email, and revokes all sessions and refresh token families of the user. It keeps the password. It revokes the API tokens that a session with a passkey made. It does not use the rule "last login method": if the user has no login method after the reset, it logs the event `identity.mfa.reset_last_login_method` and does not change the status. It is the recovery path of the last admin who lost the TOTP device and the recovery codes. Prints `reset`. It connects to PostgreSQL only and runs the migrations first. It writes the audit entry `identity:mfa:reset` with the actor `identity` (type `service`) and `details.origin` `cli`. The running service moves the entry to the audit stream, so it can arrive late. If no service instance runs, the entry stays in the outbox until an instance starts. Exit code 1 if no user has the email or on an error, 2 for a wrong number of arguments. |
| `identity set-idp-secret <google\|microsoft>` | Stores the client secret of an upstream provider in the secrets store (name `identity/idp/<provider>/client-secret`). It reads one line from stdin (4 KiB at most), prints `stored`, and never writes the secret to a log or to stdout. It connects to PostgreSQL only and runs the migrations first. A running service reads the new secret at the next start. Exit code 1 on an error, 2 for a wrong provider, a wrong number of arguments, or an empty secret. |
| `identity assign-role <email> <app>:<role>` | Gives a role to a user. The role must be in a published manifest, also `identity:admin`. It uses the same use case as `UserRoles_assign`, so the same rules apply, and it writes `source` `api`. Prints `assigned`, or `already assigned` if the user has the role. For the implicit role `identity:user` it prints `already assigned` and writes nothing. If the user status is not `active`, it writes `note: the user status is <status>` to stderr. The user must start a new login in the app to get the new role, because a refresh does not widen the scope of a token. It connects to PostgreSQL only and runs the migrations first. It writes the audit entry `identity:user_role:assign` with the actor `identity` (type `service`) and `details.origin` `cli`, only if it added a row. Access to this command is equal to full admin access. Exit code 1 for an unknown user, an unknown role, or an error, 2 for a wrong number of arguments or a wrong role format. |
| `identity revoke-role <email> <app>:<role>` | Removes a role from a user. Prints `revoked`. The rule "last admin" applies (`the user is the last active admin`). The implicit role `identity:user` cannot be removed. It writes the audit entry `identity:user_role:remove` with `details.origin` `cli`. Exit code 1 for an unknown user, a role that the user does not hold, the implicit role, the last admin, or an error, 2 for a wrong number of arguments or a wrong role format. |
| `identity list-roles <email>` | Prints one line for each role of the user: `<app>:<role> <source>`. A role that is not in a published manifest has the suffix ` pending`. The implicit role shows as `identity:user config`. Exit code 1 for an unknown user or an error, 2 for a wrong number of arguments. |
| `identity unlock-login <email>` | Removes the login lock of one email. Prints `unlocked` or `not locked`. It connects to Valkey and to PostgreSQL, so it needs the `IDENTITY_DATABASE__*` and `IDENTITY_VALKEY__*` variables. It runs the migrations first and writes the audit entry `identity:login:unlock` with the actor `identity` (type `service`) and `details.origin` `cli`. The counter is deleted inside the transaction, and the transaction commits only after the delete works. Exit code 1 on an error, 2 for a wrong number of arguments. |
