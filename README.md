# constellation-identity

The identity service of the TechOrion Constellation platform. It is the source of truth for principals, roles, permissions, and tokens.

The service manages users, login with a password, MFA, and passkeys, and optional login with Google or Microsoft. It issues tokens for users and services, manages roles, and has an admin API. It serves the OIDC discovery document and the JWKS. It manages ES256 signing keys with envelope encryption and rotation.

## Run for development

To install the platform, follow the [install procedure of `constellation-deploy`](https://github.com/techorionai/constellation-deploy/blob/v0.21.2/docs/install.md). Step 7 makes the first admin and step 8 gives the helpdesk role. The block below runs the service on a host for development.

```sh
export IDENTITY_ISSUER=http://localhost:8080
export IDENTITY_DATABASE__URL=postgres://identity:<password>@localhost:5432/identity?sslmode=disable
export IDENTITY_DATABASE__NAME=identity
export IDENTITY_VALKEY__ADDRESS=localhost:6379
export IDENTITY_VALKEY__KEY_PREFIX=identity
export IDENTITY_SECRETS__MASTER_KEY="$(openssl rand -base64 32)"
export IDENTITY_SECRETS__MASTER_KEY_ID=k1
export IDENTITY_EVENTS__URL=http://localhost:<port>
export IDENTITY_EVENTS__ALLOW_INSECURE_HTTP=true
go run ./cmd/identity
```

The events service must run at `IDENTITY_EVENTS__URL`. Replace `<port>` with its port. The service stops at the start without this variable.

Keep the master key. If it is lost, the signing keys are lost. See [docs/configuration.md](docs/configuration.md).

## Documentation

- [First start](docs/first-start.md)
- [Configuration](docs/configuration.md)
- [Admin API](docs/admin-api.md)
- [Architecture](docs/architecture.md)
- [Manifests](docs/manifests.md)
- [Security](docs/security.md)
- [Tokens](docs/tokens.md)
- [Development](docs/development.md)
