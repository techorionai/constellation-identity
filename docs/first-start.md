# First start

For the Compose install, do the steps of the [install procedure of `constellation-deploy`](https://github.com/techorionai/constellation-deploy/blob/v0.21.2/docs/install.md). Step 7 makes the first admin ([Make the first admin](https://github.com/techorionai/constellation-deploy/blob/v0.21.2/docs/install.md#step-7-make-the-first-admin)). Step 8 gives the admin a helpdesk role ([Give the admin a helpdesk role](https://github.com/techorionai/constellation-deploy/blob/v0.21.2/docs/install.md#step-8-give-the-admin-a-helpdesk-role)). This page tells what each step does and gives the security rules. It also gives the commands for a host install and a Kubernetes install.

A new install has no user. The service makes a one-time setup link at the first start. You use the link to make the first admin account.

## Get the setup link

The log never has the setup link or the token, because a person who can read the log could take over the install. At the first start, the service writes one log record at the level `WARN` with the message `identity: first-admin setup link pending`. The record says that a setup link exists. The attribute `expires_at` gives the time when the link ends.

To get the link, run the subcommand `setup-link`. It needs the same database config as the server. It prints the link to standard output only:

```sh
docker compose exec identity /identity setup-link
```

The command prints:

```txt
<IDENTITY_ISSUER>/setup?token=<value>
```

In Git Bash on Windows, put `MSYS_NO_PATHCONV=1` before `docker`. Git Bash changes the argument `/identity` to a Windows path, and the command fails without it:

```sh
MSYS_NO_PATHCONV=1 docker compose exec identity /identity setup-link
```

Use the same prefix for each `docker compose exec` command of this page. See [Run a command](configuration.md#run-a-command) for all forms.

Each run of `setup-link` deletes the unused setup tokens and makes a new one. Thus only the link of the last run works. Each run also writes the audit entry `identity:setup:link_create` with the actor `identity` and `details.origin` `cli`. The entry has the expiry time and never the link or the token.

## Make the first admin

1. Open the link in a browser.
2. Enter the email, the name, and the password two times. The password has 12 to 128 characters.
3. Submit the form. The service makes the account with the role `identity:admin` and logs you in.

The service sends the first admin to the TOTP setup page (`/account/totp?required=1`), because the rule "MFA for admins" is on by default (`IDENTITY_MFA__REQUIRE_FOR_ADMINS`). An admin must set up TOTP or a passkey. Scan the QR code with an authenticator app, enter the first code, and save the 10 recovery codes. To use a passkey in place of TOTP, use the link "Use a passkey" on the TOTP page (when passkeys are on). A user with passkeys only gets no recovery codes, so register two passkeys. An admin with no TOTP and no passkey gets no authorization code and no refresh token. Each later login asks for the second factor. If you lose the device and the recovery codes, run `identity reset-mfa <email>`. See [Run a command](configuration.md#run-a-command) for how to run it.

Do this at once. The link ends after `IDENTITY_SETUP__TTL` (24 hours by default). The link works one time. A link that was used or that has ended gives an error page.

Anyone who has the link can make the first admin account. Do not put the output of `setup-link` in a log, a ticket, or a chat. Complete the setup at once.

## Get a new link

If the link ended or you lost it, run the subcommand `setup-link` again:

```sh
docker compose exec identity /identity setup-link
```

If an admin exists, `setup-link` prints an error and exits with code 1.

A restart of the service after the link ended makes a new token and writes a new log record. The record does not have the link. Run `setup-link` to get it.

## Login with Google or Microsoft (optional)

The service can log users in with a Google account or a Microsoft work account. A user links the account on `/account/security`, or accepts an invite with it. There is no sign-up with an upstream account.

1. Register the redirect URI at the provider. It is `<IDENTITY_ISSUER>/login/oidc/google/callback` or `<IDENTITY_ISSUER>/login/oidc/microsoft/callback`. A change of the issuer changes the redirect URI.
   - Google: make an OAuth client of the type web application. The scopes are `openid`, `email`, and `profile`.
   - Microsoft: make an app registration for accounts in an organizational directory only. Add a client secret. In the token configuration, add the optional claims `email` and `xms_edov` to the ID token. Without `xms_edov`, the invite with Microsoft fails, and the login of a linked user still works.
2. Start the service with no client ID of the provider.
3. Store the client secret. The value comes from stdin and is not in the process list. `-T` is necessary for the pipe. In Git Bash on Windows, put `MSYS_NO_PATHCONV=1` directly before `docker`. See [Run a command](configuration.md#run-a-command) for the Git Bash form of the pipe:

   ```sh
   read -rs S && printf '%s\n' "$S" | docker compose exec -T identity /identity set-idp-secret google
   unset S
   ```

   ```sh
   read -rs S && printf '%s\n' "$S" | docker compose exec -T identity /identity set-idp-secret microsoft
   unset S
   ```

4. Set the client ID. In the Compose install, the `.env` file has other names for these variables. See the [names table of `constellation-deploy`](https://github.com/techorionai/constellation-deploy/blob/v0.21.2/docs/configuration.md#names). Then recreate the service with `docker compose up -d identity`. The command `docker compose restart identity` does not read a changed `compose.yaml` or `.env` file.
   - Google: set `IDENTITY_IDP__GOOGLE__CLIENT_ID`. To limit the login to your domains, set `IDENTITY_IDP__GOOGLE__ALLOWED_DOMAINS`.
   - Microsoft: set `IDENTITY_IDP__MICROSOFT__CLIENT_ID` and `IDENTITY_IDP__MICROSOFT__TENANT` (a tenant GUID, or `organizations` for all work and school accounts).

If a provider has a client ID and no stored secret, the service does not start and logs `identity.idp.secret_missing`. To recover, delete the client ID and recreate the service with `docker compose up -d identity`. Then store the secret and set the client ID again. See [Run a command](configuration.md#run-a-command) for the `docker compose run` form, which works when the service does not run.

## Next step

After the setup, the "Continue" link of the recovery codes page or of the passkeys page opens the "what next" page at `/login/done`. Each login with no `return_to` and no authorization request ends on this page. The page has these parts:

- "Open an app" has one link for each enabled public client. The link goes to the home page of the app. See [Security](security.md#what-next-page) for how the service selects the URL. An app can tell a user that the user has no role in it.
- "Account security" shows the state of the second factor. An admin with no second factor sees the notice "Your account must have TOTP or a passkey." and the links to set one up. The section also has the link "Account security".

Log in at `<IDENTITY_ISSUER>/login`. The first admin has only the role `identity:admin`. To give a role of another app, publish its manifest first. An app publishes it when the app starts. Then run this command:

```sh
docker compose exec identity /identity assign-role <email> <app>:<role>
```

Then log in again in the app, because a refresh does not add the new role to a token. Use `identity list-roles <email>` to see the roles and `identity revoke-role <email> <app>:<role>` to remove one. See [Run a command](configuration.md#run-a-command) for how to run these commands, and [configuration.md](configuration.md) for the details.

## Add users

After the first admin exists, add more people with the command `invite`. For the Compose install, steps [9](https://github.com/techorionai/constellation-deploy/blob/v0.21.2/docs/install.md#step-9-make-the-sender-rules) and [10](https://github.com/techorionai/constellation-deploy/blob/v0.21.2/docs/install.md#step-10-add-users-and-agents) of the install procedure do this. The section [Add users and agents of `constellation-deploy`](https://github.com/techorionai/constellation-deploy/blob/v0.21.2/docs/identity.md#add-users-and-agents) gives the details. Run the command in the identity container:

```sh
docker compose exec identity /identity invite <email> [<app>:<role>]
```

The command makes the user, gives the optional role, and sends an email with the invite link. The user opens the link and sets a password. The role must be in a published manifest, so start the app first.

Before the first invite, do these steps:

1. Set `IDENTITY_EMAIL__URL` and `IDENTITY_EMAIL__FROM` for identity (see [configuration.md](configuration.md)).
2. Make a sender rule of the app `identity` for the `IDENTITY_EMAIL__FROM` address in the [email service](https://github.com/techorionai/constellation-email/blob/v0.7.0/docs/operations.md#sender-rules). Without it, the email service refuses the send.
3. Start the identity service one time, so that an active signing key exists.

If the email cannot be sent, the user and the invite stay. Run the command again to send a new link. The old link stops to work. For an install with no email service, use `--print-link`. The command then prints the link, and you give it to the user yourself.

An agent is not a user and gets no invite. Make an agent with the admin API (`Agents_create`).
