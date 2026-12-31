# TDCPC Web as a built-in infra-TAK module

For infra-TAK's maintainers. These are the files to add when infra-TAK ships Data Connection Package Creator (TDCPC Web) itself. Servers whose infra-TAK doesn't have it use the edition in [`../infra-tak`](../infra-tak) instead.

| File | What it is |
|---|---|
| `modules/tdcpc.py` | the module |
| `templates/tdcpc.html` | its page in the console |
| `static/logos/tdcpc-web-logo.png` | its logo |
| [`app-py-lines.md`](app-py-lines.md) | the lines it needs in `app.py`, to add by hand |

## Versions

Deploy and Update install the release pinned in `modules/tdcpc.py` (`TAG` and `SHA`) and nothing else. To ship a new version, scan it and move both. **Check** tells the admin when GitHub has a newer release, and installs nothing. There is no way to install a file by hand.

## Its Authentik account

The app never gets infra-TAK's Authentik token. Deploy and Update use that token once to make a service account, `tdcpc-web-service`, with one role of the same name, and give the app that account's token. Remove deletes the account and the role.

The role holds exactly these permissions, and any others found on it are taken off again:

| Permission | Why |
|---|---|
| `authentik_core.view_user` | is the person signed in an admin; does a certificate's user exist, and in which groups |
| `authentik_core.add_user` | a new certificate's user, made without a password |
| `authentik_core.view_group` | TAK Server's channels (the `tak_` groups) |
| `authentik_core.add_group` | a new channel |
| `authentik_core.add_user_to_group`, `authentik_core.remove_user_from_group` | a user's channels and TAK Server admin role |

It can't change or delete users, set passwords, make superusers, or reach applications, flows or other tokens. Authentik 2026.5.9 and newer also refuse to let it add anyone to a superuser group such as `authentik Admins`. Older versions don't have that check.

What it can still do, because the app is for it: change who is in the `tak_` groups, `tak_ROLE_ADMIN` included.

## The container

- **No root:** the app runs as the owner of TAK Server's certificates (`tak` on infra-TAK) with no extra permissions, on a read-only file system. If that user is root, or can't use the certificate files, Deploy stops and says so. During Deploy, two short-lived containers run as root: one looks at who owns the certificates, the other gives the data folder to that user.
- **No host network:** it is on infra-TAK's Docker network (`infratak`), as TAK Portal is, and published on `127.0.0.1:8096` only. It reaches Authentik at `authentik-server-1:9000` and TAK Server at `host.docker.internal:8443`. Deploy tests both. Without Authentik it stops. Without port 8443 it goes on with a warning, and publishing to TAK Server and the list of connected users stay off.

## Signing in

Authentik's policy lets only admins through. The app then asks Authentik itself whether the user is active and a superuser or in `authentik Admins`. It doesn't read `X-Authentik-Groups`, because that header joins group names with `|`, which a group name may contain. An answer counts for 60 seconds. If Authentik doesn't answer, only someone confirmed in the last 15 minutes stays in.

`/dl/*` and `/kiosk` skip the sign-in. The random code in the address is the key, and it is kept out of the app's logs.
