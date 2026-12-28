# infra-TAK Marketplace edition

These files let the [infra-TAK](https://github.com/takwerx/infra-TAK) console deploy Data Connection Package Creator (TDCPC Web) from its Marketplace, the way it deploys Node-RED. They follow infra-TAK's guide for module authors (`docs/MODULE-DEVELOPMENT.md` in that project).

The module isn't part of infra-TAK. `install-tdcpc-web-infratak-2.0.2.sh` adds it to the console of infra-TAK 10.5.1-alpha.

## What the module does

- **Deploy:** fetches this repository at a pinned release (tag and commit), sets the app up for the server, builds its container and publishes it at `packages.<your domain>`. If any step fails, nothing is left published.
- **Signing in:** Authentik is the only sign-in, for infra-TAK's admins. After Authentik lets someone through, Caddy adds a secret to the request (`X-TDCPC-Proxy`), and the app answers nobody without it. Download links (`/dl/`) and the check-in kiosk (`/kiosk`) skip the sign-in, as in the other edition: the secret code in the address is the key.
- **Restarting TAK Server:** *Apply revocations* and *Restart TAK Server* leave a request in the app's data folder. The console checks the revocation list, adds its line to `CoreConfig.xml` the first time, restarts TAK Server, and puts the file back if TAK Server doesn't come back.
- **Start, Restart, Stop, Update, Check** and the container's log are on its page in the console. Update installs the newest published release from GitHub, never an older one. Check only looks.
- **Manual Update:** takes a release's Source code (tar.gz) file from GitHub. If the build fails, the code that was there is put back.
- **Remove:** stops and removes the container, its web address and its Authentik application. Its data (saved profiles, packages and settings) stays in `~/tdcpc-web/data` of the console's user, and a new Deploy carries on with it.
- **Ports:** none opened. The app listens on `127.0.0.1:8096` only, and Caddy reaches it there.

## Files

| File | What it is |
|---|---|
| `modules/tdcpc.py` | the module |
| `templates/tdcpc.html` | its page in the console |
| `static/logos/tdcpc-web-logo.png` | its logo |
| [`../../installer/infratak_hooks.py`](../../installer/infratak_hooks.py) | adds the lines infra-TAK's `app.py` needs, between marker lines, and takes them out again |
| [`../../installer/install-infratak-head.sh`](../../installer/install-infratak-head.sh) | the installer; `installer/build-infratak.sh` packs all of these into one file |

The lines in `app.py` don't depend on which other modules are there. An infra-TAK update takes them out: run the installer again after one, once there is a release made for the new infra-TAK version.
