# TDCPC Web – TAK Data Connection Package Creator Web

<p align="center"><img src="docs/logo.png" width="260" alt="TDCPC Web Edition shield"></p>

[![Buy Me a Coffee](https://img.shields.io/badge/Buy_me_a_coffee-support-FFDD00?logo=buymeacoffee&logoColor=black)](https://www.buymeacoffee.com/sect0101)

**Builds TAK data packages in your browser, on your own TAK Server.** It puts server connections with their certificates, ATAK settings, maps and files into one `.zip` that ATAK, WinTAK and iTAK can import. It runs next to TAK Server, on an [infra-TAK](https://github.com/takwerx/infra-TAK) box (signing people in through Authentik) or on a plain TAK Server (with its own admin accounts). It fills in the server's own address and certificates, sets a certificate's TAK Server groups and role, and can publish finished packages to TAK Server so users download them straight into ATAK.

> Current version: 2.0.6

**Prefer a program on your own PC?** [TAK Data Connection Package Creator](https://github.com/SECT0101/TAKDataConnectionPackageCreator) is the desktop app for Windows and Linux. This Web Edition builds the same packages, and adds TAK users, certificates and fast onboarding.

<p align="center"><img src="docs/screenshots/onboard.png" width="900" alt="TDCPC Web Onboard tab"></p>

## Features

- **Onboard tab:** one person or device at a time, for emergencies. One button makes the certificate (signed by this TAK Server, lasting 7 days to 2 years), builds the package and shows the QR code to scan, with **Print card** and **Next person**
- **Kiosk mode:** a full-screen check-in page for a tablet, opened from its own secret link with nobody signed in. Responders type their name and callsign and get their own QR codes (ATAK and iPhone / iTAK); it stops after the number of people or the time you set
- **Presets and rosters:** save groups, team, role, lifetime, incident and link settings as a preset; onboard a whole list from an Excel (or CSV) roster and print everyone's cards
- **Download links and QR codes:** a link works for 1 to 5 downloads and 1 hour, 24 hours or 7 days. ATAK (5.1 or newer) imports from the QR code, any phone or browser downloads from a second one, and a device with no camera (Fire Stick) types a short address. Link previews in texts and chat apps do not use up a download
- **Incidents:** certificates, packages and links carry an incident name. The Incidents tab shows which devices are connected, and **Close incident** cancels the links, revokes the certificates and deletes the packages in one go
- **TAK Users tab:** everyone TAK Server knows in one list: Authentik users, certificates issued through enrollment or TAK Portal, and certificate files on the server. Change groups (read, write or both) and role, create groups, add certificate users to Authentik, and see the groups connected devices actually get
- **User certificates:** made like `makeCert.sh client` and signed by this TAK Server's CA, with groups and role. A device name (`<user>-<device>.p12`) gives one user several certificates, for a Fire Stick, a drone controller or anything else that cannot enroll. On infra-TAK the matching Authentik user is made too. **Test** signs in with a certificate the way a device would and shows the groups it gets
- **Revoke and Renew:** revoke a certificate (applied with a TAK Server restart, with undo until then) or renew it; files that expire within 60 days are flagged, and a renewed certificate goes into the kept packages that held the old one
- **Everything the desktop app does:** several servers per package, client certificate or enrollment, certificate checks, Quick Settings and all 309 ATAK settings with **Lock** and **Hide**, maps and files, **Batch**, QR codes, **Preview**, **Open** a package and **Profiles**
- **Auto-fill and publishing:** *Add this TAK Server* fills in the address, port and CA trust store, and users' `.p12` files can be picked from the server. The TAK Server certificate password stays on the server. One click publishes a package to TAK Server, where ATAK users find it under the data packages
- **Your own work:** each admin sees only their own profiles, packages, incidents and kiosks; **Share** gives a profile or package to other admins. Built packages are kept for as many days as you choose, until deleted, or not at all
- **Settings:** encrypted backup and restore, the activity log, **Restart TAK Server**, and TDCPC Web's own admin accounts when there is no Authentik
- **Status strip, Day, Night and device themes, phones and tablets:** TAK Server status, connected devices and CA expiry on every tab; the Onboard tab works one-handed on a phone

## Screenshots

| | |
|---|---|
| <img src="docs/screenshots/servers.png" width="440" alt="Servers"> | <img src="docs/screenshots/kiosk.png" width="440" alt="Kiosk check-in"> |
| Servers | Kiosk check-in on a tablet |
| <img src="docs/screenshots/tak-users.png" width="440" alt="TAK Users"> | <img src="docs/screenshots/incidents.png" width="440" alt="Incidents"> |
| TAK Users | Incidents |
| <img src="docs/screenshots/packages.png" width="440" alt="Packages"> | <img src="docs/screenshots/batch.png" width="440" alt="Batch"> |
| Packages | Batch |
| <img src="docs/screenshots/preview.png" width="440" alt="Preview"> | <img src="docs/screenshots/all-settings.png" width="440" alt="All Settings"> |
| Preview | All Settings |

All screenshots use demo data.

## Requirements

| | |
|---|---|
| Server | Linux with TAK Server in `/opt/tak` (amd64 or arm64), installed by infra-TAK or by hand |
| Docker | Docker Engine with the Compose plugin |
| Web address | With Caddy (infra-TAK has it): a DNS name for TDCPC Web pointing at the server. Without Caddy: one open HTTPS port (8097 by default) |
| Sign-in | Authentik (`authentik Admins`) on infra-TAK, or TDCPC Web's own admin accounts |
| Browser | Any current browser |

## Quick start

1. Download `TDCPC-Web-2.0.6.zip` from the latest release (the installer and `README.TXT`) and copy it to the TAK Server.
2. Unzip it and run the installer:
   ```
   unzip -o TDCPC-Web-2.0.6.zip
   sudo bash install-tdcpc-web-2.0.6.sh
   ```
3. Press Enter to accept the suggestions. On infra-TAK the page is `https://packages.<your domain>` behind Authentik; on a plain TAK Server the installer creates the first admin account and prints the HTTPS address.
4. Open the page. **Add this TAK Server** on the Servers tab fills in the address and certificates; the **Onboard** tab makes a person's certificate, package and QR code in one step.

### What the installer sets up

The installer looks at the server and sets itself up to match:

| On the server | Sign-in | Web address | Certificate groups and role |
|---|---|---|---|
| infra-TAK (Authentik + Caddy, TAK Server on LDAP) | Authentik, *authentik Admins* only | `https://packages.example.com` through Caddy | Authentik `tak_` groups |
| Caddy, no Authentik | TDCPC Web admin accounts | `https://packages.example.com` through Caddy | `UserAuthenticationFile.xml` |
| Plain TAK Server (no Caddy) | TDCPC Web admin accounts | `https://<server name or IP>:8097` (its own HTTPS) | `UserAuthenticationFile.xml` |

It asks a few things and shows a suggestion for each (press Enter to keep it): the web address (or the HTTPS port), the address ATAK users connect to, and the connection name used by auto-fill. It finds the TAK certificate password itself (infra-TAK's setting or the TAK default, checked against `admin.p12`) and asks only if neither works. Without Authentik it asks you to create the first admin account (on the server, in the terminal).

With Caddy, point a DNS name at the server first, for example `packages.example.com`. Without Caddy, TDCPC Web makes a self-signed HTTPS certificate for the server's names and addresses (the browser asks you to accept it once) and offers to open its port in ufw or firewalld.

### What the installer changes

The installer changes only these things:

| What | Where |
|---|---|
| The app (Docker Compose), its settings and its data | `/opt/tdcpc-web` |
| Write access for the app to TAK Server's certificate folder (new user certificates, revocation list), only when TAK's CA files are there, and to `UserAuthenticationFile.xml` when groups are kept there | Docker mounts |
| A small helper that restarts TAK Server when you press *Apply revocations* or *Restart TAK Server* | `/usr/local/lib/tdcpc-web/tak-restart.sh`, systemd `tdcpc-web-tak-restart.path` |
| The web address (only with Caddy) | `/etc/caddy/snippets.d/60-tdcpc-web.caddy` |
| An Authentik application "TDCPC Web", open to *authentik Admins* only (only with Authentik) | Authentik |
| A limited Authentik account and role, `tdcpc-web-service` (only with Authentik) | Authentik |
| TDCPC Web's port in the firewall (only without Caddy, and only if you say yes) | ufw or firewalld |

It does not change infra-TAK or any other Caddy site. TAK Server's `UserAuthenticationFile.xml` is changed only when you save a certificate's groups or role, and `CoreConfig.xml` only the first time you apply revocations (one `<crl>` line; the helper backs the file up, checks the list first and puts the file back if TAK Server does not come back).

**Update:** run a newer installer; settings, admins, profiles and packages are kept.

**Remove:** `sudo bash install-tdcpc-web-2.0.6.sh --uninstall` (keeps `/opt/tdcpc-web/data`), or add `--purge` to remove that too.

## infra-TAK Marketplace edition

This is a separate edition for infra-TAK, tried on 10.5.1-alpha and 10.5.2-alpha. TDCPC Web gets a card in infra-TAK's Marketplace and a page in its console, with Deploy, Start, Restart, Stop, Update and Remove. The page is at `https://packages.<your domain>`, and Authentik is the only sign-in.

1. Download `TDCPC-Web-2.0.6-infra-TAK.zip` from the latest release and copy it to the infra-TAK server.
2. Unzip it and run the installer. It checks the server, shows what it will do and asks once:
   ```
   unzip -o TDCPC-Web-2.0.6-infra-TAK.zip
   sudo bash install-tdcpc-web-infratak-2.0.6.sh
   ```
3. In infra-TAK, open **Marketplace**, then **Data Connection Package Creator**, and press **Deploy**.

If TDCPC Web is already on the server from the installer above, this one copies its data over and puts the old install aside, with nothing deleted. infra-TAK's own updates don't take it out: a small script puts it back before the console starts. If an update changes infra-TAK in a way it no longer fits, infra-TAK runs without it, and the installer from a newer release brings it back. More is in [deploy/infra-tak](deploy/infra-tak/README.md).

## Package layout

The packages follow the same layout as the connection packages TAK Server makes:

```
MANIFEST/manifest.xml        name, uid, delete-after-import, contents
certs/<name>.pref            server connections (cot_streams) and ATAK settings
certs/<truststore>.p12       CA trust store(s)
certs/<user>.p12             client certificate(s)
<your files>                 maps, overlays, etc.
```

A data package stores the certificate passwords in plain text, as all TAK connection packages do. Treat the `.zip` like a key.

## Security notes

- **Sign-in:** with Authentik, Authentik signs people in before they reach the app, and only *authentik Admins* get through. The app also asks Authentik itself, so it stays closed to everyone else even if that rule is changed. If Authentik doesn't answer, only admins it confirmed in the last 15 minutes stay in. Caddy removes any sign-in headers a browser sends.
- **No way around Caddy:** the app listens only on `127.0.0.1` and answers only requests carrying a random secret that Caddy adds. Other programs and containers on the server cannot reach it with a made-up user.
- **Front door:** a small front door in the container takes every connection, with time limits and connection limits per address, so slow requests can't block the page. The app itself listens only inside the container. Without Caddy, the front door also does the HTTPS (TLS 1.2 or newer).
- **Own admin accounts (no Authentik):** passwords are stored as scrypt hashes. A sign-in lasts 12 hours, and signing out, changing the password or removing the admin ends it at once. Five wrong passwords for one name lock that name for 15 minutes from that address; 20 wrong passwords lock the address.
- **Least access:** the container is read-only and runs without root whenever TAK Server's certificate owner can do all it needs. Outside its own data folder it writes only to TAK Server's certificate folder and, where groups live there, `UserAuthenticationFile.xml`. It reads the CA key (`ca-do-not-share.key`) only to sign new certificates.
- **Secrets:** `/opt/tdcpc-web/tdcpc-web.env` (mode 600) holds the TAK certificate password and, on infra-TAK, the token of the app's own Authentik account. That account (`tdcpc-web-service`) can only look up and add users and groups and change who is in which group; the app never gets Authentik's admin token. Use Authentik 2026.5.9 or newer: older versions don't stop such an account from adding people to an admin group. The secret codes of download links are kept out of the logs. Publishing uses TAK Server's `admin.p12` on `127.0.0.1:8443`.
- **Protected accounts:** the accounts infra-TAK and Authentik run on (admin, webadmin, akadmin, service accounts) cannot be changed from TDCPC Web. Every change is written to the activity log.
- **Uploads:** uploaded certificates are checked in a separate process with a time limit. Files that no profile uses are removed after 7 days, and profiles never hold passwords.

## Repository layout

```
installer/
├── install-head.sh    # the installer (Docker, Caddy, Authentik, TAK Server restart helper)
├── build.sh           # packs the app into dist/install-tdcpc-web-<version>.sh
├── install-infratak-head.sh, infratak_hooks.py   # the infra-TAK Marketplace edition's installer
└── build-infratak.sh  # packs that one
deploy/infra-tak/      # the infra-TAK Marketplace edition: module, page and logo
deploy/infra-tak-builtin/   # the module for infra-TAK to ship itself
tdcpc/                 # the app (Python, Flask)
├── web.py             # pages and API
├── model.py           # package building and opening (same packages as the desktop app)
├── certmaker.py       # new user certificates signed by TAK Server's CA
├── revoke.py          # revocation list (CRL)
├── access.py, uaf.py  # groups in Authentik and in UserAuthenticationFile.xml
├── takserver.py       # TAK Server's files and API
├── weblog.py          # keeps download codes out of the logs
├── links.py, sheets.py, backup.py, store.py, auth.py, pkcs12.py
├── frontdoor.py, serve.py   # front door (every request comes in there) and start-up
└── static/            # web pages, styles, logos and font
Dockerfile, docker-compose.yml, requirements.txt
docs/
├── README.TXT         # the user guide (also in the release zip)
├── README-infra-TAK.TXT    # the same for the infra-TAK Marketplace edition
├── licenses/          # DejaVu font license
├── screenshots/       # demo-data screenshots
├── logo.png           # the TDCPC Web Edition shield
└── social-preview.png # link preview image
.github/
└── FUNDING.yml        # Buy Me a Coffee (Sponsor button)
```

## Building from source

The app is Python (Flask) in a Docker image. To build the installer with the app packed in:

```
bash installer/build.sh
```

This writes `dist/install-tdcpc-web-<version>.sh`. `bash installer/build-infratak.sh` does the same for the infra-TAK Marketplace edition. To run the app locally without Docker for development:

```
pip install -r requirements.txt
TDCPC_DATA=/tmp/tdcpc TDCPC_DEV_USER=dev TDCPC_COOKIE_SECURE=0 gunicorn -b 127.0.0.1:8096 "tdcpc.web:create_app()"
```

## Credits

- ATAK settings list (`tdcpc/atak_prefs.json`) from the ATAK-CIV source (GPL-3.0)
- [DejaVu Sans Mono](https://dejavu-fonts.github.io/) font (Bitstream Vera license), see `docs/licenses/`
- QR codes made with [segno](https://github.com/heuer/segno) (BSD); Excel templates with [openpyxl](https://foss.heptapod.net/openpyxl/openpyxl) (MIT)

## Legal

Use TDCPC Web only on TAK Servers you administer or are authorized to manage. A data package or a backup holds certificates and their passwords: keep them as safe as the server. You are responsible for complying with all applicable laws and policies. This project is not affiliated with or endorsed by the TAK Product Center or the infra-TAK project.

## License

GNU AGPL-3.0-or-later, see [LICENSE](LICENSE). Copyright (c) 2026 SECT0101.
