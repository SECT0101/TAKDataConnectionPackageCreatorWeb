TDCPC Web - TAK Data Connection Package Creator Web 2.0.1
=========================================================

Builds TAK data packages, makes TAK user certificates and onboards people
fast, in your browser on your own TAK Server. It runs next to TAK Server in
Docker: behind Caddy and Authentik on an infra-TAK server, or with its own
HTTPS port and admin accounts on a plain TAK Server.

NEEDS
  - Linux with TAK Server in /opt/tak (amd64 or arm64), installed by infra-TAK
    or by hand
  - Docker Engine with the Compose plugin
  - With Caddy (infra-TAK has it): a DNS name for TDCPC Web pointing at the
    server, for example packages.example.com. Without Caddy: one open HTTPS
    port (8097 by default)
  - Sign-in: Authentik ("authentik Admins") on infra-TAK, or TDCPC Web's own
    admin accounts

INSTALL
1. Copy TDCPC-Web-2.0.1.zip to the TAK Server and unzip it:
     unzip -o TDCPC-Web-2.0.1.zip
2. Run the installer and press Enter to accept the suggestions:
     sudo bash install-tdcpc-web-2.0.1.sh
3. On infra-TAK the page is https://packages.<your domain> behind Authentik.
   On a plain TAK Server the installer creates the first admin account and
   prints the HTTPS address (https://<server name or IP>:8097).
4. Open the page. Servers tab: "Add this TAK Server" fills in the address,
   port and CA trust store. Onboard tab: make a person's certificate,
   package and QR code in one step.

The installer says which account the app runs as: TAK Server's certificate
owner (no root) when that account can reach everything it needs, otherwise
root inside the container with only the permissions it needs.

UPDATE
Run the new installer the same way. Settings, admins, profiles, packages and
links are kept.

REMOVE
  sudo bash install-tdcpc-web-2.0.1.sh --uninstall
  (keeps /opt/tdcpc-web/data; add --purge to remove that too)

ONBOARDING IN AN EMERGENCY
  - Onboard tab: user, callsign, team, role, how long the certificate lasts
    (7 days to 2 years) and an incident name. One button makes the
    certificate, builds the package and shows the QR code: ATAK scans it and
    imports; on an iPhone, scan with the camera and share the download to
    iTAK. A Fire Stick or other device with no camera types the short address.
  - Presets: save groups, team, role, lifetime, incident and link settings.
  - Roster: fill in the Excel template (Roster template) and import it to
    onboard a whole list, then print the QR cards.
  - Kiosk: a check-in tablet where responders type their own name and
    callsign. Scan the kiosk's QR code with the tablet; it needs no sign-in
    and can only check people in. Do not share its link.
  - Incidents tab: when the incident is over, Close incident cancels the
    links, revokes the certificates and deletes the packages in one go
    (revocations take effect with "Apply revocations", which restarts TAK
    Server).

DOWNLOAD LINKS
A link works for 1 to 5 downloads and 1 hour, 24 hours or 7 days. Link
previews in text and chat apps do not use it up. Treat a link and a package
like a key: a package holds the certificate passwords.

BACKUP
Settings tab: an encrypted backup (password of 12 characters or more) of
TDCPC Web's own data. It does not include TAK Server's certificates or user
file: back those up with TAK Server itself.

LEGAL
Use TDCPC Web only on TAK Servers you administer or are authorized to manage.
You are responsible for complying with all applicable laws and policies.
Not affiliated with or endorsed by the TAK Product Center or the infra-TAK
project.

License: GNU AGPL-3.0-or-later. Copyright (c) 2026 SECT0101.
