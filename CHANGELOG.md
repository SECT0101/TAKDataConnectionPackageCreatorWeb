# Changelog

TDCPC Web versions. Newest first.

## 2.0.6
Update recommended for every server with Authentik. Run the new installer once: the Update button alone doesn't bring the first fix.

- Security: with Authentik, the app has its own limited account instead of Authentik's admin token.
- Security: with Authentik, the app checks for itself that whoever opens it is an admin.
- Security: a preset can no longer make people TAK Server admins.
- Security: the secret codes of download links no longer show up in the logs.
- Kiosk: at most 200 people and 24 hours (was 500 and 72), with a warning when one is almost full.
- A module for infra-TAK to ship itself is in `deploy/infra-tak-builtin`.

## 2.0.5
The app works as before, and only the infra-TAK Marketplace edition changes. Run its new installer once: the Update button doesn't bring this fix.

- Security, infra-TAK Marketplace edition: if infra-TAK couldn't limit TDCPC Web to Authentik admins while it was being deployed, Deploy still finished, and any Authentik user could have opened the page until the console next started. Deploy now stops instead.

## 2.0.4
The app works as before. For the infra-TAK Marketplace edition, run the new installer once.

- infra-TAK Marketplace edition: an infra-TAK update no longer takes TDCPC Web out of the Marketplace. A small script puts it back before infra-TAK's console starts. If the new infra-TAK is too different, infra-TAK runs without it instead of failing.
- infra-TAK Marketplace edition: the installer works on any infra-TAK version it fits, not only 10.5.1-alpha. It checks first, and changes nothing if it doesn't fit.
- Security: the Python packages are now checked against their known hashes when the container is built.

## 2.0.3
Update recommended for every server, and most of all for infra-TAK.

- Security: behind Caddy, as on infra-TAK, someone who isn't signed in could block the page for everyone by sending very slow requests to the kiosk address. The notes for 2.0.2 said servers behind Caddy were not affected, and that was wrong. Every request now has to arrive in full, within a time limit, before the app sees it.
- Security, own admin accounts: sign-in tries from someone who is locked out no longer slow the page down.

## 2.0.2 infra-TAK Marketplace edition
An additional edition, with the same app: TDCPC Web in infra-TAK's Marketplace, with Deploy, Update and Remove in the infra-TAK console and Authentik as the only sign-in. Made for infra-TAK 10.5.1-alpha.

## 2.0.2
Update recommended where TDCPC Web has its own HTTPS port. Behind Caddy, as on infra-TAK, nothing changes.

- Security, own HTTPS port: a few very slow uploads from someone not signed in could block the page for everyone. Large uploads are now taken only from admins who are signed in, and one that stops halfway no longer keeps the app waiting.

## 2.0.1
First release: the Web Edition of TAK Data Connection Package Creator, for infra-TAK and plain TAK Servers. (2.0.0 was a test build that was never published.)

- Builds the same packages as the desktop TAK Data Connection Package Creator (checked file for file) and opens packages the same way
- Onboard tab: certificate, package and QR code in one step, with certificate lifetimes from 7 days to 2 years and printable QR cards
- Kiosk mode, onboarding presets and roster import from Excel or CSV
- Download links and QR codes for 1-5 downloads and 1 hour, 24 hours or 7 days; link previews in texts and chat apps do not use them up
- Incidents: check-in status, and Close incident cancels links, revokes certificates and deletes packages
- TAK Users tab: Authentik users, issued certificates and certificate files in one list; groups (read, write or both) and role, new groups, Add to Authentik
- User certificates signed by the TAK Server's CA, device certificates from a list, Test, Revoke (with undo until applied) and Renew
- Auto-fill from the TAK Server it runs on, the TAK Server certificate password kept on the server, and publishing to TAK Server
- Sign-in through Authentik (authentik Admins only) on infra-TAK, or TDCPC Web's own admin accounts and HTTPS on a plain TAK Server
- Each admin sees only their own profiles, packages, incidents and kiosks; Share gives one to other admins
- Encrypted backup and restore, activity log, status strip, Day, Night and device themes, phone and tablet layout
- Excel (.xlsx) templates with drop-downs, Help and Examples sheets
- One installer file: installs, updates (keeps data) and uninstalls; Docker image for amd64 and arm64
- Security: reachable only through Caddy and Authentik (or its own HTTPS front door), limits on requests from anyone not signed in, uploaded certificates checked in a separate process, and the container runs without root whenever it can
