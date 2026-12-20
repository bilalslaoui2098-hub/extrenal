# VesperDash

Flask API used by the VESPER iOS client and admin dashboard. Patch files, database state and runtime secrets are kept outside the replaceable application directory.

## Activation and patch-download flow

- The iOS app sends the M3SB `/api/sdk/verify` request directly, using a package token and HMAC secret supplied to the build workflow as GitHub Actions secrets.
- The app validates the provider's signed response locally, then sends the original provider response, license key and device ID to `POST /api/client/session/bridge`.
- VesperDash first re-verifies the license with M3SB from the server side (using `VESPERDASH_M3SB_PACKAGE_TOKEN` and `VESPERDASH_M3SB_HMAC_SECRET`). Only when M3SB rejects the server-originated request does it validate the signed provider response forwarded by the app, and each used response can be accepted only once (replay protection). The HMAC signature, timestamp freshness, license identity and device hash are always checked before a short-lived client session is issued. Only the session digest is stored in SQLite.
- Patch manifests, package passwords and `.3105` downloads require `Authorization: Bearer <client_session>`. Logging out revokes the session.
- The build stores the M3SB values as XOR/Base64-obfuscated strings in the IPA. This is obfuscation, **not encryption or secure secret storage**; a determined user can recover the values from the app. This mode is used because the VPS-origin M3SB request currently receives HTTP 403, while the legacy iOS request worked.

## Credentials

Keep values out of source files and chat. Configure the same `M3SB_PACKAGE_TOKEN` and `M3SB_HMAC_SECRET` as GitHub Actions repository secrets for building, and as `VESPERDASH_M3SB_PACKAGE_TOKEN` and `VESPERDASH_M3SB_HMAC_SECRET` in the root-owned `/etc/vesperdash.env` for provider-response verification by the VPS. Also configure:

- `VESPERDASH_M3SB_API_BASE_URL` — HTTPS M3SB API base URL.
- `VESPERDASH_PACKAGE_PASSWORDS` — optional JSON array of `.3105` package passwords. Omit it if you no longer serve packages; deployment still works, clients receive no package passwords, and existing package files/catalog entries are left untouched.
- `VESPERDASH_DATA=/opt/vesperdash/data` — persistent database and uploaded files.

Earlier IPA artifacts contained these credentials. Rotation is recommended because deleting an artifact cannot invalidate values already copied from it. If retaining the old credentials, accept that they remain recoverable from an IPA.

## Deploying the server update and rotating the dashboard password

This repository is private, so anonymous `curl | sudo bash` instructions do not work and must not be used. On the VPS, configure a read-only GitHub Deploy Key (or another non-interactive Git credential) for the normal VPS account, then clone the repository once:

```bash
git clone git@github.com:bilalslaoui2098-hub/extrenal.git ~/extrenal
cd ~/extrenal
bash vesperdash/deploy_from_vps.sh
```

Run the script as the normal VPS user, without `sudo`; it fetches and fast-forwards `main` using that user's GitHub authentication, then invokes the protected deployment steps with `sudo`. The script requires a clean checkout on `main`, runs the server security/catalog tests, backs up the current application, preserves `/opt/vesperdash/data` and `/etc/vesperdash.env`, restarts the service, and verifies health plus protected routes. If deployment checks fail, it rolls back the application.

By default it preserves the existing M3SB API credentials and asks you to type `KEEP-EXPOSED-SECRETS` and `DEPLOY`. Earlier IPA artifacts contained recoverable M3SB credentials; rotating the dashboard admin password does **not** rotate those API credentials. If you have separately updated/revoked both M3SB values in `/etc/vesperdash.env`, run `bash vesperdash/deploy_from_vps.sh --rotate-m3sb-credentials` and confirm the rotation prompt.

After a successful site deployment, the script creates a strong random dashboard username and password, verifies the login, clears old Vesper admin sessions, and prints the new credentials once in the VPS terminal. Save them securely. The standalone `reset_dashboard_admin.sh` can also be run with `sudo` after the site has already been updated; it uses the installed dashboard file and makes no external download.

## Building the iOS IPA

GitHub Actions builds an unsigned Build 42 IPA on `main`. Build 42 stores downloaded and imported `.3105` packages and their workspaces in hidden app-private `Library/Application Support/.7c91e4a2/.p` and `.w` subdirectories with iOS file protection. On first launch, existing packages/workspaces are moved from `Documents`, `Documents/Patches`, and `Application Support/PatchProjects`; collisions receive a suffix and source data is not discarded. App-wide Files/Finder sharing is disabled, while in-app import/export remains available. Release builds strip standard debug symbols. These steps deter casual copying but cannot prevent extraction from a jailbroken device or reverse engineering of code/resources shipped in an IPA. The app opens immediately and fetches catalog metadata only. A package downloads only on the first `INJECT`; after SHA-256 verification it is stored in one AES-GCM-encrypted binary cache at `.7c91e4a2/.v/.cache`, with its 256-bit key in Keychain. No standalone `.3105` file remains. Later Inject operations read the package from the vault and decode it into memory; the cache entry is replaced only when its manifest SHA-256 changes or pruned when removed from the catalog. The app executable is not modified because iOS code signing makes post-install changes invalid. The M3SB API host and verification route are stored as obfuscated byte arrays and CI checks that neither appears as plaintext in the built IPA; this deters casual string searches but is not cryptographic secrecy. The `INJECT` action uses a compact rounded rectangular button with the same font style as function labels, no download icon, and no separate Inject Status banner; it shows `INJECTING…` while processing. Restore shows an animated `RESTORING…` indicator with a smooth background sweep. On success, the row immediately becomes `ON` without a second tap; the decoded package is released, while only the protected restore receipt/backups remain until `OFF`, when a successful restore discards them. A first catalog sync removes matching remote package caches left by older builds. The build still requires the repository secrets `M3SB_PACKAGE_TOKEN` and `M3SB_HMAC_SECRET`; the build injects only their obfuscated representation and verifies that plaintext values are absent from the app bundle. The SAK executable receives 400 MiB of zero padding during the build, followed by an appended resource payload containing both audio files and reference copies of the two standard app-icon PNGs. The audio files are removed from the app bundle and read from the executable. Release launch checks the `VESPER` display name, bundle folder name and VESPER executable name, and icon PNG contents. On mismatch, a buttonless `Security Alert` appears for 3 seconds and the app then terminates. It does not enforce a fixed `CFBundleIdentifier`, because re-signing tools can rewrite that value automatically; this avoids false positives for users who did not manually modify the app. Unrelated bundle-file changes do not trigger this alert. The IPA is compressed using ZIP level 9. Localization tables are embedded in Swift instead of copied `.lproj` folders. The compressed size depends on app assets and is not guaranteed to be exactly 2 MB.

After a successful workflow, download `VESPER-Build-49-unsigned.ipa` and sign it using the usual process. The new client requires the VesperDash `/api/client/session/bridge` endpoint so it can obtain the short-lived download session after direct M3SB verification.

## API routes

- `GET /health` — service health.
- `POST /api/client/session` — server-side M3SB verification (retained as a server API path).
- `POST /api/client/session/bridge` — validate a signed M3SB result from iOS and issue a client session.
- `POST /api/client/session/logout` — revoke the authenticated client session.
- `GET /api/patches` and `GET /api/patches/:id/download` — require a valid client Bearer session.
- `GET /api/patches/:id/image`, `/api/settings`, and `/api/resellers` — public display metadata only.
- `POST /api/auth/login` and `/api/admin/*` — existing dashboard authentication and management.

Run server tests locally with:

```bash
python3 -m unittest discover -s vesperdash -v
```
