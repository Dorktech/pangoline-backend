# Pangoline Backend

Licence gate, encrypted token packet relay, encrypted submission
packet relay (VS Code push → Desktop review queue), encrypted
fetch packet relay (Desktop → granted folders in VS Code), signed
signal routing, emergency lock relay, and audit hash anchors for
Pangoline.

**The backend is a path, not a store.** It never stores plaintext
code, diffs, folder trees, file contents or lists, customer business
data, plain token values, private keys, or repository credentials.
Submission packets travel and rest as ciphertext only, encrypted on
the developer PC to a key derived from the workspace key (below), so
this backend cannot read the code it relays. Fetch packets are the
same: Desktop seals a zip of exactly the developer's granted
folders to that PC's key and this backend relays ciphertext only.
There is no tree endpoint, no diff endpoint, and no plaintext-code
endpoint. Their absence is the design.

What it does store is routing metadata and hashes: workspace/app/device
routing records (including device role and IP-admin-issued folder
grants — grant areas are stored plain because they are the routing
rule checked at token issue and shown back to the granted device),
pairing-code hashes, licence state and renewal decisions, token hashes
with scope summary and lifecycle state, signal state with diff hashes,
per-server acknowledgements, audit hash anchors, operator accounts and
an operator audit log, plus submission relay rows (queue metadata —
message, areas, hashes, state — and the packet ciphertext until
Desktop acknowledges download). Pairing codes and 6-digit display codes are
stored as hashes only, never in plain text. That metadata is an activity record (who acted,
on which app, when), so it is retained for a bounded window only:
**routing metadata is retained for `PANGOLINE_RETENTION_DAYS` days
(default 30), then purged** — signals (including alerts), submission
packets, tokens and acknowledgements older than the window are
deleted at startup, daily
in-process, via `POST /api/admin/retention/purge` (operator + step-up),
or `scripts/purge.js`. Audit anchors are kept: they are the hash-chain
proof and carry no activity detail. The signal backing a workspace's
current emergency state is also kept. Security Test runs/results are
the exception with their own longer window (below): they are the log
of who ran a test, retained
`PANGOLINE_SECURITY_TEST_RETENTION_DAYS` days (default 365).

Payloads carrying IP-shaped keys are rejected at any depth with
`400 IP_CONTENT_REJECTED`: `code`, `diff`, `tree`, `fileContents`,
`fileList`, and the wider set in `guard/rule-vectors.json` (`source`,
`sourceCode`, `content`, `payload`, `patch`, `files`, `fileContent`,
and similar, separator/case-normalised). Nesting deeper than 12 levels,
more than 256 keys, or strings over 4096 chars also fail closed. The
single narrow exception is `packet.ciphertext` on the packet-relay
routes (`POST /api/submissions`, `POST /api/fetch-requests/:id/packet`):
base64 ciphertext, shape- and size-checked in the handler
(10 MB / 25 MB decoded caps); every other rule still applies.
Hashes such as `diffHash` and `baseHash` are routing metadata and are
accepted. Free-text fields (names, labels, reasons) are short
single-line plain text — reasons are capped at 140 characters, and
code-like or long-token content is refused. Token `area` (folder/module
path) is stored hashed by default; plain area storage is an explicit
opt-in (`PANGOLINE_STORE_PLAIN_AREA=1`).

## Stack

Node.js standard library only — `node:http`, `node:crypto` (Ed25519
signing, X25519 key agreement, HKDF-SHA256, AES-256-GCM, scrypt), and
`node:sqlite` (`DatabaseSync`). No npm dependencies.

## Run

Requires Node.js 22.5 or newer (for `node:sqlite`; on Node 22 the
`--experimental-sqlite` flag is used, on newer Node it is harmless).

There are **no default credentials** — not in code, compose, or this
README. Production mode refuses to start (fail closed) unless strong
secrets are supplied, and refuses known-default or short (< 16 chars)
values even when set deliberately:

```sh
cd pangoline-backend
export PANGOLINE_ADMIN_PASSWORD="$(openssl rand -base64 32)"
export PANGOLINE_SIGNER_PASSPHRASE="$(openssl rand -base64 32)"  # different from the above
node --experimental-sqlite src/server.js
# Backend Admin at http://127.0.0.1:8787 (loopback; see Deploy)
```

Secrets may also come from files (Docker/Kubernetes secret mounts):
`PANGOLINE_ADMIN_PASSWORD_FILE`, `PANGOLINE_SIGNER_PASSPHRASE_FILE`.

Local development only:

```sh
PANGOLINE_DEV_MODE=1 PANGOLINE_SEED_DEMO=1 node --experimental-sqlite src/server.js
```

Dev mode generates random per-install secrets (stored `0600` in
`dev-secrets.json` in the data dir, labelled dev-only; the operator
password is printed once at first generation, after a successful
start), binds loopback only whatever host is requested, and is the
only mode that allows demo seeding. Restarts with the same data dir
reuse the saved dev secrets. If a data dir from an older build has a
signer key but no saved dev secrets, startup refuses with a plain
recovery message: rename or delete that dev data dir and start again
for a fresh dev install, or set fixed
`PANGOLINE_ADMIN_PASSWORD` / `PANGOLINE_SIGNER_PASSPHRASE` values
(signer passphrase 16+ characters; operator password has no length
rule, known defaults are refused) and use the same values on every
start. Never use
dev mode for real data.

### Local phone pairing (DEV LAN)

Loopback (`127.0.0.1`) only reaches the PC itself — on the phone that
address is the phone, so a pairing QR or backend URL containing
`127.0.0.1` can never work from the phone. For a local pairing test
with the phone and PC on the **same Wi-Fi**, opt into DEV LAN
explicitly. On Windows PowerShell, from the `pangoline-backend`
folder:

```powershell
$env:PANGOLINE_DEV_MODE=1; $env:PANGOLINE_DEV_LAN=1; $env:PANGOLINE_SEED_DEMO=1; node --experimental-sqlite src/server.js
```

> **Warning — DEV LAN MODE:** the backend binds `0.0.0.0` and is
> reachable by **anyone on this Wi-Fi**, over plain HTTP. Local
> phone-pairing test only: never real data, never public, never
> port-forward it. **Stop the backend (Ctrl+C) as soon as the test
> is done.** `PANGOLINE_DEV_LAN=1` without `PANGOLINE_DEV_MODE=1`
> refuses to start, so it can never widen a production deployment;
> production stays loopback behind a TLS-terminating reverse proxy
> (see Deploy).

At startup DEV LAN prints the address the phone can reach, detected
from the PC's private IPv4 interfaces, for example:

```text
Phone pairing URL (same Wi-Fi, use this in the QR / app): http://192.168.1.20:8787
```

Use that printed LAN URL (not `127.0.0.1`) as the backend URL in the
pairing QR / app. If several URLs are printed, use the one on the
same Wi-Fi network as the phone. If none is printed, the PC has no
private IPv4 address — check it is on Wi-Fi (`ipconfig` on Windows).
Windows Firewall may ask whether to allow Node.js on the network;
allow it on **private** networks only, for the test. Without
`PANGOLINE_DEV_LAN=1`, dev mode is loopback-only again.

Licence enforcement is **on by default**. Testing-free mode (licence
expiry does not block token delivery, while testing is incomplete) is
an explicit opt-in: `PANGOLINE_TESTING_FREE=1`.

### Environment variables

| Variable | Default | Purpose |
|---|---|---|
| `PORT` | `8787` | Listen port |
| `HOST` | `127.0.0.1` | Listen host (production; dev mode is loopback unless DEV LAN is on). Set only with deliberate network placement |
| `PANGOLINE_DEV_MODE` | off | `1` = local dev: generated secrets, loopback only, demo seed allowed |
| `PANGOLINE_DEV_LAN` | off | `1` = DEV LAN phone-pairing test: binds `0.0.0.0`, reachable by anyone on the same Wi-Fi. **Requires `PANGOLINE_DEV_MODE=1`** (refuses to start without it); never public/production — see Local phone pairing |
| `PANGOLINE_DB_PATH` | `data/backend.db` | SQLite database path |
| `PANGOLINE_DATA_DIR` | directory of the DB | Signer key, guard config, canary file |
| `PANGOLINE_ADMIN_USER` | `operator` | Operator username |
| `PANGOLINE_ADMIN_PASSWORD` / `_FILE` | **required** outside dev mode | Operator password (scrypt-hashed; changing it revokes all sessions) |
| `PANGOLINE_SIGNER_PASSPHRASE` / `_FILE` | **required** outside dev mode | Encrypts the Ed25519 signer key at rest (AES-256-GCM, scrypt KDF, file mode `0600`) |
| `PANGOLINE_TESTING_FREE` | **off** | `1` = licence expiry does not block delivery (testing opt-in) |
| `PANGOLINE_SEED_DEMO` | off | `1` seeds a labelled demo workspace (dev mode only) |
| `PANGOLINE_TRUST_PROXY` | off | Trusted reverse proxies whose `X-Forwarded-For`/`X-Forwarded-Proto` are honoured: `loopback`, or comma-separated IPs/CIDRs (IPv4). Off = headers ignored |
| `PANGOLINE_RETENTION_DAYS` | `30` | Days routing metadata is retained before purge |
| `PANGOLINE_SECURITY_TEST_RETENTION_DAYS` | `365` | Days Security Test runs/results (the who-ran-it log) are retained before purge, counted from completion; a run still `running` is never purged |
| `PANGOLINE_STORE_PLAIN_AREA` | off | `1` stores token area paths in plain text instead of hashed |
| `PANGOLINE_RATE_LIMIT_PER_MINUTE` | `300` | Per workspace / operator / client IP |
| `PANGOLINE_BODY_LIMIT_BYTES` | `65536` | Request body size cap (the submission packet upload route raises its own cap to fit 10 MB base64 ciphertext) |
| `PANGOLINE_SIGNER` | software | `pkcs11` selects the HSM signer stub, which fails closed until a real PKCS#11 module is wired in |
| `PANGOLINE_GUARD_CONFIG` | `guard-config.json` in the data dir | Signed Pangoline guard config; tamper refuses startup |
| `PANGOLINE_BACKUP_PASSPHRASE` | — | Encrypts whole-data-dir backups (scripts only) |

## Deploy

The backend speaks plain HTTP and binds loopback by default. Put a
TLS-terminating reverse proxy in front and never expose port 8787
directly. `deploy/nginx.conf.example` is a complete example (TLS,
rate limits, `client_max_body_size` aligned with the body cap, proxy
headers). With that proxy, set `PANGOLINE_TRUST_PROXY=loopback` so
canary locks and rate limits apply per real client IP instead of the
proxy's, and HTTPS responses carry HSTS. `X-Forwarded-*` headers from
any other source are ignored, and a client cannot spoof its source by
prepending fake hops (the first untrusted hop from the right wins).

Secure headers (`nosniff`, frame denial, referrer/permissions policy,
no-store, restrictive CSP) are sent on every response. Authentication
is bearer-token only; the service sets no cookies. `GET /health`
returns `{ok: true}` and nothing else.

Docker:

```sh
cp .env.example .env   # fill in strong secrets; compose fails without it
docker compose up --build
# Backend Admin at http://127.0.0.1:8787 (loopback only)
```

The image is `node:22-bookworm-slim` plus the full external
Security Test engines installed unmodified under `/opt/pentest`
(Nuclei + the full template library, httpx, katana, ffuf, dalfox,
sqlmap, commix, nikto, headless OWASP ZAP with a JRE, and the
GitHub code-scanning engines Semgrep, gitleaks, trufflehog,
trivy, bandit and ESLint + eslint-plugin-security; Python and
Perl runtimes for sqlmap/commix/nikto/Semgrep/bandit — versions
and licences under [Security Test](#security-test) and in
`THIRD-PARTY-NOTICES.md`). It runs as the non-root `node` user,
stores data in the `backend-data` volume, and compose sets a 2 GB
memory limit, 1.5 CPUs, a 512 MB `/tmp` tmpfs for engine scratch
space, read-only root filesystem, dropped capabilities, and
`no-new-privileges`. There are no secret defaults in compose.
Expect a large image (roughly 3.5 GB, of which Trivy's offline
vulnerability DB cache is about 1.9 GB) and a slow first build:
the engines, the full template library and the Trivy DB/checks
bundle are downloaded and SHA-256/hash-verified at build time,
never at runtime. Rebuild the image to refresh the Trivy DB;
each GitHub scan row states the DB date.

## Tests

```sh
npm test                    # backend + guard attacks + deploy-blocker attacks + pairing/grants/RBAC + submission relay + Security Test
npm run guard:drift         # shared rule vectors vs the Python library
npm run guard:routes        # regenerate guard-routes.json for the route detector
```

Integration tests start the server on an ephemeral port against a
temporary database and cover: fail-closed secrets and dev mode
(including DEV LAN refused without dev mode, DEV LAN `0.0.0.0` bind,
and default dev loopback), secure
headers and trusted-proxy identity, device-signed identity (unsigned,
forged, replayed, stale, mismatched, self-approval by device and by
developer), device re-pair approval, workspace key rotation, session
revocation on password change, operator audit, licence lifecycle,
token packet issue/decrypt/verify/replay/expiry/wrong-device/tamper/
revoke, submit → senior pass → idempotent publish (including
concurrent duplicates and conflict), emergency lock/release
idempotency, safety actions under an expired licence, IP-content
rejection (expanded keys, depth, reason/label limits), hashed area,
unified pairing (one code redeems one authenticator + one IDE,
same-kind replay refused, approve-one/reject-burns), pairing
expiry/developer-mismatch, the IP-admin pairing pending queue,
pending and rejected devices, developer+app grant checks at token
issue, the RBAC matrix (senior cannot pair/grant/revoke/publish,
developer cannot approve, two-developer code and
grant isolation), Security Test run-log RBAC (developer own runs
only, senior/`ip_admin` workspace runs, operator all; phones and
role-less devices denied), start/complete/failed audit entries,
proxy-aware source IP recording, CSV/JSON export scoping and the
separate 365-day Security Test retention, 6-digit code
burn/replay/lockout,
hash-only secret storage, retention purge, tenant isolation with oracle-free 404s and persisted
alert dedupe, canary per-client locking, backup/restore drills
(single-DB and whole-data-dir encrypted), and the guard attacks under
"Protected by Pangoline" below.

## Backup and restore

Back up the **whole data dir** — database, encrypted signer key,
signed guard config, and canary decoy together — encrypted, scheduled,
offsite, with the passphrase stored separately:

```sh
PANGOLINE_BACKUP_PASSPHRASE=... node scripts/backup.js \
  --data-dir /data --out /backups/pangoline-$(date +%F).tar.gz.enc
PANGOLINE_BACKUP_PASSPHRASE=... node scripts/restore.js \
  --archive /backups/pangoline-2026-12-23.tar.gz.enc --data-dir /data [--force]
```

The archive is gzipped tar with a SHA-256 manifest, AES-256-GCM
encrypted when the passphrase is set (Node stdlib; no tar/openssl
dependency). Restore verifies the manifest and database integrity
before writing, refuses to overwrite without `--force`, and writes
`0600`. Stop the backend before restoring over its live data dir.
Schedule examples: `deploy/backup.cron.example`,
`deploy/systemd/pangoline-backup.{service,timer}`. Test a restore
regularly — a backup that has never been restored is a hope, not a
backup. (Legacy single-database mode remains:
`scripts/backup.sh [dbPath] [backupPath]`,
`scripts/restore.sh <backupPath> [dbPath] [--force]`.)

## How it works

### Licence

States: `active`, `expiring` (14 days or less left), `grace` (14 days
after expiry), `expired`. Enforcement is server-side at token delivery,
fetch authorisation, and publish, and is on unless testing-free was
explicitly opted into. Renewal is request-only: a workspace requests,
the operator approves or rejects with step-up authentication; dates
never self-extend. Basic security is never weakened or paywalled;
`advanced` is the tighter paid layer (pricing/seats undecided).

**Safety carve-out:** an expired licence (or revoked workspace) never
blocks emergency lock/release, device/developer revoke, token revoke,
workspace key rotation, or audit anchor write/export. A customer can
never be trapped in a locked state by licence expiry.

### Device-bound identity

Actor and approver identity is bound to a registered device, not to
caller-supplied strings. Each device registers two public keys: X25519
(receiving encrypted token packets) and Ed25519 (signing requests).
These actions require a device-signed request: all `POST /api/signals`
(fetch authorisation, submit, senior pass/reject, publish, deploy
health, alert), `POST /api/submissions` (packet upload),
`POST /api/tokens/request`, workspace emergency lock/release, and
workspace self key-rotation. The actor/approver/
subject identity is derived from the signing device's registration;
body fields (`actorId`, `approverId`, `subjectId`) that disagree are
rejected `403 IDENTITY_MISMATCH`. No self-approval is enforced at both
device level and developer level. There is no unsigned fallback, in
production or dev mode.

Device registration is first enrolment only: it cannot un-revoke a
revoked device or silently replace keys/developer (`409
DEVICE_REPAIR_REQUIRED`). Key replacement and re-pairing a revoked
device require operator step-up approval:
`POST /api/devices/:id/repair` with step-up action
`device.repair:<workspaceId>:<deviceId>`. Devices registered by older
builds without a signing key must be re-paired this way before they
can act. Signature nonces are persisted and single-use.

Each device also carries a **role** (`developer`, `senior`, or
`ip_admin`) and a **kind** (`desktop`, `ide`, or `authenticator`),
assigned by whoever enrols it — never self-declared by the device.
Registration (`POST /api/devices/register`, workspace key) accepts
`role` and `kind: desktop|ide`; authenticator devices are created
only by the pairing flow below. A device-signed request with no
workspace key is also accepted on the routes marked device-signed
below: the workspace is derived from the device registration, which
is how the authenticator phone and the IDE extension work without
ever holding the workspace key.

**RBAC matrix** (published at `GET /api/rbac/permissions`, and as
`permissions` on pairing, grants and heartbeat responses):

| Role | May | May not |
| --- | --- | --- |
| `ip_admin` | issue pairing, approve/reject pairing, edit grants, revoke devices, approve/reject queue, publish signal, run Security Test and view/export all workspace runs, manage workspace/apps/licence, view devices/activity | — |
| `senior` | approve/reject queue signals, view devices/activity and the submission queue, submit own granted work, phone code request, IDE code verify, heartbeat, run Security Test and view/export all workspace runs | issue pairing, edit grants, approve pairing, revoke others, publish, workspace management |
| `developer` | phone (authenticator) 30-second code request, IDE code verify, submit own granted work, read own grants, heartbeat, run Security Test and view/export own runs only | approve/reject queue, pairing, grants, revoke others, publish, devices/activity views, other developers' Security Test runs |

The workspace key alone (no device signature) is the legacy
IP-admin Desktop and counts as `ip_admin`. A signed device that
also presents the workspace key is judged by its own role and
kind, so a senior/developer signature can never escalate through
the key. Unauthenticated access is only pairing-code redeem,
`/health`, the signer public key, operator login, and
Desktop-signed workspace registration. Authenticator devices may
only check pairing status, read their own grants, request
grant-checked 30-second app codes, list their workspace
alerts, heartbeat, and revoke themselves; the phone shows the
code, the paired IDE spends it (`POST /api/tokens/verify-code`
validates code + developer + grants and opens only granted
folders). Legacy devices with no role assigned keep
developer-equivalent submit/fetch/alert only and cannot approve,
publish, or administer until a role is assigned through the
operator repair endpoint.

### Pairing and folder grants

For a local test where the phone pairs against a backend running on
the PC, start it in DEV LAN mode and put the printed LAN URL (never
`127.0.0.1`) in the pairing QR / app — see
[Local phone pairing (DEV LAN)](#local-phone-pairing-dev-lan).

The IP admin (Desktop Authority workspace key, or an `ip_admin`
device signing with no workspace key) issues **one pairing code
per developer** — there is no phone/IDE kind selector to choose.
The code names the developer, role, folder grants, and optionally
the app:

```http
POST /api/pairing-codes
{ "ip_name": "Shop", "developer_id": "alice", "developer_name": "Alice",
  "role": "developer", "app_id": "shop",
  "grants": [ { "area": "src/payments/**", "access": "edit" },
              { "area": "src/reports", "access": "read-only" } ],
  "ttl_minutes": 15 }
→ 201 { "pairing_id": "…", "code": "XXXX-XXXX-XXXX", "expires_at": "…",
        "kind": null, "kinds": ["authenticator", "ide"],
        "remaining_kinds": ["authenticator", "ide"], "app_id": "shop",
        "permissions": ["code.request", "code.verify", …] }
```

`role` is `developer` or `senior` (pairing never creates an
`ip_admin`; a senior pairing is unified phone + IDE like any
other); `ttl_minutes` is 1–60; `app_id` is optional and must name
an existing app when given. A legacy `kind` at issue is accepted
and echoed but never restricts redemption. The plaintext code is
returned exactly once; only its hash is stored. A grant area is
one folder path, optionally ending in `/**` to cover everything
under it, or `**` for the whole app. Access is `edit` or
`read-only`.

The same code redeems **at most one authenticator (phone) and at
most one IDE device**, in either order, both for the same
developer/role/grants/app. Each redeem names its device kind
(legacy phone clients may omit it; it defaults to the legacy
issue kind, else `authenticator`), with no workspace key:

```http
POST /api/pairing/redeem
{ "code": "XXXX-XXXX-XXXX", "kind": "authenticator",
  "device_id": "…", "device_name": "Alice phone",
  "x25519_public_key": "…", "ed25519_public_key": "…" }
→ 201 { "pairing_id": "…", "device_id": "…", "workspace_id": "…",
        "ip_name": "Shop", "developer_id": "alice", "role": "developer",
        "kind": "authenticator", "remaining_kinds": ["ide"],
        "app_id": "shop", "fingerprint": "XXXX-XXXX-XXXX-XXXX",
        "state": "pending_approval" }
```

A second redeem of the same kind is a replay
(`409 PAIRING_CODE_USED`); expiry answers `410
PAIRING_CODE_EXPIRED`, an unknown code `404 PAIRING_CODE_INVALID`.
Developer, role, app, and grants come from the pairing record; a
`developer_id`/`role`/`app_id` in the redeem body that disagrees
is refused (`403 *_MISMATCH`) and does not burn a kind slot. Each
redeemed device sits in `pending_approval` — no grants, no
tokens — until the IP admin decides:
`POST /api/pairing/:id/approve` activates every device currently
waiting on the pairing (one kind, or both) and applies the
grants; a kind redeemed later waits for its own approval and is
never auto-approved. `POST /api/pairing/:id/reject` rejects the
waiting device(s); with nothing approved it also burns the
remaining kind slot, while an already-approved kind stays
approved. Both are workspace key or `ip_admin` device only;
deciding with nothing waiting answers `409`. Each device polls
`GET /api/pairing/:id/status` device-signed, which answers its
own state (`pending_approval`, `active`, or `rejected`) with the
same identity fields plus `redeemed_kinds`/`remaining_kinds`.
Re-pairing a revoked or rejected `device_id` through a fresh
code is allowed and still needs approval.

The `fingerprint` is exactly what the phone shows on its pairing
screen: SHA-256 of the raw 32-byte Ed25519 public key (not the SPKI
DER wrapper), first 8 bytes as 16 uppercase hex characters grouped
`XXXX-XXXX-XXXX-XXXX`. Redeem, pairing status, the pending queue,
approve/reject, and the device registry view all return this same
value, so the IP admin compares like with like before approving.

Desktop Authority reads the pairing queue with
`GET /api/pairing/pending` (workspace key, or a signed `ip_admin`
device; never the phone, senior, or developer). It returns
`{pending: [...]}` oldest first: one `pending_approval` entry per
device waiting for the decision, plus an `issued` entry while a
kind slot is still redeemable and no device is waiting (for
example after the phone was approved and the IDE slot remains).
Each entry carries `pairing_id`, `device_id`, `device_name`,
`ip_name`, `developer_id`, `developer_name`, `role`, `app_id`,
`kind`, `kinds`, `redeemed_kinds`, `remaining_kinds`,
`fingerprint`, `grants`, `expires_at`, `created_at`, and `state`.

**Grants are stored per developer + app** (`developer_grants`),
never per device: there is no phone/IDE grant split, and the same
set is shown to and enforced on every paired device of that
developer. A grant with no `app_id` is the all-apps scope; a
named `app_id` scopes it to that app and overrides the all-apps
access for the same area in that app. Grant objects carry
`app_id` only when app-scoped. Once active, a device reads its
grants device-signed with no workspace key:
`GET /api/devices/me/grants` → `{device_id, workspace_id,
ip_name, developer_id, role, grants: [{area, access, app_id?}],
permissions}`. Grants are display-only on devices. The IP admin
edits them with `POST /api/grants {developer_id, app_id?, area,
access}` and `DELETE /api/grants {developer_id, app_id?, area}`
(legacy `{device_id, area, access}` still works and targets that
device's developer; DELETE without `app_id` removes the area
from every scope), workspace key or `ip_admin` device only. The
response lists `synced_device_ids`: every paired device the
change now applies to. Revoking one device keeps the developer's
grants for the remaining devices; exiting a developer
(`POST /api/developers/:id/exit`, IP admin only) deletes them.

### Client protocol: device-signed requests

Clients (Desktop Authority, CLI, IDE extension) must, per device,
generate an Ed25519 key pair, keep the private key on the device, and
register the public key as `signingPublicKey` (base64url SPKI DER)
alongside the X25519 `publicKey`. For each signed action, send headers:

| Header | Value |
|---|---|
| `X-Device-Id` (or `X-Pangoline-Device-Id`) | registered device id |
| `X-Pangoline-Timestamp` | Unix seconds (accepted within ±300s) |
| `X-Pangoline-Nonce` | fresh random nonce, 8–128 chars `[A-Za-z0-9._-]`; never reuse, including on retries |
| `X-Pangoline-Signature` | base64url Ed25519 signature over the message below |

Signed message (exact bytes, `\n`-joined):

```
pangoline-device-sig-v1
<METHOD>
<path+query>
<sha256hex(raw request body)>
<nonce>
<unix seconds>
```

Node example (stdlib only):

```js
const crypto = require('node:crypto');

function signedHeaders({ deviceId, signingPrivateKey, method, path, body }) {
  const rawBody = JSON.stringify(body);
  const nonce = crypto.randomBytes(16).toString('base64url');
  const timestamp = Math.floor(Date.now() / 1000);
  const message = ['pangoline-device-sig-v1', method, path,
    crypto.createHash('sha256').update(rawBody).digest('hex'),
    nonce, String(timestamp)].join('\n');
  const key = crypto.createPrivateKey({
    key: Buffer.from(signingPrivateKey, 'base64url'), format: 'der', type: 'pkcs8',
  });
  const signature = crypto.sign(null, Buffer.from(message, 'utf8'), key)
    .toString('base64url');
  return {
    rawBody,
    headers: {
      'content-type': 'application/json',
      'x-pangoline-device-id': deviceId,
      'x-pangoline-timestamp': String(timestamp),
      'x-pangoline-nonce': nonce,
      'x-pangoline-signature': signature,
    },
  };
}
// Send rawBody exactly as signed; do not re-serialise after signing.
// On retry (e.g. idempotent publish), sign again with a fresh nonce
// and the same idempotencyKey in the body.
```

Other client-visible changes in this protocol revision:

- `POST /api/tokens/request`: `deviceId` must be the signing device;
  `subjectId` is derived (send it only if it matches, or omit it).
  The response is `{tokenPacket, tokenHash, expiresAt}` — the plain
  signature/claims hash are no longer returned outside the encrypted
  packet; decrypt the packet to get `{claims, signature}`. The claims
  include `displayCode`, the 6-digit code below. Snake-case aliases
  (`app_id`, `device_id`, `diff_hash`, `ttl_sec`) are accepted, and
  the route also accepts a device-signed request with no workspace
  key (the authenticator phone).
- `publish` signals require `idempotencyKey`; the same key with a
  different diff/base/submission/device is `409 IDEMPOTENCY_CONFLICT`.
  Emergency lock/release accept `idempotencyKey` and are idempotent.
- Cross-tenant lookups answer `404 NOT_FOUND`, identical to absent
  ids (no existence oracle). Token verify for another workspace
  answers `403 TOKEN_INVALID`.
- `POST /api/guard/locks/release` body field is `sourceKey`
  (step-up action `guard.lock.release:<sourceKey>`).

### Tokens

`POST /api/tokens/request` (device-signed, with the workspace key or
device-signed alone) checks licence (unless the action is a safety
action), app, and device, then signs claims
`{workspace, app, action, area, subject, device, exp, nonce, diffHash,
displayCode}` with Ed25519 (TTL at most 900 seconds) and encrypts
`{claims, signature}` to the device's X25519 public key (ephemeral
X25519 + HKDF-SHA256 + AES-256-GCM). Only the token hash, scope
summary (area hashed by default), nonce hash, display-code hash,
expiry and state are stored. The receiver decrypts with its device
private key (see `verifyPacket(packet, devicePrivateKey)` in
`src/crypto.js`) and presents `{claims, signature}` to
`POST /api/tokens/verify`, which checks signature, workspace, device
binding, nonce, expiry, and revocation, and marks the token used.
Replay protection depends on the customer side calling verify to burn
the token; an offline verifier can replay within the TTL — keep TTLs
short.

**One app code, never per folder.** An `unlock`/`read`/`edit` code
is scoped to the IP/app per developer, not to a folder, whichever
way it is issued:

- Desktop Authority generates the code, encrypts it to the paired
  phone, and relays ciphertext only:
  `POST /api/codes/desktop {developer_id, device_id, app_id, exp,
  token_hash, code_hash, nonce_hash, packet}` (workspace key or
  `ip_admin` device; `exp` within 30 seconds). The phone fetches it
  device-signed from `GET /api/codes/me` (or
  `GET /api/tokens/desktop-relay/latest`), filtered by `app_id`
  only, and displays the decrypted code.
- Or the phone requests one itself:
  `POST /api/tokens/request {app_id, action: "unlock", device_id}`
  device-signed; the encrypted packet's claims carry
  `{scope: "app", area: "__app__", action: "unlock", app, displayCode, …}`.

Legacy clients may still send `area`/`action` at issue or fetch
time; both are accepted and normalised away (stored scope is the
`__app__` sentinel with action `unlock`), so changing folder never
resets, narrows, or hides the code. Issue requires only that the
developer holds at least one folder grant for the app
(`403 GRANT_DENIED` otherwise; `ip_admin` bypasses). Publish/submit
token packets keep their exact area + action, unchanged.

**6-digit code entry.** The developer types the phone code into
the IDE/CLI, which names the folder to open:

```http
POST /api/tokens/verify-code
{ "device_id": "<paired IDE device>", "app_id": "shop",
  "area": "src/payments/checkout", "action": "unlock", "code": "123456" }
→ 200 { "ok": true, "scope": "app", "app_id": "shop",
        "developer_id": "alice", "device_id": "ide-alice",
        "area": "src/payments/checkout", "action": "unlock",
        "granted_folders": [ { "area": "src/payments/**",
                               "access": "edit", "app_id": "shop" } ] }
```

`app_id` is optional, but when sent it must match the app the code
was issued for (`403 APP_MISMATCH`); `action` defaults to `unlock`
and must be `unlock`, `read`, or `edit`. The caller signs as the
paired IDE device (workspace-key-only and `ip_admin`-for-a-named-IDE
calls are kept for Desktop); the authenticator itself cannot verify.
The backend checks the code belongs to that developer's paired
phone, then that a grant for the code's app covers the requested
folder and action (`read-only`: `unlock`/`read`; `edit`:
`unlock`/`edit`/`submit`), and burns the code once: replay answers
`409 CODE_REPLAY`, expiry `410 CODE_EXPIRED`. The success response
lists every granted folder for the app, so the IDE opens the rest
of them on this one verification. An ungranted-folder or wrong-app
attempt is refused **without burning** the code — the same code
still opens a granted folder — but it counts toward the lock, as
do wrong codes (`403 CODE_INVALID`). **2 wrong attempts lock the
code and the developer's code verification for 5 minutes**
(persisted `locked_until`; `403 CODE_LOCKED` with
`attempts_remaining`, `locked_until`, and `retry_after_seconds`;
attempt 1 leaves `attempts_remaining: 1`). Even the correct code
is refused during the lock; after it expires a new code can
verify. The digits travel only inside
the encrypted packet and the verify request; the database holds a
hash bound to the token.

The signer sits behind a `SignerProvider` interface: `SoftwareSigner`
today (Ed25519 key encrypted at rest), `Pkcs11Signer` as the HSM-ready
stub that fails closed. The public key is at `GET /api/signer/public-key`
so customer-side verifiers can pin it.

### Signals

`fetch_authorisation`, `submit`, `senior_pass`, `senior_reject`,
`publish`, `deploy_health`, and `alert` signals route with hashes
only, device-signed as above. Rules enforced here:

- No self-approval: `senior_pass`/`senior_reject` need a prior `submit`
  and a different device **and** developer than the submitter.
- Senior pass is a role: the approver device must be `senior` or
  `ip_admin`, and authenticator devices cannot route signals at all.
  Developer devices may send `fetch_authorisation`, `submit` (own)
  and `alert` only; senior also submits own and approves/rejects.
- Stale base / moved diff returns the item to review
  (`state: "returned_to_review"`).
- Publish is `ip_admin`-only (senior/developer publish answers
  `403 ROLE_DENIED`, with or without the workspace key) and needs
  an approved senior pass and a mandatory
  `idempotencyKey`; retries and concurrent duplicates return the same
  signal, never a second publish. Fetch authorisation and publish
  return a signed authorisation for the customer-side connector.
- Per-server acknowledgements via `POST /api/signals/:id/ack`; partial
  acknowledgement is shown plainly, never assumed complete.
- A `publish` signal may carry `publishCommit`; it is recorded on the
  submission relay row so the developer's status query can show it.

### Submission relay (Desktop review queue)

VS Code/CLI push → this relay → Desktop Authority queue → senior
approval → Desktop publishes. The developer PC encrypts the packet
zip (`submission.json` + changed files) before upload:

- key = HKDF-SHA256(ikm = UTF-8 workspace key, salt = UTF-8
  `workspaceId`, info = `pangoline-submission-packet-v1`, 32 bytes)
- ChaCha20-Poly1305, 12-byte random nonce, AAD = UTF-8 `submissionId`
- `packet` is `{alg: "chacha20-poly1305", nonce, ciphertext}` with
  nonce/ciphertext in standard base64; ciphertext is
  ciphertext‖16-byte tag, capped at 10 MB decoded.

```http
POST /api/submissions            (workspace key + device-signed)
{ "submissionId": "…", "appId": "shop", "message": "edit route",
  "areas": ["apps/backend/src/api"], "diffHash": "…", "baseHash": "…",
  "packet": { "alg": "chacha20-poly1305", "nonce": "…", "ciphertext": "…" } }
→ 201 { "submission": { submissionId, appId, submitterDeviceId,
        developerId, message, areas, diffHash, baseHash,
        state: "in_review", publishCommit: null, hasPacket: true,
        createdAt, updatedAt } }
```

Identity comes from the signing device (authenticator devices are
refused; developer and senior submit their own granted work).
Each area must be edit-granted to the developer for that app,
reusing the token-issue grant logic: `ip_admin` devices bypass, and a
non-authenticator device with no grants configured keeps the
existing workspace-key flow; once grants exist, read-only or
ungranted areas answer `403 GRANT_DENIED`. `message` is optional
queue routing metadata (plain text, max 280 chars); the full message
rides inside the encrypted packet. Re-uploading the same
`submissionId` + `diffHash` from the same device returns the
existing row (`200`, `idempotent: true`); a different `diffHash`
answers `409 SUBMISSION_CONFLICT`. Upload also ensures the `submit`
signal (`in_review`) the senior-pass flow keys off, so no separate
submit signal is needed.

Desktop/queue side (workspace key alone is the IP-admin Desktop;
senior/ip_admin signatures see the queue, a developer signature
sees only its own, an authenticator signature is refused):

- `GET /api/submissions` — queue list, metadata only (never
  ciphertext/nonce), newest first; optional `state` / `appId`
  filters.
- `GET /api/submissions/:submissionId/packet` →
  `{submission, packet: {alg, nonce, ciphertext}}` for Desktop to
  decrypt with the workspace key. After acknowledgement the
  ciphertext is gone and this answers `410 PACKET_NOT_AVAILABLE`.
- `POST /api/submissions/:submissionId/ack` — Desktop has the
  packet: ciphertext is deleted from the relay, state unchanged,
  acking twice is a no-op success.

Developer side: `GET /api/submissions/:submissionId/status`
(device-signed; developer own submission only, `404` otherwise
with no existence oracle; senior/ip_admin and the workspace key
alone read any submission in the workspace) →
`{submissionId, state, publishCommit, updatedAt}`. State follows the
signal log: `in_review` → `approved` (senior_pass) / `rejected`
(senior_reject) / `published` (publish, with `publishCommit` when
the publish signal carries it); a stale-base or moved-diff decision
returns it to `returned_to_review`. Packets purge with the signals
under the retention window above.

### Fetch-request relay (granted folders to VS Code)

The developer never downloads code directly from the repo and
holds no repo token. After the phone code verifies on the IDE
device, the IDE requests its granted folders and Desktop
prepares the packet:

```http
POST /api/fetch-requests         (device-signed IDE only)
{ "app_id": "shop", "folders": ["src/billing", "src/payments/**"] }
→ 201 { "id": "…", "folders": [...], "state": "pending", ... }
GET  /api/fetch-requests         (workspace key, Desktop queue)
→ pending requests with developer_id, device_id, app_id, folders,
  and the PC's x25519 public_key
POST /api/fetch-requests/:id/packet   (workspace key, Desktop)
{ "packet": { "alg": "x25519-chacha20-poly1305",
              "ephemeral_public_key": "…", "nonce": "…",
              "ciphertext": "…" } }
→ 200 { "state": "ready", ... }
GET  /api/fetch-requests/:id     (device-signed, own request only)
→ state + packet when ready
POST /api/fetch-requests/:id/ack (device-signed, own request only)
→ ciphertext deleted, state "delivered"
```

Every requested folder is grant-checked for that
developer/app, and a `code_verified` activity for that device
within the last 120 seconds is required (`403 CODE_REQUIRED`
otherwise; `403 GRANT_DENIED` for an ungranted folder). Requests
expire in 10 minutes (`expired`, ciphertext wiped). The packet
is a zip of exactly the granted folders, sealed by Desktop to
the requesting PC's X25519 key: ephemeral X25519, key =
HKDF-SHA256(ikm = shared, salt = ephemeral raw public,
info = `pangoline-fetch-packet-v1`), ChaCha20-Poly1305,
AAD = fetch request id; ciphertext capped at 25 MB decoded.
The backend stores ciphertext only — no plain code, no plain
files. Activity records `fetch_requested` / `fetch_delivered`.

### Emergency lock

`POST /api/emergency-lock` (device-signed, reason + server ids) creates
a lock signal with pending per-server acks;
`POST /api/emergency-lock/release` requires a reason, is idempotent by
`idempotencyKey`, and is a safety action, never licence-blocked
(workspace: device signature; operator: step-up for that workspace).
Enforcement (session revoke, area lock, quarantine) happens
customer-side; this service routes the command and records acks.

### Audit anchors

`POST /api/audit/anchor {chainHead, seq?}` appends a per-workspace
hash-chain head; sequence must be monotonic. Anchors are retained
beyond the metadata retention window.

### Operator admin, step-up, audit, key rotation

Operator login (`POST /api/admin/login`) returns a bearer session
token (8 hours; only its hash is stored; no cookies). Changing the
operator password (env) revokes all sessions and step-up tokens.
Sensitive operations need a step-up token from
`POST /api/admin/step-up {password, action}`, bound to the exact
action string, valid 5 minutes, single use, sent as `X-Step-Up`:
workspace create/revoke/rotate-key, licence decide, device repair,
operator emergency release, guard lock release, retention purge.

Every operator action is recorded in an operator audit log
(`GET /api/admin/audit`, operator only): login, workspace
create/revoke/rotate, licence decisions, device repair, emergency
release, lock release, retention purge, password rotation. Security
Test runs add `security_test.start` / `security_test.complete` /
`security_test.failed` entries for every runner (operator, workspace
key, or signed device), with the actor, workspace, target and counts
— never test-account credentials.

Workspace API keys are shown exactly once at creation and rotation;
only the hash is stored. Rotation:
`POST /api/workspaces/:id/rotate-key` — operator + step-up, or the
workspace itself with its current key plus a device signature. The
old key stops working immediately. Workspace keys are
tenant-isolated; cross-tenant access answers 404 (alerted, deduped).

### Admin UI

`/` serves a single-page Backend Admin (vanilla JS, wired to the API):
Overview, Workspaces & licences, Licence renewal queue, Token packets
(hash/state only), Routing signals, Alerts & emergency, Security Test
(runs table with target/status/counts, click a run for its results),
Audit anchors, Settings (security floors locked), and Help. The session token lives
in `sessionStorage`; put the admin UI behind your own network controls
in addition to TLS.

## API summary

All API routes are under `/api`, JSON in/out, errors as
`{error: {code, message, rule?}}`, rate-limited per
workspace/operator/client IP, body size capped. `GET /health` is
public and returns no data. "Signed" = device-signed request (above).

| Route | Auth | Purpose |
|---|---|---|
| `GET /health` | public | Liveness, no data |
| `POST /api/admin/login` | — | Operator login → bearer session token |
| `POST /api/admin/step-up` | operator | Action-bound step-up token |
| `GET /api/admin/audit` | operator | Operator audit log |
| `POST /api/admin/retention/purge` | operator + step-up | Purge metadata past retention |
| `POST /api/workspaces` | operator + step-up | Create workspace, API key shown once |
| `GET /api/workspaces` | operator | List workspaces and licence states |
| `POST /api/workspaces/:id/revoke` | operator + step-up | Revoke a workspace |
| `POST /api/workspaces/:id/delete-demo` | operator + step-up | Delete a labelled demo workspace only (real workspaces are revoked, never deleted) |
| `POST /api/workspaces/:id/rotate-key` | operator + step-up, or workspace + signed `ip_admin`, safety | Rotate workspace key, shown once |
| `GET /api/licence/state` | workspace, or operator + `?workspaceId=` | Licence state |
| `POST /api/licence/renew-request` | workspace, safety | Request renewal |
| `GET /api/licence/renewals` | operator (or own, workspace), safety | Renewal queue |
| `POST /api/licence/decide` | operator + step-up | Approve/reject renewal |
| `POST /api/apps`, `GET /api/apps` | workspace (signed caller must be `ip_admin` to create; GET: or operator) | App routing registry (IP-admin workspace management) |
| `POST /api/devices/register`, `GET /api/devices` | register: workspace (signed caller `ip_admin`); list: workspace, signed senior/`ip_admin`, or operator | Device registry (X25519 + Ed25519 public keys, role, kind); first enrolment only |
| `GET /api/activity` | workspace, or signed senior/`ip_admin` (IDE/Desktop) | Hash-only activity log, filterable |
| `GET /api/rbac/permissions` | operator, workspace, or signed device | RBAC matrix + caller role/permissions |
| `POST /api/devices/:id/repair` | operator + step-up | Approve key replacement / re-pair revoked device |
| `POST /api/pairing-codes` | workspace, or signed `ip_admin` device | Issue one unified pairing code per developer, no kind selector (shown once, hash stored) |
| `GET /api/pairing/pending` | workspace, or signed `ip_admin` device | Pairing queue: `issued` slots + `pending_approval` devices with fingerprint/grants/`remaining_kinds` |
| `POST /api/pairing/redeem` | pairing code | Redeem one authenticator or one IDE slot into `pending_approval`; same-kind replay `409`; identity/grants/app from the pairing record |
| `GET /api/pairing/:id/status` | signed (that device) | Pairing state: `pending_approval` / `active` / `rejected` |
| `POST /api/pairing/:id/approve`, `POST /api/pairing/:id/reject` | workspace, or signed `ip_admin` device | Activate waiting device(s) + developer/app grants, or reject (burns remaining slot if nothing approved) |
| `GET /api/devices/me/grants` | signed (active device) | Own IP-admin-issued folder grants |
| `POST /api/grants`, `DELETE /api/grants` | workspace, or signed `ip_admin` device | Issue/remove a developer+app folder grant, applied to all the developer's devices |
| `POST /api/devices/:id/revoke` | workspace, or signed (self, or `ip_admin`), safety | Revoke a device (developer grants stay for remaining devices) |
| `POST /api/developers/:id/exit` | workspace, or signed `ip_admin`, safety | Revoke all of a developer's devices and delete their grants |
| `GET /api/signer/public-key` | public | Ed25519 signer public key |
| `POST /api/codes/desktop` | workspace, or signed `ip_admin` | Relay a Desktop-generated app code packet (ciphertext + hashes only) to the developer's paired phone |
| `GET /api/codes/me`, `GET /api/tokens/desktop-relay/latest` | signed authenticator | Latest app code packet for this phone (filter by `app_id` only; legacy `area`/`action` ignored) |
| `POST /api/tokens/request` | workspace + signed, or signed alone | Issue encrypted token packet to the signing device (app code for unlock/read/edit; exact area for publish/submit) |
| `POST /api/tokens/verify-code` | workspace, or signed IDE (same developer), safety | Verify the 6-digit app code for the requested folder, burn it once, return `granted_folders`; 2 wrong attempts lock verification 5 minutes (`CODE_LOCKED` + `locked_until`/`retry_after_seconds`) |
| `POST /api/tokens/verify` | workspace, safety | Verify and burn a presented token |
| `POST /api/tokens/:hash/revoke` | workspace or operator, safety | Revoke a token |
| `GET /api/tokens` | operator or workspace, safety | Token hashes/state only (area hashed) |
| `POST /api/signals` | signed (workspace key optional) | Route a signal (RBAC rules above; publish `ip_admin`-only) |
| `GET /api/signals`, `GET /api/signals/:id` | operator or workspace, or signed (senior/`ip_admin` queue; developer/phone alerts only), safety | Signal state, filterable |
| `POST /api/signals/:id/ack` | workspace or operator, safety | Per-server acknowledgement |
| `POST /api/submissions` | signed (workspace key optional) | Upload own encrypted submission packet to the Desktop queue (ciphertext only, grant-checked, idempotent) |
| `GET /api/submissions` | workspace, or signed (senior/`ip_admin` queue; developer own only) | Queue list, metadata only, newest first |
| `GET /api/submissions/:submissionId/packet` | workspace (signed caller `ip_admin`) | Download packet ciphertext for Desktop decrypt (`410` after ack) |
| `POST /api/submissions/:submissionId/ack` | workspace (signed caller `ip_admin`) | Acknowledge download; deletes ciphertext, state unchanged |
| `GET /api/submissions/:submissionId/status` | workspace, or signed (senior/`ip_admin` any; developer own only) | `{submissionId, state, publishCommit, updatedAt}` |
| `POST /api/fetch-requests` | signed IDE only | Request all granted folders after a phone code verified on this device within 120s (`403 CODE_REQUIRED` / `GRANT_DENIED`); pending, 10-minute expiry |
| `GET /api/fetch-requests` | workspace (signed caller `ip_admin`) | Desktop queue: pending fetch requests with developer/device/app/folders + PC x25519 `public_key` |
| `POST /api/fetch-requests/:id/packet` | workspace (signed caller `ip_admin`) | Upload Desktop-sealed granted-folders packet (ciphertext only, 25 MB cap) → `ready` |
| `GET /api/fetch-requests/:id` | signed IDE, own request only | State + packet when ready (`404` for another device) |
| `POST /api/fetch-requests/:id/ack` | signed IDE, own request only | Acknowledge import; deletes ciphertext → `delivered` |
| `POST /api/emergency-lock` | workspace + signed, safety | Emergency lock command |
| `POST /api/emergency-lock/release` | workspace + signed (safety), or operator + step-up + `workspaceId` | Release, idempotent |
| `GET /api/emergency-lock` | workspace, or operator + `?workspaceId=`, safety | Lock state and acks |
| `POST /api/audit/anchor` | workspace, safety | Append audit hash anchor |
| `GET /api/audit/anchors` | operator or workspace, safety | List anchors |
| `GET /api/status` | operator | Counts only |
| `GET /api/settings` | operator | Floors, limits, retention, signer, guard status |
| `GET /api/guard/status` | operator | Pangoline guard: route coverage, modes, floors, canary, locks |
| `POST /api/guard/locks/release` | operator + step-up, safety | Release a canary/unusual-access source lock (`sourceKey`) |
| `POST /api/security-test/runs` | operator, workspace (legacy IP-admin Desktop), or signed `ip_admin`/`senior`/`developer` IDE/Desktop device | Start a deterministic Security Test run (`202`, poll the run); authenticator phones and role-less devices denied; every run logged with its actor |
| `GET /api/security-test/runs` | same | List runs in the caller's scope (operator all or `?workspaceId=`; `ip_admin`/`senior`/workspace key: workspace runs; `developer`: own runs only), newest first, `?limit=` 1–500 (default 100) |
| `GET /api/security-test/runs/export` | same | Export the run log in the caller's list scope: `?format=json` (default) or `?format=csv`, `?limit=` up to 1000 |
| `GET /api/security-test/runs/:id` | same, scope-checked | Run + all results so far (`404` outside the caller's scope) |
| `GET /api/security-test/runs/:id/report` | same, scope-checked | `{runId, format:"markdown", markdown}` |

### Security Test

Deterministic probes only — no LLM, no AI service, no API key
(`src/security-test.js`). The caller must send `authorized: true`
(only test targets you own or are authorised to test), otherwise
`400 AUTHORIZATION_REQUIRED`.

- **URL target** (`{targetType:"url", url, authorized:true}`):
  real HTTP probes from this backend. There is one profile only,
  **Deep deterministic** (`profile:"deep-deterministic"`; omitting
  `profile` defaults to it, and the removed `safe-baseline` /
  `full-deterministic` values are rejected with `400`): baseline
  checks (transport/TLS, security headers, cookie flags, CORS,
  methods, exposed paths, directory listing, error disclosure),
  12 class-level probes (reflected XSS, SQLi error, SSTI,
  traversal, command injection, open redirect, SSRF parameter,
  host-header, cache poisoning, CRLF, GraphQL introspection,
  admin surface) and 120 deep checks — 193 planned incl. the 7
  manual, all features enabled by default. A generic URL cannot
  run the library catalogue's 464 entries (60 distinct probe
  implementations) — that needs the app's
  own deterministic control endpoint or source — so results are
  labelled `instance`/`class`/`deep`/`engine` and never presented
  as catalogue coverage. Phases, reported in the run's `phase`
  field as they run: `baseline`, `class-probes`,
  `discovery` (same-origin crawl depth 2, cap 40 pages; forms/API
  inventory, login/admin/OpenAPI/.well-known/backup/source-map,
  mixed content, SRI, content discovery, tech fingerprint,
  JS secret mining in same-origin script bodies — pattern name +
  script path only, placeholder values ignored, never the matched
  value; image anomaly probe — bytes after the PNG IEND chunk, an
  appended ZIP signature; subdomain-takeover CNAME check over a
  fixed label list on the target's parent domain, real DNS,
  inconclusive for IP targets),
  `injection` (per-parameter, cap 12, baseline-diff: XSS, SQLi
  error + boolean, SSTI, traversal, command injection, open
  redirect, SSRF, CRLF, NoSQL, LDAP/XPath, prototype pollution,
  mass assignment), `auth-session` (login CSRF/autocomplete/
  cookie flags, CSRF enforcement — a form token's shape plus an
  invalid-token submission that must be rejected, logout, reset
  enumeration shape, login rate limit with a clearly fake
  username, session fixation, cookie scope), `access-control`
  (IDOR/BOLA + unauthenticated object access, WebSocket handshake
  from a foreign Origin), `business-logic` (cart-level only — payment/order-
  confirm endpoints are never submitted: negative quantity,
  price/coupon/currency tamper, product-id tamper),
  `api-graphql-jwt` (GraphQL depth/alias-batch/field suggestion,
  JWT alg/exp/kid + alg=none probe, CORS null/subdomain/
  preflight, authenticated cache + Vary), `transport-cache`
  (HSTS strength, CSP directives, COOP/COEP/CORP,
  X-Permitted-Cross-Domain-Policies, cookie prefixes),
  `advanced` (27 checks: missing-2FA surface + 2FA verify
  invalid/empty/common-code and throttling probes; OAuth/OIDC
  discovery grant/PKCE posture, redirect_uri allow-list and
  state/PKCE enforcement probes; SAML metadata signing posture
  and unsigned-assertion rejection at the ACS; login account
  enumeration, known test username vs clearly fake username;
  HTTP request-smuggling indicators — raw single-connection
  CL+TE / duplicate Content-Length / obfuscated
  Transfer-Encoding probes, labelled indicators because
  front/back-end desync cannot be proved from one origin;
  cache deception via static-extension suffixes on
  private-shaped paths and cache poisoning via unkeyed-header
  reflection into cacheable responses, both labelled
  indicators; header-override admin access
  (X-Original-URL/X-Rewrite-URL/X-Forwarded-For trust); HTTP
  parameter pollution on the cart form; OSINT/cloud exposure —
  cloud-storage references in pages/scripts (the bucket itself
  is outside the authorised origin and is never fetched),
  instance-metadata paths served through the web origin,
  harvestable staff e-mail/phone counts (values never stored),
  SPF/DMARC DNS posture; stored XSS via a harmless marker on
  comment-shaped forms, DOM-XSS source-to-sink and unchecked
  postMessage listener shapes in same-origin/inline scripts;
  GraphQL sensitive-field authorisation, mutation-over-GET and
  error disclosure; business race — parallel coupon
  double-apply, Idempotency-Key replay, checkout step-skip
  success states, quantity/amount boundary values, cart-level
  only, payment/order-confirm endpoints are never submitted).
  Where a surface is absent (no OAuth/SAML/2FA/GraphQL/cart/
  comment form, no test account, IP target for DNS) the row is
  `inconclusive` with the reason, never a pass. And
  `abuse-limits` (race shape, general rate limit, upload
  rejection, webhook signature, external engines). Caps: 900
  built-in requests, concurrency 3, pacing, 5 s per request,
  ~60 min soft deadline cap (built-in phases plus the
  2700 s external-engine budget below; a responsive target
  finishes far sooner, skipped phases are listed
  inconclusive). Evidence is request line + status + marker;
  bodies are never stored.
- **Test accounts** (URL runs only): optional
  `testAccounts: [{label?, username, password, loginUrl?}]`,
  max 2; `loginUrl` must be same-origin with the target.
  Rejected with `400` for GitHub runs. Credentials
  are held only in job memory, used for generic form/JSON login,
  IDOR/BOLA, session-fixation, authenticated-cache, login-
  enumeration (username only, one wrong-password attempt) and
  advanced cart/comment probes,
  and cleared after the run — never stored in the DB, results,
  report, audit log or logs, and never passed to external
  engines. Without 2 logged-in accounts, IDOR/BOLA is
  `inconclusive` with the reason stated.
- **External engines** (all enabled by default):
  httpx, katana, ffuf, Nuclei, dalfox, sqlmap, commix, nikto,
  OWASP ZAP and Nmap each run as a **separate external process**
  when their binary
  is configured (`PANGOLINE_HTTPX_BIN`, `PANGOLINE_KATANA_BIN`,
  `PANGOLINE_FFUF_BIN`, `PANGOLINE_NUCLEI_BIN` +
  `PANGOLINE_NUCLEI_TEMPLATES`, `PANGOLINE_DALFOX_BIN`,
  `PANGOLINE_SQLMAP_BIN`, `PANGOLINE_COMMIX_BIN`,
  `PANGOLINE_NIKTO_BIN`, `PANGOLINE_ZAP_BIN`, `PANGOLINE_NMAP_BIN`) or auto-detected
  in `/usr/local/bin`, `/usr/bin`, `$PANGOLINE_PENTEST_BIN_DIR`,
  or (dev mode) `~/workspace/tools/pentest/bin`. **In Docker all
  of them are already installed** in the image under `/opt/pentest`
  and the `PANGOLINE_*_BIN` variables (plus
  `PANGOLINE_PENTEST_BIN_DIR=/opt/pentest/bin` and
  `PANGOLINE_NUCLEI_TEMPLATES=/opt/pentest/nuclei-templates`) are
  preset — no operator install or runtime download. Outside
  Docker the operator installs the engines and sets the same
  variables. Each engine is scoped to the authorised target; injection
  engines (sqlmap/commix) test every discovered parameter (bounded,
  default 8), at raised rates for a complete
  real test (discovery/fuzz engines 50 req/s; Nuclei 150 req/s,
  concurrency 25 — Nuclei's own defaults, so the full
  ~11.5k-template tree finishes instead of timing out partial;
  host-error skipping disabled so a run cannot silently skip
  the target and still look complete) and time-capped per
  engine (Nuclei 900 s), with an overall external-engine
  budget (default 3960 s, the sum of the per-engine caps,
  `PANGOLINE_EXTERNAL_ENGINE_BUDGET_MS`). Results are
  labelled `engine:<tool>` and say plainly whether the engine
  ran; an absent engine is an `inconclusive` row naming the tool,
  never a fake pass. The Docker image carries the **full** Nuclei
  template library (pinned tag below; the exact template count is
  recorded at build time in
  `/opt/pentest/nuclei-templates-count.txt`) and points Nuclei at
  it; the runner's own exclusions (`intrusive,dos,fuzz` tags) and
  per-engine time caps still apply, so a run that hits its cap is
  reported as partial/timed out, never as a completed full-library
  pass. Per-run `engineOptions` expose Nuclei tag/exclude-tag/
  severity filters (eligible count recomputed under the filter),
  sqlmap level (default 3)/risk (default 2)/dbms, commix level
  (default 2), ZAP policy and Nmap top-ports. ffuf uses the
  bundled SecLists common-paths wordlist (4,751 words,
  `engines/wordlists/common-paths.txt`, count reported) unless
  `PANGOLINE_FFUF_WORDLIST` overrides it. OWASP ZAP 2.17.1 is
  installed headless in the image and driven by an Automation
  Framework plan (context scoped to the authorised origin, spider,
  passive wait, active scan with explicit policy strength/threshold;
  authenticated via the test-account session cookie/bearer injected
  by replacer when a login succeeded — the password is never
  written anywhere); its alerts are parsed from that report,
  deduped by plugin id + URL path, and the `engine:zap` row
  states the result plainly (a timed-out scan is partial and its
  summary stays `inconclusive`). Engine findings are deduped
  within each engine and across engines by normalised
  title/path, capped at 50 emitted rows per engine with the
  overflow stated. No tool code — GPL tools
  included — is merged or copied into Pangoline; the image ships
  every engine's licence text in `/opt/pentest/licenses` and the
  GPL tools' corresponding source in `/opt/pentest/src`. See
  `THIRD-PARTY-NOTICES.md` for the licence table and GPL source
  offer.

  | Tool (pinned in Docker image) | Licence | Used how |
  |---|---|---|
  | Nuclei 3.11.1 + templates v10.5.4 (full library) | MIT | external process, full template tree at `/opt/pentest/nuclei-templates` |
  | httpx 1.13.1 / katana 1.9.0 / ffuf 2.3.0 / dalfox 2.13.2 | MIT | external process |
  | OWASP ZAP 2.17.1 (headless + JRE) | Apache-2.0 | external process at `/opt/pentest/zap/zap.sh`, driven by Automation Framework plan (`-cmd -autorun`, spider + active scan, authenticated when test account supplied) |
  | sqlmap 1.10.12 / commix 4.2 / nikto 2.6.1 | GPL (nikto databases: official-package terms, see notices) | external process only, no code copied; corresponding source in `/opt/pentest/src` |
  | Semgrep 1.190.0 (CE engine) | LGPL-2.1-or-later | external process, original Pangoline rules (45) — Semgrep-maintained registry rules are internal-use-only and are not bundled |
  | gitleaks 8.30.1 | MIT | external process, default rules, redacted output |
  | trufflehog 3.101.0 | AGPL-3.0 | external process only, verification off; corresponding source in `/opt/pentest/src` |
  | trivy 0.77.0 | Apache-2.0 | external process, vuln/secret/misconfig, offline DB cache in image |
  | bandit 1.9.4 | Apache-2.0 | external process, 82 test ids |
  | ESLint 10.17.0 + eslint-plugin-security 4.2.1 + @typescript-eslint/parser 8.77.0 + TypeScript 5.9.3 | MIT / Apache-2.0 | external process, all 15 plugin rules over JS/TS, bundled config only |
  | Nmap (Debian bookworm package) + SecLists common-paths wordlist | NPSL / MIT | external process, service/version + safe scripts on authorised host; wordlist bundled in `engines/wordlists/` |
  | Built-in deep checks | Pangoline original | method-class ideas only, attributed in code |
- **GitHub target** (`{targetType:"github", repo:"owner/name",
  files:[{path, content}], authorized:true}`): deep static scan,
  **172 planned checks** (coverage row + 157 built-in SAST rules incl. taint
  source-to-sink, auth/IDOR, business logic, crypto, secrets,
  backdoor, config/IaC, dependencies + lockfile, **6
  code-scanning engine summary rows**, + 7 manual), evidence
  path:line. The engines — **Semgrep** (original Pangoline rules,
  45, counted at runtime; the Semgrep-maintained registry/
  community rules are internal-use-only under the Semgrep Rules
  License v1.0 and are **not bundled** — an operator may mount a
  rule pack they have the right to use via
  `PANGOLINE_SEMGREP_RULES`), **gitleaks** (default rules, count
  not exposed by the binary), **trufflehog** (credential
  detectors, count not exposed; **verification off**, no
  credential is ever sent to a provider), **trivy**
  (dependency vulns + secrets + IaC misconfig, offline DB/checks
  cache from the image, DB date stated per run; check count not
  exposed), **bandit** (82 test ids, Python files only) and
  **ESLint + eslint-plugin-security** (all 15 rules, JS/TS via
  @typescript-eslint/parser) — each run as a **separate external process** over a
  private tmp copy of the supplied files (deleted after the run;
  engine-suppression files such as `.semgrepignore`/
  `.gitleaks.toml`/`.trivyignore` in the repo are not
  materialised for the engines), configured by
  `PANGOLINE_SEMGREP_BIN`/`_RULES`, `PANGOLINE_GITLEAKS_BIN`,
  `PANGOLINE_TRUFFLEHOG_BIN`, `PANGOLINE_TRIVY_BIN`/
  `_TRIVY_CACHE_DIR`, `PANGOLINE_BANDIT_BIN`,
  `PANGOLINE_ESLINT_BIN`/`_ESLINT_CONFIG`, or auto-detected
  (`/opt/pentest`, `/usr/local/bin`, `/usr/bin`, dev-mode
  `~/workspace/tools/pentest/bin`); **in Docker all are installed
  and preset**. Findings are merged and **deduped across engines
  by path:line + normalised issue**, capped at 50 emitted rows
  per engine with duplicates/overflow stated; matched secret/code
  text from engine output is dropped by the parsers and never
  stored. An absent, timed-out, unparseable or not-exercised
  engine is an `inconclusive` summary row, never a fake pass.
  Engine finding rows are extra rows on top of the 172 planned,
  so `progress.total` may grow during a run. Desktop fetches the
  files with its own GitHub connection and a token sent with
  supplied files is refused. The backend UI (**Test GitHub
  code**, operator only) may instead name a repo
  (`{targetType:"github", repo:"owner/name", authorized:true}`,
  repo URL also accepted): public repos fetch unauthenticated,
  private repos take a run-only `githubToken` held in job memory,
  sent only to api.github.com and cleared after the run — never
  stored, logged or audited. Contents are never stored, and
  evidence is path + line + rule only. Caps: 2000 files, 512 KB per file (lockfiles 8 MB),
  32 MB total, with a files-scanned/total coverage row;
  per-engine time caps (120–240 s) under a 900 s
  code-engine budget (`PANGOLINE_CODE_ENGINE_BUDGET_MS`).
- Every run lists the catalogue's 7 manual/external methods as
  `manual` (uncovered), never as passes. Result statuses:
  `finding` / `blocked` / `inconclusive` / `manual`, each with
  `checkId, category, title, severity, level, evidence,
  remediation, engineStats` (`engineStats` is set only on engine
  summary rows, `null` elsewhere). Evidence carries status codes, header names and
  file paths only — response bodies and matched secret text are
  never stored. The stored target for a URL run is origin + path
  (query strings can carry secrets).
- SSRF guard: the hostname is resolved and every address checked
  before connecting; private/loopback/link-local/reserved ranges
  are refused (`400 SSRF_BLOCKED`) unless the backend is in
  explicit dev mode (`PANGOLINE_DEV_MODE=1`, optionally
  `PANGOLINE_DEV_LAN=1`), and cloud metadata addresses are refused
  always. Connections are pinned to a validated address (Host and
  TLS servername carry the real hostname, certificates verified),
  redirects are re-validated per hop (max 3, base request only),
  per-request timeout 5 s, concurrency 3, request cap 900
  built-in requests plus rate-capped external engines,
  response cap 256 KB.
- Runs are asynchronous: `POST` returns `202 {run}` with
  `status:"running"`, `progress:{done,total}` and `phase`
  (string or null; the current/last phase name); poll
  `GET /api/security-test/runs/:id` until `status` is `complete`
  or `failed`. `progress.total` starts as the planned estimate
  and may grow (e.g. external-engine findings); at completion
  `progress.done == progress.total == results.length`. `counts` is `{finding, vulnerability, blocked, inconclusive,
  manual, libraryEvidence, total, listedChecks, builtInChecks,
  engineChecksRun, engineMatched, engineBlocked, totalChecks,
  totalIsMinimum}` (`vulnerability` is the plain-words alias of
  `finding`; `libraryEvidence` counts library-catalogue evidence
  rows, of which this runner emits none, so it is 0; `total` and
  `listedChecks` are the listed result rows). The same counts are
  persisted on the run row (`counts_json`) at completion and at
  failure.
- **Full check counts.** Each engine summary row carries
  `engineStats: {engine, label, unit, run, matched, blocked,
  partial, counted, ran, excludedFromTotal, note}` — how many
  templates/rules/paths that engine actually ran, matched and
  blocked/no-match. `run`/`matched`/`blocked` are integers or
  `null` (not determinable, never invented). Nuclei counts
  eligible templates (tree minus `intrusive`/`dos`/`fuzz`-tagged)
  only on a completed scan; a timed-out/truncated scan is
  `partial` with `run: null`. ffuf counts wordlist paths tried,
  nikto its reported items checked, dalfox one parameter test,
  sqlmap/commix one test per parameter tested, Nmap top-ports scanned, Semgrep its rule files, bandit 82 test ids
  enabled, ESLint 15 rules. ZAP/gitleaks/trufflehog/trivy do not
  expose a rule count, so they are `counted: false`; httpx/katana
  are fingerprint/discovery (`excludedFromTotal: true`), not
  vulnerability checks. `totalChecks = builtInChecks` (non-engine
  rows: 183 URL / 166 GitHub) `+ engineChecksRun` (counted engines
  only); `totalIsMinimum: true` ("at least") when an engine that
  ran was partial or uncounted. Absent/not-exercised engines do
  not force a minimum. Runs recorded before `engineStats` existed
  return `engineStats: []` on the run and a minimum total. The run
  view also carries `engineStats` (summary rows, result order);
  the markdown report shows the split plus a per-engine table,
  and CSV export adds `built_in_checks, engine_checks_run,
  engine_matched, engine_blocked, total_checks, total_is_minimum`.
- **Run log.** Every run, whoever started it, is persisted with
  workspace, actor (`actorId`/`actorName`/`actorRole`/
  `actorDeviceId`, plus `createdBy`; derived from the
  authenticated identity — operator session, workspace key as
  `ip_admin`, or the signing device's developer/role — never from
  the request body), target type and target (URL origin+path or
  `owner/name`), profile, `startedAt`/`completedAt`, status,
  counts, requests made, and the start request's source IP and
  user-agent. The source IP is proxy-aware: `X-Forwarded-For` is
  honoured only from a configured trusted proxy
  (`PANGOLINE_TRUST_PROXY`, first untrusted hop wins), so a caller
  cannot spoof the recorded IP with its own header. Completion
  and failure update the row and add `security_test.complete` /
  `security_test.failed` operator-audit entries (start adds
  `security_test.start`). Test-account passwords are never in the
  run row, results, audit detail, export or logs (verified by a
  DB/WAL scan in the tests).
- **Who sees which runs** (list, detail, report and export all
  enforce the same server-side scope): operator — all runs, or
  one workspace with `?workspaceId=`; `ip_admin`, senior and the
  workspace key alone — all runs in their workspace; developer —
  only their own runs (another developer's run is `404`, no
  existence oracle). Authenticator phones and role-less legacy
  devices can neither run nor read. A signed device presenting
  the workspace key is judged by its own role.
- **Export.** `GET /api/security-test/runs/export?format=json|csv`
  returns the run log (run rows with actor, source IP/user-agent,
  target, times, status and counts — no result evidence, no
  credentials) in exactly the caller's list scope, newest first,
  `?limit=` up to 1000. CSV cells are quoted and
  formula-injection-guarded.
- **Retention.** Runs/results are kept
  `PANGOLINE_SECURITY_TEST_RETENTION_DAYS` days (default 365,
  counted from completion), separately from the 30-day routing
  metadata window, then purged by the same startup/daily/
  operator-endpoint/`scripts/purge.js` purge (the purge result
  reports `securityTestRetentionDays` and the deleted run/result
  counts). A run still marked `running` is never purged. The
  `security_test.*` operator-audit entries are kept with the rest
  of the operator audit log.

## Protected by Pangoline

The backend is protected by Pangoline's own rules, dogfooded on
itself. Honest mechanics: the Pangoline library is Python and this
backend is Node, so `src/pangoline-guard.js` is a vendored JavaScript
implementation of the library rules, not an import of the Python
library. Floors, the canary prefix, forbidden payload keys and the
invariant list live in one shared file, `guard/rule-vectors.json`,
consumed by the JS guard/server and checked against the Python
library constants by `scripts/check-guard-drift.py`
(`npm run guard:drift`) — a rule changed on only one side fails that
check instead of drifting silently. Guard errors carry the rule id
(`error.rule`); violations are recorded as `alert` signals from actor
`pangoline-guard` (in a real system workspace, hidden from operator
lists), with persisted dedupe so probing cannot flood alerts. Hard
violations always enforce; behaviour checks (unusual access) are
shadow by default — alert only — and can be set to enforce in the
signed guard config.

| Library package / rule | What protects this backend |
|---|---|
| `pangoline-agent` routes | Route registry classifies all 64 routes public / operator / workspace / safety with the auth the guard enforces before each handler; startup fails closed on any gap. `guard-routes.json` feeds the actual Python detector |
| `pangoline` canary | Canary workspace key seeded at first startup; hash-only in DB, decoy value in `canary-key.txt` (`0600`). Any use returns `403 CANARY_TRIGGERED`, critical alert, and locks that client IP (per real client behind a trusted proxy) until operator step-up release; operators are never locked out |
| `pangoline` code_lock | One token = one area = one action, TTL cap 900s, no self-approval (device + developer), device-bound actor identity — locked floors |
| `pangoline-algorithm-packs` invariants | Licence vs delivery, publish only after senior pass and idempotent, renewal days 1–3650, emergency reason required, no negative amount-like fields. Blocked with structured error plus Alert |
| `pangoline-alert` unusual_access | Auth-failure burst (5 / 5 min), token-request burst (20 / min), configurable odd hours (disabled by default). Shadow: alert only. Enforce: lockout/quarantine/refusal |
| `pangoline-control-plane` emergency | Release always needs a reason, never licence-blocked (safety carve-out floor) |
| `pangoline-crypto` release signing | Guard config Ed25519-signed with the backend signer, verified at startup; tamper refuses startup. Floors locked in code/vectors |
| IDOR / scope | Workspace keys act only on their own workspace; cross-tenant answers oracle-free 404 plus a deduped alert |
| Rate limiting | Through the guard, per workspace/operator/client IP; `429 RATE_LIMITED` plus alert |

Route-detector proof (actual library code):

```sh
npm run guard:routes
PYTHONPATH=<library>/pangoline-agent python3 -m pangoline_agent \
  routes --routes-file guard-routes.json
# 0 unprotected (exit 0)
python3 scripts/check-guard-drift.py
# guard drift check: no drift
```

Guard limits, plainly: JS re-implementation, so the drift check covers
the shared vectors (TTL floor, canary prefix, floors, forbidden keys,
invariant ids, route list), not every line of library logic. Behaviour
tracking and rate-limit buckets are in-memory per process. The canary
detects use that reaches this backend. Source locking is by client IP,
so a shared NAT address shares the lock until operator release.

## Honest limits

- **Not deployed.** This is a local build; hosting is still an open
  decision. Deploy only behind TLS (example provided), with strong
  secrets, testing-free consciously on or off, scheduled encrypted
  offsite backup of the whole data dir, and a tested restore.
- **Software signer, no HSM.** The Ed25519 signing key lives encrypted
  on the backend host. The interface is HSM-ready and the PKCS#11 stub
  fails closed, but no HSM or air-gapped root is in use.
- **Single instance.** SQLite (`busy_timeout` set) and in-memory rate
  limiting suit one process. Horizontal scaling is future work.
- **Customer-side enforcement is not in this service.** Code Lock,
  folder grants, queue checks, publish connectors, and emergency-lock
  enforcement live in the library/Desktop/CLI. Desktop/CLI clients
  must implement the device-signed protocol above; older unsigned
  clients will be refused. Already fetched local code copies cannot
  be recalled.
- **Operator auth is password + step-up only.** No MFA/passkey for
  operators yet; restrict the admin UI by network in addition to TLS.
- **First device enrolment trusts the workspace key.** Whoever holds
  the workspace key can enrol a Desktop/CLI device (including an
  `ip_admin` one) and issue pairing codes; key replacement needs
  operator approval. Authenticator phones never hold the workspace
  key: they pair by one-time code and act device-signed only. Protect
  and rotate workspace keys accordingly.
- **Grant areas are stored plain.** Folder grants are the routing
  rule checked at token issue, so the backend stores the granted
  paths (not a tree, not file contents). Token areas remain hashed
  by default.
- **Devices registered before roles existed have no role** and
  cannot senior-approve until an operator assigns one through the
  repair endpoint.
- **Token TTLs are 5–15 minutes**, not 30-second rotating codes; that
  model lives in the wider Pangoline design, not this relay.
