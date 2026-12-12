# timestone-logs

The upload, spool, shipping and review service for the Timestone (UMVC3 rollback) mod.

A player's game client signs a log file with an HMAC key it embeds and POSTs it to
`logs.timestone.cloud.2143.me/v1/upload`. The server verifies the signature, spools the bytes on a
PVC, records a row in Postgres, and serves an admin review UI at
`logreview.timestone.cloud.2143.me`. A sidecar (`logs ship`) drains the spool to the home SeaweedFS
bucket over the `wg-home` tunnel.

One binary, two subcommands:

```
logs serve   # upload endpoint, review UI, health, internal shipper API
logs ship    # poll the internal API, PUT to S3, ack
```

## Layout

| Path | What |
|---|---|
| `cmd/logs/main.go` | subcommand dispatch and process wiring |
| `internal/sig` | canonical string + HMAC-SHA256 key ring |
| `internal/app` | HTTP handlers, spool, OIDC session, internal API |
| `internal/store` | `uploads` table (pgx/v5, CNPG Postgres) |
| `internal/ship` | the shipper: pending → blob → S3 → ack |
| `internal/s3` | aws-sdk-go-v2 S3 client, path-style, static credentials |

## Client contract

Every upload carries these headers:

| Header | Value |
|---|---|
| `X-Timestone-Key` | key id from the server's key ring, e.g. `2026-12` |
| `X-Timestone-Time` | unix seconds; must be within 900 s of the server clock |
| `X-Timestone-Nonce` | 32 lowercase hex characters, fresh per attempt |
| `X-Timestone-Sha256` | 64 lowercase hex, SHA-256 of the file bytes |
| `X-Timestone-Size` | decimal byte count of the file |
| `X-Timestone-Name` | the file name, percent-encoded |
| `X-Timestone-Signature` | base64 (standard) HMAC-SHA256 of the canonical string |

The canonical string is exactly, with `\n` between every field and no trailing newline:

```
v1
<key id>
<unix time>
<nonce>
<sha256 hex>
<size>
<name>
```

The name is the **decoded** name (the header carries the percent-encoded form). The hash covers the
file bytes only: with `multipart/form-data`, just the `file` part, not the boundaries or the `meta`
part.

### Known-answer vector

The client tests against this tuple; it is a passing test in `internal/sig`:

* key bytes `0x00..0x1f`, key id `test`
* time `1700000000`, nonce `00112233445566778899aabbccddeeff`
* file `hello\n` → sha256 `5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03`, size `6`
* name `a.log`
* expected signature `zt6aTPbTuPJzEUB2OffXHhKhAWJqjV9+hVzPwIZXy74=`

### curl example

`curl -F` builds the multipart body; the `meta` part is optional valid JSON and is stored in
`uploads.meta`.

```sh
file=crash.log
kid=2026-12
secret_b64='<the base64 secret for that key id>'
ts=$(date +%s)
nonce=$(openssl rand -hex 16)
sha=$(sha256sum "$file" | cut -d' ' -f1)
size=$(stat -c %s "$file")
name=$(printf '%s' "$file" | jq -sRr @uri)
canon=$(printf 'v1\n%s\n%s\n%s\n%s\n%s\n%s' "$kid" "$ts" "$nonce" "$sha" "$size" "$file")
sig=$(printf '%s' "$canon" |
  openssl dgst -sha256 -mac HMAC -macopt "hexkey:$(printf '%s' "$secret_b64" | base64 -d | xxd -p -c 256)" -binary |
  base64)

curl -sS -X POST https://logs.timestone.cloud.2143.me/v1/upload \
  -H "X-Timestone-Key: $kid" \
  -H "X-Timestone-Time: $ts" \
  -H "X-Timestone-Nonce: $nonce" \
  -H "X-Timestone-Sha256: $sha" \
  -H "X-Timestone-Size: $size" \
  -H "X-Timestone-Name: $name" \
  -H "X-Timestone-Signature: $sig" \
  -F 'meta={"reason":"crash","version":"1.0"};type=application/json' \
  -F "file=@$file;type=application/octet-stream"
```

A successful upload answers `201 {"id":"…","sha256":"…","size":…}`. A body with no
`multipart/form-data` content type is treated as the raw file; the hash and name rules are the same.

### Responses

| Status | Meaning | Row written |
|---|---|---|
| 201 | spooled | `status='spooled'` |
| 400 | bad time / digest / size mismatch, malformed name | `rejected`, reason `bad-time`, `bad-digest`, `bad-name` |
| 401 | unknown key or bad signature | `rejected`, reason `unknown-key`, `bad-signature` |
| 413 | larger than `MAX_UPLOAD_BYTES` | `rejected`, reason `too-large` |
| 415 | name does not end `.log`, `.txt` or `.zip` | `rejected`, reason `bad-name` |
| 429 | per-IP rate limit (10/min, 60/hour) or a nonce seen in the last 15 minutes | no row for a nonce replay |
| 503 | the database insert failed (the spool file is then deleted) | none |
| 507 | `MAX_SPOOL_BYTES` would be exceeded, or the PV is full | `rejected`, reason `spool-full` |

Every rejection except 429 stores a `rejected` row with whatever was known of the name, key,
size, digest and client IP. A 421 means the request reached the wrong host and is refused before any
handler runs.

## Key rotation

The server accepts a ring of keys, so rotation needs no cutover:

1. Add `{"id":"<new>","secret":"<base64>"}` to the JSON in the `KEYS_FILE` secret and restart
   (a rolling restart is fine; the ring is read once at startup).
2. Ship a client build that signs with the new id.
3. After a week, drop the old entry and restart again. Old clients start getting
   `401 unknown-key`.

The secret is 32 random bytes, base64-standard, at least 16 bytes enforced. The file is a JSON
array: `[{"id":"2026-12","secret":"…"}]`.

## Review

`https://logreview.timestone.cloud.2143.me/` requires a Pocket ID login and membership in the
`tenant-timestone-admin` group (the OIDC client is restricted to it as well). The list is newest
first, 200 rows a page (`?before=<RFC3339>` pages back), and shows every status: `spooled`,
`shipped`, `failed` (with `last_error`) and `rejected` (with `reject_reason`). Only rows that have a
blob get a download link: the spool copy while it exists, else the S3 object. A row with no blob
answers 410.

The session is a signed cookie (`tsl_session`, 24 h), no server-side state, so a restart does not
log anyone out.

## Operations

**Spool full (507).** Uploads stop being accepted once `MAX_SPOOL_BYTES` would be exceeded. That
normally means the shipper has not drained: check `GET /readyz` (`pending` and `s3`) and the
shipper's log. Fix the tunnel or S3 first; the shipper drains the backlog and uploads resume. If the
backlog is genuinely large, raise the PVC size and `MAX_SPOOL_BYTES` together — the defaults (1 GiB
of a 5 GiB volume) leave room for the rest of the tenant quota.

**S3 down / tunnel down.** This is a normal state, not an outage of the service: uploads keep
landing in the spool, the review page keeps working, and the shipper retries with exponential
backoff from 5 s to 5 min, 12 attempts per row. `/readyz` reports `"s3":"error"` and stays **200**
as long as the database is up.

The S3 status is a cached background check (every 30 s), never an inline probe. That is deliberate:
a `HeadBucket` against an unreachable host blocks for the whole TCP dial timeout, the kubelet gives
a probe one second, and the result was a healthy pod marked NotReady — the whole surface 503ing
because a *dependency* was away, which is the opposite of what the spool exists for. A row that
exhausts its attempts becomes `failed` and keeps its spool file.

**Requeueing a `failed` row** once the cause is fixed (there is no UI for it):

```sql
UPDATE uploads SET status='spooled', attempts=0, last_error=NULL
WHERE status='failed' AND received_at > now() - interval '1 day';
```

The shipper picks it up on its next poll; the spool file is still there by design.

**`/readyz`** answers `{"db":"ok","s3":"ok","pending":0,"shipped24h":0}` and is 503 only when the
database is unreachable. `/healthz` is a bare liveness probe and always 200.

## Internal API

`127.0.0.1:8081`, bearer `INTERNAL_TOKEN`, loopback only; the ship container is the only client.

| Method | Path | Body |
|---|---|---|
| GET | `/internal/v1/pending` | `[{"id","name","received_at","size","sha256","attempts"}]` |
| GET | `/internal/v1/blob/<id>` | the spooled bytes |
| POST | `/internal/v1/ack` | `{"id","ok","error"}` |

`ok:true` marks the row shipped, stores the derived object key, and deletes the spool file.
`ok:false` increments `attempts`, stores `last_error`, and marks the row `failed` on the twelfth
attempt. The object key is always `logs/<yyyy>/<mm>/<dd>/<basename>`; both the server and the shipper
compute it from the row, so the ack carries no key.

## Environment

`serve`:

| Variable | Example | Meaning |
|---|---|---|
| `PORT` | `8080` | public listener port |
| `INTERNAL_ADDR` | `127.0.0.1:8081` | internal listener address |
| `LOGS_HOST` | `logs.timestone.cloud.2143.me` | the only Host `/v1/upload` answers on |
| `REVIEW_HOST` | `logreview.timestone.cloud.2143.me` | the only Host the review UI answers on |
| `SPOOL_DIR` | `/spool` | spool root (PVC) |
| `MAX_UPLOAD_BYTES` | `33554432` | largest accepted file |
| `MAX_SPOOL_BYTES` | `1073741824` | spool cap; over it uploads get 507 |
| `S3_ENDPOINT` | `http://192.168.6.31:8333` | SeaweedFS S3 endpoint |
| `S3_BUCKET` | `timestone-logs` | bucket |
| `S3_REGION` | `us-east-1` | SigV4 region (SeaweedFS ignores it) |
| `S3_ACCESS_KEY` / `S3_SECRET_KEY` | | static credentials |
| `KEYS_FILE` | `/run/secrets/logs/hmac_keys` | key ring JSON |
| `SESSION_KEY_FILE` | `/run/secrets/logs/session_key` | base64 32-byte cookie key |
| `INTERNAL_TOKEN_FILE` | `/run/secrets/logs/internal_token` | bearer for the internal API |
| `OIDC_ISSUER` | `https://au.2143.me` | Pocket ID issuer |
| `OIDC_CLIENT_ID` | | review client id |
| `OIDC_REDIRECT_URL` | `https://logreview…/auth/callback` | registered callback |
| `OIDC_CLIENT_SECRET_FILE` | `/run/secrets/logs/oidc_client_secret` | client secret |
| `OIDC_ALLOWED_GROUP` | `tenant-timestone-admin` | required `groups` entry |
| `DATABASE_URL` | `postgres://…` | CNPG connection string |

`ship`:

| Variable | Example | Meaning |
|---|---|---|
| `INTERNAL_URL` | `http://127.0.0.1:8081` | the internal listener |
| `INTERNAL_TOKEN` | | same value as the server's token |
| `S3_ENDPOINT` / `S3_BUCKET` / `S3_REGION` / `S3_ACCESS_KEY` / `S3_SECRET_KEY` | | as above |
| `POLL` | `5s` | pending poll interval |

A missing variable is a startup error naming every missing one.

## Development

```sh
nix shell nixpkgs#go -c go vet ./...
nix shell nixpkgs#go -c go test ./...
```

The tests need no Postgres and no S3: the store is faked in `internal/app`, and the shipper is
driven against `httptest` servers for both the internal API and S3 (the real aws SDK signs the
requests). `internal/sig` pins the known-answer vector above.
