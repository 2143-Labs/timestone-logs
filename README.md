# timestone-logs

Two binaries for the Timestone (UMVC3 rollback) mod's logs: a loader that indexes the objects the
mod uploads through upstream's Cloudflare Worker into Postgres, and a review UI that serves them to
a signed-in admin.

The mod uploads to `logs.hero.rehab` (`tools/log_worker/worker.js` in `tilderain/Timestone`), which
writes each body to the R2 bucket `timestone-logs`. Nothing here receives an upload. The keys, and
the `kind` each is indexed as:

| Key | Kind |
|---|---|
| `crash/<version>/<date>/<install>-<uuid>[-manual\|-auto].log[.gz]` | `crash` |
| `log/<version>/<date>/<install>-<uuid>[-manual\|-auto].log[.gz]` | `log` |
| `crash/<version>/<date>/<install>-<uuid>[-manual\|-auto].tsr[.gz]` | `crashreplay`: the replay of a game that crashed |
| `desync/<version>/<date>/[<match>-g<game>-]<install>-<uuid>[-manual\|-auto].tsr[.gz]` | `desync`: the replay of a game that desynced |

```
logloader load [--every=0]   # index crash/, log/ and desync/, parse what is new, record analyses
logs serve                   # the admin review UI (and /healthz, /readyz)
```

Both run the same image: its `ENTRYPOINT` is `/logs`, so the loader is started with
`command: ["/logloader", "load", …]`.

## Layout

| Path | What |
|---|---|
| `cmd/logs/main.go` | the review service: config, listeners, shutdown |
| `cmd/logloader/main.go` | flag parsing, the env contract, one pass or a loop |
| `internal/loader/ingest.go` | a pass: list → upsert → parse → analyse; key parsing, gunzip |
| `internal/loader/parse.go` | the crash and session grammars, the replay header |
| `internal/loader/analyze.go` | the `rules` analyser and the optional HTTP model |
| `internal/app` | the review routes, the Pocket ID session, `/readyz` |
| `internal/store` | `objects`, `crash_facts`, `session_facts`, `replay_facts`, `analyses` (pgx/v5, CNPG Postgres) |
| `internal/s3` | aws-sdk-go-v2 S3 client, path-style, static credentials |

## Environment

`logs serve`:

| Variable | Example | Meaning |
|---|---|---|
| `PORT` | `8080` | public listener port |
| `REVIEW_HOST` | `logreview.timestone.cloud.2143.me` | the only Host the UI answers on (others get 421) |
| `S3_ENDPOINT` | `https://<account>.r2.cloudflarestorage.com/` | R2 endpoint; a trailing slash is trimmed |
| `S3_BUCKET` | `timestone-logs` | bucket |
| `S3_REGION` | `auto` | what R2 signs with |
| `S3_ACCESS_KEY` / `S3_SECRET_KEY` | | static credentials |
| `SESSION_KEY_FILE` | `/run/secrets/logs/session_key` | base64 32-byte cookie key |
| `OIDC_ISSUER` | `https://au.2143.me` | Pocket ID issuer |
| `OIDC_CLIENT_ID` | | review client id |
| `OIDC_REDIRECT_URL` | `https://logreview…/auth/callback` | registered callback |
| `OIDC_CLIENT_SECRET_FILE` | `/run/secrets/logs/oidc_client_secret` | client secret |
| `OIDC_ALLOWED_GROUP` | `tenant-timestone-admin` | required `groups` entry |
| `DATABASE_URL` | `postgres://…` | CNPG connection string |

`logloader load`:

| Variable | Default | Meaning |
|---|---|---|
| `S3_ENDPOINT`, `S3_BUCKET`, `S3_REGION`, `S3_ACCESS_KEY`, `S3_SECRET_KEY` | — | as above |
| `DATABASE_URL` | — | CNPG connection string |
| `LOGLOADER_MODEL_URL` | empty | POST facts and a body head here for a model analysis; unset means only `rules` runs |
| `LOGLOADER_MODEL_NAME` | `model` | stored as the analysis's `analyzer_version` |

A missing required variable is a startup error naming every missing one.

| Flag | Default | Meaning |
|---|---|---|
| `--every` | `0` | run one pass and exit; positive loops (`5m` in the tenant) |
| `--batch` | `25` | objects fetched per due query |
| `--prefixes` | `crash/,log/,desync/` | key prefixes to index |
| `--max-list` | `50000` | a prefix with more objects fails the pass instead of truncating |
| `--max-object-bytes` | `4194304` | larger objects are marked `too-large` |

In `--every` mode the startup connect is retried every 15 s: a pod created seconds ago cannot reach
the database yet, because the node programs the tenant's network policy chains asynchronously. A
one-shot `load` reports that failure instead, which is what a Job wants. `logs serve` retries its
startup connect every 2 s for the same reason.

## What a pass does

1. **Index.** `List` each prefix (1000 keys a page, continuation tokens), parse the key, and upsert
   `objects`. A key that does not match the Worker's layout is logged and skipped — that is how the
   retired `logs/…` prefix stays out.
2. **Process.** Take due objects (`status <> 'parsed'`, fewer than 5 attempts) until none are left:
   stream the body, gunzip if it starts `1f 8b` (capped at 256 MiB decompressed), parse it line by
   line, save the facts, run every analyser on the first 4096 bytes, then mark the object `parsed`.
   A replay only has its header read: it saves `replay_facts` and runs no analyser. A failure marks
   the object `failed` with the reason and the pass continues. An analyser's error is logged and
   skipped: it never fails the object.

A changed `etag` sends an object back to `new` with a fresh attempt budget.

## The grammars

Both come from upstream's format strings, so they follow the producer rather than a sample:
`UMVC3Hook/code/exception.cpp` (`ResolveAddress`, the full header, the register dump, `unwind
backtrace`, `loaded characters`), `environment_log.cpp` (`Environment: …`) and `dllmain.cpp`
(`=== UMVC3Hook Log Start …`). Upstream's sanitizer rewrites names, ids, paths and addresses of
people but leaves hex addresses alone, so nothing here depends on a rewritten field.

A crash body is split at every `=== UMVC3Hook crash`; the last *complete* block wins, with the
`=== UMVC3Hook crash capture started ===` preamble as the fallback for a run that died while
writing the full one. A session log never fails on content: an empty body gives zero facts.

A replay is binary: `ParseReplay` reads the 384-byte `ReplayFileHeader` of
`UMVC3Hook/code/replay.h` (magic `TSRP`) and nothing after it. A shorter body, or one with another
magic, fails with `no replay header`.

The `rules` analyser records `{"signature":"<module>+0x<OFFSET>","code":…,"top_frame":…}` for a
crash and `{"error_lines":<n>}` for a log, with score 1.

## The model analyser

Enabled only when `LOGLOADER_MODEL_URL` is set. It posts:

```json
{"kind":"crash","version":"0.6.100","signature":"d3d9.dll+0x3FB124","code":"0xC000001D",
 "facts":{…crash or session facts…},"body_head":"<first 4096 chars of the plaintext>"}
```

and expects `200` with `{"label":string,"score":number,"notes":string}`, stored verbatim as the
analysis's `output` and `score`. A 30 s timeout; anything else is an error the ingestor logs and
skips.

## Review

`https://logreview.timestone.cloud.2143.me/` requires a Pocket ID login from an account in the
`tenant-timestone-admin` group (the OIDC client is restricted to it as well).

| Path | What |
|---|---|
| `GET /` | the list, newest first, 200 a page; filters `kind`, `day`, `version`, `install` (prefix), `status`; `?before=<RFC3339>` pages back |
| `GET /object/{id}` | crash facts (code, reason, commit, `module+0xoffset`, backtrace, registers, loaded characters), session facts or replay facts (teams, frames, desync or crash frame, end reason, match), plus every analysis |
| `GET /object/{id}/raw` | the stored body as an attachment: `application/gzip` when it was stored gzipped, `application/octet-stream` for a plain `.tsr` |
| `GET /healthz` | liveness, always 200, any Host |
| `GET /readyz` | `{"db":"ok","s3":"ok","objects":N,"parsed":N,"failed":0}`, 503 only when the database is unreachable |

`readyz` reports the bucket from a cached background check (every 30 s), never an inline probe: an
R2 outage only breaks the raw links, and a probe that blocks for the dial timeout would mark a
healthy pod NotReady.

The session is a signed cookie (`tsl_session`, 24 h), no server-side state, so a restart does not
log anyone out.

## Development

```sh
nix shell nixpkgs#go -c go vet ./...
nix shell nixpkgs#go -c go test ./...
```

The tests need no S3 and no cluster: the bucket is faked in `internal/loader` and `internal/app`, the
review store is faked, and the aws SDK talks to `httptest` servers when listing is under test. The
store and loader integration tests run against a scratch Postgres when `TEST_DATABASE_URL` is set
(they skip otherwise):

```sh
docker run -d --rm --name tl-pg -p 55432:5432 -e POSTGRES_PASSWORD=pw postgres:16
export TEST_DATABASE_URL='postgres://postgres:pw@127.0.0.1:55432/postgres?sslmode=disable'
```

The loader's fixtures are synthetic, built from the format strings — never a player's log.
