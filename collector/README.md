# Sagentix evidence collector

The collector runs in the customer's own CI. It reads the customer's systems with read-only credentials, runs checks, signs what it saw with an Ed25519 key and pushes the result to sos-app at `POST /api/collect`. sos-app maps each check to NIST SP 800-53 Rev. 5 controls and FedRAMP 20x KSIs itself. The collector reads the check list in `apps/sos-app/src/data/checks/<source>.json`, so it sends only check ids sos-app knows.

Version 0.8.0 has 57 sources (`SOURCES` in `src/sources/index.ts`), and sos-app's catalogue holds 3,590 checks in 69 files, 3,540 of them live and 50 retired (`apps/sos-app/src/data/checks/`, counted 2026-12-18): Prowler 1,413, DISA STIG profiles 1,347, ScubaGoggles and ScubaGear 217, Checkov 56, Kubescape 38, and 469 from the collector's own reads and the smaller scanners (Trivy, Grype, Syft, Gitleaks, Scorecard). Version 0.3.0 had 31 sources and 2,776 checks in its catalogue (counted from `src/sources/index.ts` and the catalogues on 2026-10-27, unchanged from 0.2.1; 2,768 on 2026-10-20, after the Windows, JumpCloud, Iru and Defender for Endpoint sources). Most of them come from engines the customer already runs (Prowler 824, DISA STIG profiles 1,347, ScubaGoggles and ScubaGear 267); the rest are the collector's own reads of Cloudflare, the clouds, identity providers, GitHub, device managers, the Mac it runs on and, since 2026-10-18, websites by URL. The first ten sources' 134 checks alone name 80 of the 610 SP 800-53 Rev. 5 controls and enhancements sos-app tracks (58 distinct base controls, counted 2026-10-20); policies cover 20 more, and the rest are procedures a person describes.

## Data flow

```
customer's CI (GitHub Actions, cron)
  │  reads with CLOUDFLARE_API_TOKEN_READONLY (GET only)     ──►  api.cloudflare.com
  │  optional: opa eval over `tofu show -json`                     (local, no network)
  │  signs the body with SAGENTIX_COLLECTOR_KEY (Ed25519)
  │  writes its own copy with --out
  ▼
HTTPS POST /api/collect  ──►  sos-app (stores the body in R2, results in D1)
```

Every connection starts in the customer's CI and goes out. The collector opens no port and sos-app never calls back. sos-app holds the public key and nothing else: no Cloudflare token, no state file, no private key. With `--out`, the customer keeps the exact bytes sent and the signature, so either side can prove later what was pushed.

## The short way: sos-app's "Connect your environment" screen

A customer does not need to read the rest of this file to start. sos-app's **Connect your environment** screen (the command centre's "Set up the collector" button; `apps/sos-app/docs/CONNECT.md`) asks what to look at, shows which requirements each asset helps prove, and writes the two files a runner needs: `sagentix-collector.config.json` (see [Config file](#config-file)) and either `.github/workflows/sagentix-collector.yml` or a `sagentix-collector.sh` for a server, Docker or a Mac. It lists the least-privilege access per source with the provider's pages, registers the public key and waits for the first signed push. The sections below are what those files do, source by source.

## Install

From a clone of this repository: Node 24 or later. The source is TypeScript run by Node's type stripping, so there is no build step here; `tsc` is a dev dependency used by `npm run typecheck` and by `npm run build`.

From npm (`npm install @sagentix-inc/evidence-collector`, then `npx collector …`): Node 20, 22 or 24. The package is the JavaScript that `npm run build` (`scripts/stage-package.mjs`, `tsconfig.build.json`) compiles into `build/`, with `bin` pointing at `collector/src/cli.js`, so it needs no type stripping. On 2026-11-24 the packed tarball ran `--help`, `doctor`, `keygen` and a dry run with identical results on Node 20.20.2, 22.23.5 and 24.22.3 (the `node:<version>-slim` images). One exception: `collector agent` uses Node's built-in WebSocket, unflagged only from Node 22, so on Node 20 it stops at once and says so; scheduled runs are unaffected. Node 20 left long-term support on 2026-04-30 (nodejs.org release schedule), so prefer 22 or 24.

```sh
cd collector
npm ci            # ajv 8.20.0 and ajv-formats 3.0.1 (v1 SDR validation); typescript 5.9.3, @types/node 24.13.6
npm test          # node:test, fakes only, no network
npm run coverage  # the same, with coverage floors
```

The OPA sub-source needs `opa` on PATH (`brew install opa`, or the `open-policy-agent/setup-opa` action) and OpenTofu 1.8 or later to produce the state.

## 1. Make a key

```sh
node src/cli.ts keygen --out sagentix-collector.pem
```

This writes an Ed25519 private key (PKCS8 PEM, mode 0600; it refuses to overwrite a file) and prints the raw 32-byte public key in base64.

## 2. Register the key in sos-app

In sos-app, open **Evidence**, then **Collector keys**, and paste the public key. An owner or admin does this; the call behind it is `POST /api/evidence/keys {publicKey, label}`. The key belongs to the organization, not to one FedRAMP target. sos-app answers with a key id, which the collector sends as `x-sagentix-key-id`. Revoking the key in sos-app makes every later push signed with it fail with 401.

Store the private key as the CI secret `SAGENTIX_COLLECTOR_KEY` (the PEM text) and delete the local file.

## 3. Create the read-only Cloudflare token

Either apply `iac/cloudflare/evidence-role` in your own account (it creates an account-owned token from read groups only, and refuses any group whose name does not end in " Read"), or create a token by hand with these permission groups:

| Scope | Permission group | Used by |
| --- | --- | --- |
| Zone | Zone Read | zone list and details |
| Zone | Zone Settings Read | TLS, HSTS, security level, browser check, Page Shield, security.txt |
| Zone | DNS Read | DNSSEC |
| Zone | Zone WAF Read | managed, custom and rate limiting rules; leaked credential detection |
| Zone | Bot Management Read | Bot Fight Mode |
| Zone | SSL and Certificates Read | edge certificate packs, custom hostnames |
| Account | Account Settings Read | 2FA enforcement, members and roles, audit log |
| Account | Account API Tokens Read | expiry of account-owned tokens |
| Account | Notifications Read | notification policies, including usage and budget alerts |
| Account | Access: Apps and Policies Read | Access applications and their policies |
| Account | Access: Organizations, Identity Providers, and Groups Read | organisation-wide independent MFA (without it, MFA set on the application or policy still counts) |
| Account | Zero Trust Read | Gateway rules, device posture rules |
| Account | Workers R2 Storage Read | r2.dev public access and lock rules per bucket |
| Account | AI Gateway Read | each AI Gateway's authentication, logging, DLP and guardrails |
| Account | Workers Scripts Read | the names and types of each Worker's bindings (never their values), to find a credential kept as plain text |
| Account | Cloudflare Tunnel Read | each remotely managed tunnel's public hostnames, to see that Access covers them (Cloudflare One Connectors Read also works) |

The names are Cloudflare's API names, matched per endpoint against `x-api-token-group` in Cloudflare's OpenAPI document (github.com/cloudflare/api-schemas). Two are not fully confirmed. Zero Trust Read: the OpenAPI names no group for `GET /accounts/{id}/gateway/rules` or `/devices/posture`. Account API Tokens Read: the permissions reference page does not list it, but the API reference page for `GET /accounts/{id}/tokens` names it under Accepted Permissions (read 2026-10-29), as the OpenAPI does. If a group is missing, its checks come back `skipped`, never `pass`.

Store the token as the CI secret `CLOUDFLARE_API_TOKEN_READONLY`.

## 4. Run

```sh
node src/cli.ts run --source cloudflare \
  --endpoint https://<sos-app host> --key-id <key id> --key sagentix-collector.pem \
  --dry-run
```

`--dry-run` prints the payload, the headers and a pass/fail/skipped count, and posts nothing; it works without a key. Drop it to push. Options:

- `--zone <id>` (repeatable): zones to check. Default: every zone the token can list.
- `--account <id>` (repeatable): accounts to check. Default: the accounts of the zones read.
- `--max-super-admins <n>`: members allowed to hold Super Administrator (default 3).
- `--tofu-state <file>` and `--policy <dir>`: evaluate the Rego policies Sagentix gives you over `tofu show -json`. Without `--policy` the collector looks in `./opa-policies` under the directory it runs from; when neither exists every OPA check reports `skipped`, with the instruction to pass `--policy <dir>`.
- `--out <file>`: also write `{endpoint, keyId, publicKey, signature, body}` to a file. `body` is the exact string sent.
- `--catalog <dir>`: the check catalogue (default `../apps/sos-app/src/data/checks`). A check id not in it is dropped with a warning, because sos-app would refuse the whole push.

Exit codes: 0 sent (or dry run); 1 error (unreadable key, network failure, or a source that failed: its checks went as `skipped` and everything else was still pushed and reported); 2 usage; 3 nothing to send, because every check was skipped; 4 sos-app refused the push, with its message printed (401 bad signature or revoked key, 409 replay, 400 unknown check or stale `issuedAt`); 75 `agent` only, after it wrote a signed update (below). `run` never exits 75.

### Check the setup first: `collector doctor` (0.4.1)

Run the doctor before the first real run, and again whenever a source starts coming back `skipped`. It reads the same config file and options as `run`, and the same vault, then for each source checks that its credentials are there and makes one read per permission the source needs. It collects nothing, signs nothing and sends nothing to sos-app: no check-in, no push, no run report.

```sh
node src/cli.ts doctor --config sagentix-collector.config.json            # every source in the file
node src/cli.ts doctor --config sagentix-collector.config.json --source okta
```

Each line is `PASS`, `FAIL` or `SKIP`, and a `FAIL` carries its fix:

```
okta
  PASS  credentials        OKTA_DOMAIN with OKTA_API_TOKEN (a Read-Only Administrator's token) or OKTA_ACCESS_TOKEN: present
  PASS  GET /api/v1/users  HTTP 200 (needs okta.users.read)
  FAIL  GET /api/v1/logs   HTTP 403: The access token provided does not contain the required scopes.
        fix: grant okta.logs.read
doctor: 6 passed, 1 failed, 1 skipped; fix the lines marked FAIL, then run the doctor again
```

A 403 names the scope, role or permission to grant, as the source's own header cites it from the provider's documentation, and, where the provider has a command-line tool for it, prints one command to paste on a `run:` line under the fix (`src/remedy.ts`, 0.5.3): `aws iam attach-role-policy` for AWS's SecurityAudit, `az role assignment create` for Azure's Reader and Security Reader, `gcloud projects add-iam-policy-binding` for Google Cloud's two roles, and `az ad app permission add` then `admin-consent` for the one Microsoft Graph or WindowsDefenderATP application permission refused (looked up by name, so no ID is typed). Google Workspace's domain-wide delegation has no command, so its line is the exact OAuth scope to paste into the Admin console. The command names the collector's own identity (the client ID, role, project or subscription the doctor sees) and never a secret; a value it cannot see stays a placeholder such as `<CLIENT_ID>`. A run's `PERMISSION_MISSING` diagnostic carries the same command, with placeholders only, when it fits sos-app's 400 characters; a 401 names the variables that hold the credential; a 404 asks to check the organization, team, project or URL given. Every read is one the source itself makes, on the same path, with a page size of 1 where the API takes one, so a pass means the run's call will be allowed too. The reads are GET only, except Google Cloud's `:getIamPolicy`, which the GCP source also sends as a POST and which reads. A source that reads a file checks the file is there and readable; Prowler and Cinc Auditor check their executable is on `PATH` without running it; the `macos` and `windows` sources check the platform; `web` checks each URL has its proof token. The collector key is parsed locally and its public key shown, never used. The doctor exits 0 when nothing failed and 1 otherwise, so a workflow can run it as a step (`collector selftest` is the same command).

### Speed, timeouts and what a run prints (0.4.1)

Sources run side by side since 0.4.1, four at once by default; `--concurrency 1` restores the old order of one after another, and up to 16 are allowed. The results are taken in the order the sources were named, so the payload and its signature are byte for byte those of a serial run (`test/e2e.test.ts` holds a golden copy recorded before the change). On the recorded replies of every source, with 20 ms added to each call to stand in for a provider's round trip, a full dry run took 6.6 s one source at a time and 1.7 s four at a time (`node test/bench.ts --latency-ms 20`, 2026-11-07). Prowler runs up to two providers at once, and its OCSF output is now read as a stream, one finding at a time, so a file larger than what one string can hold (about 512 MiB in Node) no longer fails.

Since W4-04 (2026-11-26) an engine started as a child process gets an allowlisted environment, never the run's whole one (`src/child_env.ts`): `PATH`, `HOME`, the temporary folder, locale and, on Windows, the system folders a program needs to start; the proxy and CA-bundle variables; and the names its own provider reads. Prowler gets one list per provider, taken from `prowler/providers/` at tag 5.52.0 (a GitHub scan sees `GITHUB_PERSONAL_ACCESS_TOKEN` and never the AWS keys); `opa eval` gets no credential at all; Cinc Auditor gets the SSH agent's socket. `SAGENTIX_COLLECTOR_KEY` and `SAGENTIX_DOCUMENTS_KEY` are refused whatever a list says. The vault's temporary files are removed in a `finally`, so a run that throws part-way leaves none behind.

Since W4-05 (2026-11-26) every engine report a source reads is bound to the push by its SHA-256. The Trivy, Grype, Syft, Gitleaks, Checkov, Kubescape, Scorecard, ScubaGoggles, ScubaGear, STIG, vulnerability-scan and Prowler readers hash the exact bytes they read (Prowler's OCSF file on the stream, one chunk at a time), and the source's entry in `collector.sources` carries `reports: [{file, sha256, bytes}]`, inside the signed body. Only the file's base name goes out. An assessor who holds the report can therefore show it is the one the results came from: `shasum -a 256 <file>` must give the same value. sos-app keeps the signed body whole and reads nothing else from that list, so no server change was needed.

Prowler's results also keep more of what Prowler said. A muted finding (OCSF `status` "Suppressed") and a `MANUAL` one are both still sent as skipped, but the detail now says which: "muted in Prowler (status Suppressed; status_code FAIL)" keeps Prowler's own verdict, and "MANUAL: Prowler cannot judge this check automatically" says a person must. A result merged from several findings on one check and resource starts with its counts ("312 of 340 findings on this resource failed, 28 passed"), before the 1,000-character cut, so the cut never hides how many failed. When more than 20 Prowler checks are dropped because the catalogue lacks them, a second warning lists every one.

Within one run, Entra ID, Intune and an HR source joined with Entra ID share one token request per app and scope (they used to make three), the Google Workspace source and the HR join share theirs, and BambooHR and Rippling look each leaver up in the identity provider once.

Every call a source makes is abandoned after `--http-timeout` seconds (default 60; 0 never). A 429 is retried up to four times; a 502, 503 or 504, a network failure or a timeout up to twice more; each wait follows the answer's `Retry-After` when it has one, else it doubles from 1 second (0.5 second for the clouds, Jira and LMS), capped at 60 seconds (20 for those). Since W4-05 a doubled wait has "equal jitter": half the step, plus a random part of the other half, so collectors refused at the same moment do not all retry in step; a `Retry-After` is kept as given. The retry counts are parameters of `withRetry` in `src/sources/readonly_http.ts` (`rateLimit`, `transient`, `maxDelayMs`). The Cloudflare client retries too since 0.4.1, and cuts the token out of any answer that echoes it, as the other clients already did.

`--verbose` prints one line per outbound call (`[okta] GET acme.okta.com/api/v1/logs -> 403 in 85 ms`): the method, the host and the path with ids replaced by `:id`, never a query string, a header or a body, and each retry with its wait. `--debug` adds the stack of a source that failed, scrubbed like every other line: each secret from the vault and the environment is cut as written, base64 or base64url (at any alignment, so a Basic header that encodes `user:secret` loses it too) and URL-encoded (W4-04). Every run, verbose or not, ends its stderr with a table, one row per source: results, pass, fail and skipped counts, outbound calls, retries, answers that were errors, and time. Below it, each check skipped because a call was refused (HTTP 401 or 403) is listed with its source, its check, the status and the doctor command that names the missing permission. Neither the call log nor the table goes into the run report, which already holds every call by its shape and every source's counts and time; both pass through the same scrubbing as the report.

### Health and diagnostics (0.5.0)

Since 0.5.0 every fault a source meets becomes a diagnostic with a code from a closed list, and every source gets a status. sos-app shows the organization the faults it can fix, with the fix, and sends Sagentix the rest, without anyone reading a log (`apps/sos-app/docs/COLLECTOR_CHANNEL.md`, section 10).

| Code | Who fixes it | Raised by |
| --- | --- | --- |
| `AUTH_REFUSED` | you | HTTP 401, a revoked Google sign-in, a refused OAuth token request |
| `PERMISSION_MISSING` | you | HTTP 403; the hint names the grant the doctor names for that path |
| `LICENSE_REQUIRED` | you | HTTP 403 where the provider says a licence or plan is missing; buy it, or leave the check skipped |
| `FEATURE_NOT_ENABLED` | you | HTTP 403 where the provider says the feature or API is off; turn it on, or leave the check skipped |
| `CONFIG_INVALID` | you | a missing option, file, binary or credential; a source that read nothing and was refused nothing |
| `RATE_LIMITED`, `PROVIDER_5XX`, `TIMEOUT`, `NETWORK` | nobody (transient) | HTTP 429, 5xx, `--http-timeout`, no answer |
| `API_CHANGED` | Sagentix | HTTP 404, 410, 400, 422, a `Deprecation` or `Sunset` header |
| `PARSE_ERROR`, `INTERNAL` | Sagentix | an answer the source cannot read; any other failure inside the collector |

A diagnostic holds the code, the owner, the source, the check, the HTTP status, the endpoint as method, host and path with ids as `:id`, our own hint, and the stack frames inside this package as `file:line:function` (at most 8). It never holds a provider's message, a response body, a query string or a header value, and the whole report is scrubbed before it is written, as before. Each source's status is `healthy` (read, nothing wrong; since 0.5.4 also when the only refusals are for a licence or feature the account has not bought, `LICENSE_REQUIRED` or `FEATURE_NOT_ENABLED`, whose diagnostic stays in the report), `degraded` (read, with faults; since 0.5.4 a 410 the source recovers from, such as IAM's credential report before it is generated, is not one), `failing` (threw, or faults and nothing read), `unconfigured` (nothing read and nothing refused: no credential or input) or `skipped` (not run). The run report is now `sagentix-run-report/2`: each source also carries `status`, `calls`, `retries`, `httpErrors` (failed calls by status) and `diagnostics`. Below the closing table, a run lists the diagnostics that are not a refused call already listed.

After every run that is not a dry run, each source's health goes into `sagentix-collector.health.json` beside the report (mode 0600). The check-in is now `sagentix-checkin/2`: it adds `agent` (uptime, vault `ok`, `locked` or `missing`, the clock skew against sos-app's `Date` header, the state of the last update offered, and the schedule it keeps: `agent` every 6 hours, `cron` or `ci` once a day, or `SAGENTIX_SCHEDULE_MINUTES`) and `connectors`, one per configured source with its last state from that file. sos-app uses the schedule to mark a collector late, then silent, and to tell the organization's owners and admins once when it goes silent. The doctor prints the same code under each failing check.

### Run report, check-in and resident mode (0.3.0)

Since 0.3.0 the collector keeps a channel to sos-app beside the push, defined in `apps/sos-app/docs/COLLECTOR_CHANNEL.md`. Every message is signed with the collector key, exactly as a push is, and every connection still starts on the client's side.

**The run never stops.** Each source runs inside a guard. A source that throws gives one `skipped` result per check it declares, with the detail `collector error in <source>: <message>`, and the run goes on to the next source, the push and the report. The run then exits 1, so a scheduler still shows the failure.

**Check-in.** Before any source reads, the run sends `POST /api/collect/checkin` (version, commit, runner, mode, operating system, Node version). sos-app answers `none`, `notify`, `approval-needed` or `update`. An `update` is taken only when its target verifies against a Sagentix release public key in `src/release_keys.ts` (Ed25519 over `sagentix-collector-release/1\n<version>\n<commit>\n<image or empty>\n<date>`) and names a 40-hex commit; then a server, Mac or Windows runner writes `sagentix-collector.ref` beside the config (line 1 the commit, line 2 the version), and a Docker runner writes `sagentix-collector.image` (the runner image with its `@sha256:` digest, only `ghcr.io/sagentix-advisors-inc/sagentix-collector-runner`). Both are mode 0600. The generated script reads the file on its next start; the current run goes on with the code it started with. A GitHub Actions runner never writes one (its workflow file pins the commit). A check-in that fails (network, or a 404 from an sos-app older than 0.3.0), a bad signature or a malformed target writes nothing and never stops the run; it is a warning in the log and the report. A dry run checks in when it has a key, and never writes either file.

**Run report.** After the pushes, every run writes `sagentix-run-report.json` (mode 0600) beside the config, or in the working directory without one, and sends those exact bytes to `POST /api/collect/report`. It holds, per source, the time taken, the pass, fail and skipped counts, any error with its stack, and up to 50 warnings; the shape of every outbound call (method, host, path with ids replaced by `:id`, status, count, total time; never a query string, a header or a body); each push's status and run id; and every line the run wrote to stderr. Before anything is written, the values of environment variables named `*_TOKEN`, `*_SECRET`, `*_KEY`, `*_PASSWORD`, `*_KEY_JSON` and `SAGENTIX_COLLECTOR_KEY`, JSON Web Tokens, `Bearer`/`Basic` values, PEM blocks and AWS access key ids become `<secret>`, and email addresses become `<email>`. The report stays under 512 KiB (1,000 log lines of at most 500 characters; the log is trimmed first, then calls, then stacks, and a last log line says so). If the send fails, the report is kept as `sagentix-pending-report.json` and sent first by the next run with `"late": true`; a 400 or 413 answer drops it instead, since it would be refused again. A lost report never changes the exit code. A dry run writes the report and sends nothing.

The runner in both messages comes from `SAGENTIX_RUNNER` (the generated files set it), else `github` under GitHub Actions, `mac` on macOS, `windows` on Windows, `docker` when `/.dockerenv` exists, else `server`. The commit is the collector checkout's own (`git rev-parse HEAD`, asked only when `src/cli.ts` is tracked by that repository), or `SAGENTIX_COLLECTOR_COMMIT` in the runner image, else `unknown`.

**Resident mode.** `node src/cli.ts agent --config sagentix-collector.config.json` keeps one outbound WebSocket open to `wss://<sos-app>/api/collect/connect?key=<key id>`. Since 0.5.0 the URL carries no credential: the first frame is a signed `auth` (see "Signed requests and answers" below); before 0.5.0 the signature sat in the query string. It says `hello`, answers `ping` with `pong`, pings every 50 seconds, and reconnects after 1 second, doubling to 5 minutes. On `{"type":"run","id":…}` it starts the same `run --config <file>` as a child process (same Node, same flags), never two at once, and reports `started`, then `done` or `failed` with the exit code; on `{"type":"checkin"}` it checks in. It also checks in on every connect and every 6 hours. Nothing else is accepted: the channel cannot carry a command, a file or a configuration, and anything else received is logged and ignored. When a check-in writes a signed update, the agent exits 75 once no run is going (a run in progress finishes first): Docker's wrapper loop restarts the container on the new digest, and a LaunchAgent (`KeepAlive`) or systemd unit restarts the script, which checks out the ref on start. SIGINT or SIGTERM stops it with 0.

| File beside the config | Written by | Read by |
| --- | --- | --- |
| `sagentix-run-report.json` | every run | you; the same bytes go to sos-app |
| `sagentix-pending-report.json` | a run whose report send failed | the next run, which sends it first and removes it |
| `sagentix-collector.health.json` | every run that is not a dry run, and every check-in (0.5.0) | the next check-in, which sends each connector's last state |
| `sagentix-collector.ref` | a check-in with a signed update (server, Mac, Windows) | the generated script, on its next start |
| `sagentix-collector.image` | a check-in with a signed update (Docker) | the Docker wrapper, on its next start |

### Signed requests and answers, and rotating the key (0.5.0)

Version 0.5.0 hardens the channel (`apps/sos-app/docs/COLLECTOR_CHANNEL.md`, section 10). sos-app must be on the same release first; it still accepts 0.4.x collectors for one transition release.

**Every request is signed v2.** The signature covers the method, the path, the time in milliseconds, a fresh random nonce and the SHA-256 of the body (of the manifest, for `collector policies`), in the headers `x-sagentix-sig-version: 2`, `x-sagentix-ts`, `x-sagentix-nonce` and `x-sagentix-signature`. sos-app refuses a request more than 5 minutes off its clock, a nonce it has seen in the last 10 minutes, and a signature made for another method, path or body. So a copied request cannot be sent again, nor sent to another door. A push and a document also carry `x-sagentix-content-signature`, the signature over the body alone that sos-app keeps for an assessor, the same value `--out` writes. Keep the machine's clock synchronized (NTP); a clock 5 minutes off is refused. The `--fedramp-target` push keeps its v1 body signature.

**sos-app's answers are signed too.** sos-app signs its answers to the check-in, the report and the rotation with its channel key; the public half is pinned in `src/channel_keys.ts`. An update or a vault delivery is taken only from an answer whose signature verifies for that very request (its path and nonce). An answer that is signed but does not verify is refused (a warning; nothing written or applied). An unsigned answer, from an sos-app whose channel key is not set up yet, is treated as naming no update and no delivery, with a warning. The live connection's `ack` is checked the same way: a forged one closes the socket, an unsigned one is logged.

**Rotating the key: `collector rotate-key --config sagentix-collector.config.json`.** It makes a new Ed25519 key pair on the machine, registers the new public key with sos-app in a request signed by the current key (`POST /api/collect/rotate`), and only then replaces the key file: the current key is copied to `<keyFile>.previous` (mode 0600), the new one is written to `<keyFile>.next` and renamed over `<keyFile>`. The key id does not change, so the config, the vault and its sealed secrets, and the settings in sos-app stay as they are. sos-app keeps accepting the previous key for 7 days, so a run in progress or a connected agent finishes; a running agent reads the key file again before each connection and check-in. After the 7 days sos-app stops accepting it (an owner or admin can do that sooner on the Evidence screen, "Stop accepting the previous key now"), and the next run deletes `<keyFile>.previous`. It prints the new public key. If sos-app refuses (exit 4), cannot be reached (exit 1) or answers with a signature that does not verify (exit 1), the key file is left unchanged. `rotate-key` ends with a warning that the previous key still signs for those 7 days. Rotate once a year, or at once if the key may have been copied; if it was, revoke the key in sos-app instead, which also closes its live connection. A key given in `SAGENTIX_COLLECTOR_KEY` rather than a key file is rotated by hand: `collector keygen`, register the new key, then revoke the old one.

**Rate limits.** sos-app takes up to 60 requests a minute per key for pushes, reports, vault acknowledgements, documents and rotations, and 30 for check-ins and connections; past that it answers 429 with `Retry-After`.

### What each result says about its read (format 3)

The body is format `sagentix-collect/3`: format 2 plus optional fields on each result that say how it was read. `method` is `config-read`, `log-sample` or `active-test`; `expected` and `observed` are the value the check wanted and the one it found; `itemsRead`, `pagesRead` and `complete` say how much of a paged list was read; `apiError` is `{status, message}` of the call that failed; `environment` (0.7.0) is `production`, `staging`, `test` or `other` when the client named one. A source sets `complete: false` on every result built from a list it stopped reading (Cloudflare stops at 40 pages, Entra ID and Google Workspace at 200, Okta at 100, the device sources at their `--*-max-*` caps). sos-app does not count a pass from such a list, or one beside a failed call, so raise the cap or narrow the scope until the run reads everything. Credentials are cut from `apiError`, `expected` and `observed` the same way as from `detail`.

### Config file

Instead of a long command line, put the sources and their options in `collector.config.json` and run one command:

```sh
node src/cli.ts run --config collector.config.json
```

```json
{
  "$schema": "https://github.com/Sagentix-Advisors-Inc/sagentix-collector/collector.config.schema.json",
  "endpoint": "https://<sos-app host>",
  "keyId": "<key id>",
  "keyFile": "sagentix-collector.pem",
  "out": "sagentix-push.json",
  "sources": {
    "web": { "web-url": ["https://www.example.ca/"], "web-proof": ["www.example.ca=<token from sos-app>"] },
    "macos": {},
    "trivy": { "trivy-report": "trivy.json" }
  }
}
```

Top-level keys are `endpoint` (required), `keyId`, `keyFile`, `out`, `dryRun` and `catalog`, the same as `--endpoint`, `--key-id`, `--key`, `--out`, `--dry-run` and `--catalog`. Under `sources`, each key is a source name and each option is that source's command-line option without the leading `--`: a string, `true`/`false` for a flag, or a list for a repeatable option. The file is checked against `collector.config.schema.json` (JSON Schema 2020-12, printed by `node src/cli.ts config-schema`), then every source name and option is checked against the sources themselves; a problem exits 2 with the path of the bad key.

The file holds no secret. The private key comes from the `keyFile` path or from `SAGENTIX_COLLECTOR_KEY`, and each source reads its credentials from the environment as before; a value that looks like a PEM block or a well-known token prefix (`ghp_`, `github_pat_`, `AKIA`, `xoxb-` …) is refused. Paths are relative to the directory the command runs in. Options given on the command line override the file's, and `--source` on the command line adds to the file's sources.

### Vault: connector secrets set from sos-app (0.3.3)

Since 0.3.3 an owner or admin sets each connector's secrets and settings on sos-app's Connect screen (Your collectors,
Connectors). A secret is encrypted in their browser for this collector only (X25519, HKDF-SHA256, AES-256-GCM): sos-app
keeps and relays bytes it cannot open, and the collector opens them into `sagentix-collector.vault` beside the config
(mode 0600, each value sealed on its own). Each run reads the vault into its environment; a variable already set wins.
The collector takes a value only for a name its config's `credentials` lists, and a secret only while its connector's
settings are the ones it was entered with. Design: `apps/sos-app/docs/COLLECTOR_VAULT.md` in the Sagentix repository.

The vault's key is kept in the strongest place the computer has: a systemd credential, a Docker secret, the macOS
Keychain, Windows DPAPI, or else `sagentix-collector.vault.key` (mode 0600). With a plain key file, seal it:

- **systemd** (Linux, the collector run as a system service; the generated agent unit is a user unit, so this means
  installing it under `/etc/systemd/system` instead): `sudo systemd-creds encrypt --name=sagentix-vault-key sagentix-collector.vault.key /etc/credstore.encrypted/sagentix-vault-key`,
  add `LoadCredentialEncrypted=sagentix-vault-key` to the collector's unit, restart it, then delete `sagentix-collector.vault.key`.
- **Docker**: create a Docker secret named `sagentix-vault-key` from the key file and give it to the container
  (`/run/secrets/sagentix-vault-key`), then delete `sagentix-collector.vault.key`.

Values written earlier to `sagentix-collector.env` by the setup scripts keep working; the Connect screen offers to move
them into the vault, after which the collector removes those lines.

### The older v1 push

`--fedramp-target <id> [--class A|B|C|D]` sends the v1 format (`sagentix-fedramp-collect/1`) to `/api/fedramp/collect` instead. It carries the original 11 checks grouped into five KSIs with a Security Decision Record, validated locally against FedRAMP's schema. New installs should use the default v2 push; v1 stays for targets already wired to it.

## Policies from where you keep them (`collector policies`)

Point the collector at the folder that holds your policies and it sends each one to sos-app, which matches it to its NIST SP 800-53 control family and files it as that family's draft policy, for an owner or admin to read and approve. Add a `policies` block to the config file:

```json
"policies": { "dir": "/path/to/policies", "keyId": "<documents key id>", "organization": "<organization id>", "keyFile": "documents.pem" }
```

then run `node src/cli.ts policies --config sagentix-collector.config.json` after `run` (the generated runner scripts do). `dir` may be a list. The collector reads the PDF, Word (`.docx`) and text (`.txt`, `.md`) files at the top of each folder; hidden files, Word lock files and sub-folders (an archive folder, say) are left out, and a policy kept in several formats under one name is sent once: the PDF, else the Word file, else the text. Nothing is moved or deleted.

The key is a **documents** key, not the collector key: make it with `collector keygen --out documents.pem` and register it in sos-app with the purpose "documents". A documents key opens only the document door, and a collector key cannot open it, so a key kept in CI never files documents. `keyFile` may be left out when `SAGENTIX_DOCUMENTS_KEY` holds the PEM.

After the push, the same command reads the organization's **approved** policies back and writes them into an `approved/` sub-folder of the first folder, one file per approved version (`approved/POL-06_access-control-policy.v3.md`). A version approved in sos-app (an editable copy, a NIST update) arrives as its text; an approved uploaded file is copied from the folder. Names carry the version, so nothing is overwritten, and the push never reads sub-folders, so these copies are never sent back. Edit from the newest copy in `approved/`: a folder file still built on an older text than the version approved in sos-app is filed as a draft and flagged on that draft, and the approved version stays in force until a person approves the new one. Sending an unchanged file again files nothing.

sos-app decides the family from the file name or the document's title ("Access Control Policy" is AC; a few common titles such as "Business Continuity" are aliases), else from the control ids the text cites when one family clearly leads. Each file gets one line back:

| Outcome | Meaning |
| --- | --- |
| `filed` | the family's next draft version, waiting for approval |
| `duplicate` | the same bytes were filed before; nothing new |
| `evidence` | matched only by its control citations: filed as policy evidence on the family's first control, never as the family's policy |
| `unmatched` | no family could be told; name it in the title |
| `taken` | the family already holds a policy from another file; a new version must keep that file name |

## Run on a schedule from GitHub Actions

```yaml
name: sagentix-collector
on:
  schedule:
    - cron: "17 6 * * *"   # daily, 06:17 UTC
  workflow_dispatch: {}
permissions:
  contents: read
jobs:
  collect:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 24
      - name: Collect, sign and push
        working-directory: collector
        env:
          CLOUDFLARE_API_TOKEN_READONLY: ${{ secrets.CLOUDFLARE_API_TOKEN_READONLY }}
          SAGENTIX_COLLECTOR_KEY: ${{ secrets.SAGENTIX_COLLECTOR_KEY }}
        run: |
          npm ci
          node src/cli.ts run --source cloudflare \
            --endpoint "${{ vars.SAGENTIX_ENDPOINT }}" --key-id "${{ vars.SAGENTIX_KEY_ID }}" \
            --out "$RUNNER_TEMP/sagentix-push.json"
      - uses: actions/upload-artifact@v4
        with:
          name: sagentix-push
          path: ${{ runner.temp }}/sagentix-push.json
          retention-days: 400
```

The uploaded artifact is the customer's copy of each push. To add the OPA checks, install `opa` and `tofu` in the job, write the state with `tofu show -json > "$RUNNER_TEMP/state.json"` (the state backend's read credentials stay in your secrets), and add `--tofu-state "$RUNNER_TEMP/state.json"`. Pin each action to a commit SHA in your own repository; the tags above are for readability.

## Checks

Each check reports one result per resource: a zone, an account, a certificate pack, a custom hostname, an Access application, an API token or an R2 bucket. `detail` states the value observed. A call refused for lack of permission, or for a feature the plan lacks, gives `skipped`; so does a check with nothing to judge (no Access application, no R2 bucket, no custom hostname). A check that looks for something configured (Gateway rules, notification policies, rate limiting rules) fails when it finds none.

| Check (`cloudflare.`…) | What passes |
| --- | --- |
| `min_tls_version` | Zone minimum TLS is 1.2 or 1.3 |
| `tls_1_3` | TLS 1.3 is on at the edge |
| `always_use_https` | HTTP is redirected to HTTPS |
| `automatic_https_rewrites` | Automatic HTTPS rewrites are on |
| `ssl_mode` | Origin connections use Full (strict) or Strict (SSL-Only Origin Pull) (`origin_pull`); both validate the origin certificate |
| `hsts` | HSTS on, max-age ≥ 31536000 s, includeSubDomains |
| `dnssec` | DNSSEC status is `active` |
| `waf_managed_ruleset` | An enabled `execute` rule in `http_request_firewall_managed` |
| `account_enforces_2fa` | The account enforces 2FA |
| `members_have_2fa` | Every accepted member has 2FA on |
| `audit_log_available` | The account audit log is readable and not empty |
| `browser_integrity_check` | Browser Integrity Check is on |
| `waf_custom_rules` | An enabled custom rule that blocks or challenges |
| `rate_limiting_rules` | An enabled rule in `http_ratelimit` |
| `bot_protection` | Bot Fight Mode on, or Super Bot Fight Mode blocking or challenging definitely automated traffic. On a zone with a CNAME to `cfargotunnel.com`, Cloudflare asks that definitely automated traffic stay allowed: likely automated traffic blocked or challenged passes, else skipped |
| `leaked_credential_checks` | Leaked credential detection is on |
| `edge_certificates_valid` | Each certificate pack active, with > 30 days left (uploaded), or for Cloudflare-managed packs > 14 days (3-month and 1-year), > 3 (1-month) or > 1 (2-week), against renewal windows of 30, 7 and 3 days |
| `custom_hostname_min_tls` | Each custom hostname requires TLS 1.2 or higher |
| `page_shield` | Client-side security (Page Shield) is enabled; script monitoring is on every plan, Free included |
| `security_txt` | Cloudflare serves a security.txt with a contact and an `Expires` after the run (RFC 9116 §2.5.5: after it the file is stale) |
| `super_admins_limited` | At most `--max-super-admins` members hold Super Administrator |
| `account_tokens_expire` | Each active account-owned API token has an expiry |
| `security_notifications` | An enabled notification policy for a DDoS, WAF anomaly, bot, BGP hijack, security insight or client-side security alert |
| `access_apps_have_policies` | Each Access application has an allow policy, or a Service Auth policy naming its service tokens or certificates, that names who may enter, and no bypass for everyone |
| `access_mfa_required` | Each allow policy of an Access application requires MFA: an `auth_method: mfa` rule, or Access independent MFA set on the policy, the application or the organisation (policy over application over organisation) |
| `access_session_duration` | Each Access application's session is 24 h or less for every allow policy: a policy's own session duration overrides the application's (unset means Access's 24 h default) |
| `gateway_dns_filtering` | An enabled Gateway DNS rule with action `block`, and at least one DNS location or enrolled device sending queries to Gateway (without one, the rule filters nothing) |
| `device_posture_rules` | At least one device posture rule |
| `r2_public_access_off` | Each R2 bucket's r2.dev public access is off |
| `gateway_antivirus` | Gateway anti-virus scans downloads (`settings.antivirus.enabled_download_phase`) and TLS decryption is on (`settings.tls_decrypt.enabled`), from `GET /accounts/{id}/gateway/configuration` (Zero Trust Read, no new scope) |

The OPA policies test 8 of these (the six TLS checks, `dnssec` and `waf_managed_ruleset`) against the OpenTofu state. Their results carry the same check ids, with resource `tofu <resource address>`, so sos-app shows the deployed value and the declared value side by side.

Left out on purpose: Logpush jobs (listing them requires Logs Write, `#logs:edit`, so a read-only token cannot), user-owned API tokens (an account token cannot read them), and Workers behind Access (routes do not map reliably to Access applications). HTTP/2, HTTP/3 and email obfuscation were judged too thin to count as evidence.

## Cloud, ticketing and training sources

Five more sources sit beside Cloudflare: `aws`, `azure`, `gcp`, `jira` and `lms`. Each follows the same rules: read-only credentials taken from the CI environment, one result per resource with the observed value in `detail`, `skipped` (never `pass`) when a call is refused or the feature is off, pagination followed to the end (since W4-05, an Azure list still carrying a `nextLink` after 200 pages, or a Cloudflare list short of its `result_info.total_pages` after 200, is skipped with that reason rather than judged on its first part), retry with exponential backoff on throttling (429 and 503, AWS's `Throttling` family too, honouring `Retry-After`), and every credential value scrubbed from resources and details before anything is signed. No result carries a person's name or email: IAM users go out as user ids (`AIDA…`), Jira as issue keys, training records as the person ids the customer's export uses.

None of the five adds an npm dependency. AWS requests are signed with SigV4 in `src/sources/aws/sigv4.ts` (about 70 lines of `node:crypto`, tested against AWS's published vectors), XML replies are read by a 60-line reader in `src/sources/aws/xml.ts`, and Azure, GCP and Jira are plain REST over Node's `fetch`. An SDK would have added a dozen packages per cloud to read about 25 endpoints.

### AWS

**Create:** apply `iac/aws/evidence-role` (an IAM role with the AWS managed **SecurityAudit** policy, `arn:aws:iam::aws:policy/SecurityAudit`, trusted by GitHub Actions OIDC for one repository). ViewOnlyAccess is not enough: it lacks the credential report, KMS rotation status and bucket encryption, and those checks come back `skipped`.

**Credentials:** `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` and `AWS_SESSION_TOKEN`, which `aws-actions/configure-aws-credentials` exports after assuming the role; or `AWS_ROLE_ARN` with `AWS_WEB_IDENTITY_TOKEN_FILE` (the collector calls `AssumeRoleWithWebIdentity`). Inside an Amazon Elastic Container Service (ECS) task it takes the task role from `AWS_CONTAINER_CREDENTIALS_RELATIVE_URI` (since 0.7.0), always at the fixed address 169.254.170.2. Shared config profiles, SSO and the EC2 instance metadata endpoint are not read. `--aws-role-arn` with `--aws-external-id` assumes a second role first, for the cross-account path.

**In your own account:** `deploy/aws/` holds two CloudFormation templates that run the collector daily on AWS Fargate with a read-only role, and names every permission ([README](deploy/aws/README.md)).

**Options:** `--aws-regions us-east-1,ca-central-1` (default `AWS_REGION`, else us-east-1; the first is the home region for CloudTrail and S3 Control), `--aws-key-max-age-days` (default 90), `--aws-inactive-days` (default 90, for `iam_users_inactive`), `--aws-session-max-hours` (default 8) and `--aws-drift-max-days` (default 90).

**Several accounts (0.7.0):** `--aws-org-role sagentix-collector-readonly` lists the AWS Organization's accounts (`organizations:ListAccounts`, from the management account or a delegated administrator) and reads each active one through the role of that name. An account that refuses the role comes back `skipped`; the others are still read. Account names and e-mail addresses are dropped.

**Environments (0.7.0):** `--aws-environments 111122223333=production,444455556666=staging` says what each account is for; a tag on the account or the resource (`--aws-environment-tag`, default `Environment`) says it too. Each result then carries `environment`: production, staging, test or other. A resource's own tag wins over its account; the list wins over an account's tag.

The client sends only actions named `Get*`, `List*` or `Describe*`, plus `iam:GenerateCredentialReport` (it makes IAM build the report the collector then reads) and the two STS calls that open the session; anything else throws before it is signed. One run covers the credentials' account, unless `--aws-org-role` is given.

```sh
node src/cli.ts run --source aws --aws-regions us-east-1,ca-central-1 \
  --endpoint https://<sos-app host> --key-id <key id> --key sagentix-collector.pem --dry-run
```

| Check (`aws.`…) | What passes |
| --- | --- |
| `root_mfa` | The root user has MFA enabled, or has no password, access key or signing certificate (`GetAccountSummary` reports all three as 0) |
| `root_no_access_keys` | The root user has no access keys |
| `iam_users_mfa` | Each IAM user with a console password has MFA |
| `access_keys_rotated` | Each active IAM access key was rotated within 90 days |
| `password_policy` | The account password policy requires 14 characters and prevents reuse |
| `cloudtrail_multi_region` | A multi-region CloudTrail trail is logging, with log file validation |
| `cloudtrail_kms_encrypted` | Each CloudTrail trail encrypts its log files with a KMS key |
| `guardduty_enabled` | GuardDuty has an enabled detector in the region |
| `securityhub_enabled` | Security Hub CSPM is enabled in the region (detail also reports AWS Security Hub) |
| `config_recorder_on` | An AWS Config recorder is recording in the region |
| `s3_account_public_access_block` | S3 Block Public Access is on at the account level (all four settings) |
| `s3_bucket_encryption` | Each S3 bucket has default encryption |
| `ebs_encryption_default` | EBS encryption by default is on in the region |
| `rds_encrypted` | Each RDS DB instance has encrypted storage |
| `rds_not_public` | Each RDS DB instance is not publicly accessible |
| `rds_automated_backups` | Each RDS DB instance keeps automated backups (retention of 1 day or more) |
| `sg_no_open_admin_ports` | No security group allows SSH (22) or RDP (3389) from 0.0.0.0/0 or ::/0 |
| `kms_rotation` | Each enabled symmetric customer-managed KMS key has automatic rotation on |
| `backup_plans_exist` | At least one AWS Backup plan exists in the region |
| `vpc_flow_logs` | Each VPC has an active flow log |
| `access_analyzer_enabled` | IAM Access Analyzer has an active analyzer in the region |
| `iam_users_inactive` | No IAM user's console password and active keys have all gone unused for 90 days (credential report) |
| `s3_bucket_not_public` | No bucket is public through its policy (`GetBucketPolicyStatus`) or ACL (`GetBucketAcl`), unless Block Public Access already restricts both |
| `guardduty_malware_protection` | An enabled GuardDuty detector has `EBS_MALWARE_PROTECTION` on in the region |
| `ssm_patch_compliance` | Each running EC2 instance is `COMPLIANT` in Patch Manager (`ListResourceComplianceSummaries`, ComplianceType Patch); no Patch summary fails |
| `backup_jobs_succeeded` | Each resource's latest AWS Backup job in the last `--aws-backup-window-days` (default 7) is `COMPLETED` (`ListBackupJobs`, `backup:ListBackupJobs`); no finished job fails |
| `restore_tested` | At least one `COMPLETED` restore job in the last `--aws-restore-test-days` (default 365) (`ListRestoreJobs`, `backup:ListRestoreJobs`; restore testing plans write these too) |
| `s3_object_lock_in_use` | At least one S3 bucket is versioned and keeps objects under an Object Lock retention |
| `identity_center_session_length` | Each IAM Identity Center permission set ends its session within 8 hours |
| `cognito_mfa_required` | Each Cognito user pool requires MFA for password sign-in |
| `cognito_password_policy` | Each Cognito user pool requires passwords of 14 characters, with temporary ones valid 7 days or less |
| `cognito_threat_protection` | Each Cognito user pool has threat protection in full-function mode |
| `cognito_deletion_protection` | Each Cognito user pool has deletion protection on |
| `cognito_client_tokens` | Each Cognito app client keeps Cognito's default token lifetimes or shorter, and can revoke tokens |
| `ecs_not_privileged` | No container of an ECS task in use is privileged |
| `ecs_non_root_user` | Each Linux container of an ECS task in use names a user other than root |
| `ecs_readonly_root_fs` | Each Linux container of an ECS task in use has a read-only root file system |
| `ecs_host_isolation` | No ECS task in use shares the host's process, inter-process or network namespace |
| `ecs_no_plaintext_secrets` | No ECS task in use passes a secret as a plain-text environment variable |
| `ecs_logging` | Each container of an ECS task in use has a log driver |
| `ecs_no_public_ip` | No ECS service gives its tasks a public IP address |
| `elb_https_redirect` | Each application load balancer redirects HTTP to HTTPS, or has no HTTP listener |
| `elb_tls_policy` | Each load balancer's HTTPS and TLS listeners accept TLS 1.2 or later only |
| `elb_access_logs` | Each application load balancer keeps access logs |
| `elb_deletion_protection` | Each load balancer has deletion protection on |
| `route53_dnssec` | Each public Route 53 hosted zone is signed with DNSSEC |
| `route53_query_logging` | Each public Route 53 hosted zone logs DNS queries |
| `route53_domain_lock` | Each domain registered with Route 53 has its transfer lock on |
| `route53_domain_renewal` | Each domain registered with Route 53 renews by itself |
| `cfn_termination_protection` | Each CloudFormation stack has termination protection on |
| `cfn_no_drift` | Each CloudFormation stack was checked for drift within 90 days and matches its template |
| `workspaces_encrypted` | Each Amazon WorkSpace has its root and user volumes encrypted |
| `workspaces_ip_restricted` | Each WorkSpaces directory limits the addresses people may connect from |
| `workspaces_second_factor` | No WorkSpaces directory relies on the directory password alone |
| `workspaces_maintenance` | Each WorkSpaces directory keeps maintenance mode on |
| `rds_deletion_protection` | Each RDS DB instance and Aurora cluster has deletion protection on |
| `rds_minor_upgrades` | Each RDS DB instance installs minor engine versions by itself |
| `rds_password_managed` | Each RDS database uses IAM authentication, or has RDS keep and rotate its master password |
| `rds_tls_required` | Each RDS database refuses a connection without TLS |
| `rds_multi_az` | Each production RDS DB instance has a standby in a second Availability Zone |
| `alarm_root_use` | An alarm that reaches somebody watches use of the root user |
| `alarm_iam_changes` | An alarm that reaches somebody watches changes to IAM policies |
| `alarm_signin_failures` | An alarm that reaches somebody watches failed console sign-ins |
| `prod_own_account` | Production runs in an AWS account of its own |
| `prod_snapshots_stay` | No snapshot of a production database is shared with a non-production account or made public |

The four checks added on 2026-10-26 need no new permission: SecurityAudit (policy v94) grants `s3:GetBucket*`, `ec2:Describe*` and `ssm:ListResourceComplianceSummaries`. Nor do the 37 added on 2026-12-14 (policy v96); only `restore_tested` needs ViewOnlyAccess beside it. Where one of the 37 reads the setting a Prowler check reads, on the same resource, sos-app lets this one decide. Two replies can hold a secret, a Cognito app client's and a directory's RADIUS shared secret: the code takes the fields it names and nothing else, and a test holds it to that.

`iam_users_inactive`, `s3_bucket_not_public` and `ssm_patch_compliance` overlap Prowler checks on purpose: they serve a client whose role stays at SecurityAudit alone, without the runner image or Prowler's extra read policy.

### Azure

**Create:** apply `iac/azure/evidence-role` (an Entra application and service principal with a federated credential for one GitHub Actions workflow, and the built-in roles **Reader** and **Security Reader** at subscription scope). It creates no client secret. Entra ID itself (users, conditional access) belongs to the `entra` source; this one reads Azure Resource Manager only.

**Credentials,** first match wins: `AZURE_ACCESS_TOKEN` (for example from `az account get-access-token --resource https://management.azure.com/` after `azure/login`); `AZURE_TENANT_ID` + `AZURE_CLIENT_ID` + `AZURE_FEDERATED_TOKEN_FILE`; `AZURE_TENANT_ID` + `AZURE_CLIENT_ID` + `AZURE_CLIENT_SECRET`. The token request is the only POST; every other call is a GET to `https://management.azure.com/`, and the client refuses any other host.

**Options:** `--azure-subscription <id>` (repeatable; default every enabled subscription the identity can list), `--azure-min-secure-score <percent>` (default 0, so a readable score passes).

```sh
node src/cli.ts run --source azure --azure-subscription 00000000-0000-0000-0000-000000000000 \
  --endpoint https://<sos-app host> --key-id <key id> --key sagentix-collector.pem --dry-run
```

| Check (`azure.`…) | What passes |
| --- | --- |
| `defender_plans` | Each Defender for Cloud plan is on (Standard tier) where the subscription holds a resource type it protects (`/resources?$filter=resourceType eq '…'`); Arm always; a plan with nothing to protect is skipped |
| `secure_score` | The Defender for Cloud secure score is readable and at or above the set threshold |
| `activity_log_export` | The subscription's activity log is exported, Administrative events included |
| `keyvault_recoverable` | Each key vault has soft delete and purge protection on |
| `storage_secure_transfer` | Each storage account accepts HTTPS only |
| `storage_no_public_blob` | Each storage account disallows anonymous blob access |
| `storage_min_tls` | Each storage account requires TLS 1.2 or higher |
| `sql_tde` | Each Azure SQL database has transparent data encryption enabled |
| `nsg_no_open_admin_ports` | No network security group allows SSH (22) or RDP (3389) in from the Internet |
| `policy_assignments` | At least one Azure Policy assignment applies to the subscription |
| `disk_encryption` | Each managed disk is encrypted at rest (platform key, customer key, both, or Azure Disk Encryption) |
| `backup_protected_items` | Each Recovery Services vault protects at least one item, and the subscription has a vault |
| `sql_firewall_not_open` | No Azure SQL server-level firewall rule spans more than a /8, unless public network access is Disabled; Allow Azure services is reported |
| `vm_patches_current` | Each running VM's last patch assessment (instance view `patchStatus`) succeeded within 7 days with 0 critical or security patches pending |
| `backup_jobs_succeeded` | Each protected item's latest Backup job in a vault (Backup Jobs - List, last `--azure-backup-window-days`, default 7) is `Completed` or `CompletedWithWarnings` |
| `restore_tested` | A `Restore` job with status `Completed` in any vault within `--azure-restore-test-days` (default 365) |
| `log_analytics_retention` | Each Log Analytics workspace's `retentionInDays` is at least `--azure-log-retention-days` (default 365; Microsoft Sentinel keeps its data there) |

The 2026-10-26 additions read `/resources` (filtered by type), `Microsoft.Sql/servers/{s}/firewallRules`, `Microsoft.Compute/virtualMachines` and `{vm}/instanceView`, all GETs that Reader grants; no role changes.

### GCP

**Create:** apply `iac/gcp/evidence-role` (a service account with **roles/viewer**, **roles/iam.securityReviewer**, **roles/cloudasset.viewer** and **roles/osconfig.vulnerabilityReportViewer** on the project, and Workload Identity Federation for one GitHub repository). No check uses `roles/cloudasset.viewer` yet; it is granted so the identity matches the other clouds' inventory reach. Set `organization_id` to add **roles/iam.securityReviewer on the organization**: read-only (Google's IAM roles reference, read 2026-10-26, lists only `list`, `getIamPolicy`, two `get`, `logging.queries.usePrivate` and `listTagBindings` permissions for it), and the only way `data_access_audit_logs` sees audit settings made on the organization or a folder. `roles/osconfig.vulnerabilityReportViewer` holds `osconfig.vulnerabilityReports.get`, `.list`, `resourcemanager.projects.get` and `.list`, nothing else (roles-permissions/osconfig, read 2026-10-26).

**Credentials:** `GOOGLE_OAUTH_ACCESS_TOKEN`, which `google-github-actions/auth` produces with `token_format: access_token`. Every call is a GET except `POST …:getIamPolicy` and `POST v1/projects/{p}:getAncestry`, which are reads; the client refuses any other POST. IAM bindings are read for the audit config and bucket checks and never reported.

**Options:** `--gcp-project <id>` (repeatable; required, or every check is skipped), `--gcp-org-constraints` (default `iam.disableServiceAccountKeyCreation,storage.publicAccessPrevention`), `--gcp-key-max-age-days` (default 90).

```sh
node src/cli.ts run --source gcp --gcp-project acme-prod \
  --endpoint https://<sos-app host> --key-id <key id> --key sagentix-collector.pem --dry-run
```

| Check (`gcp.`…) | What passes |
| --- | --- |
| `data_access_audit_logs` | Data Access audit logs (DATA_READ and DATA_WRITE) are on for allServices, on the project or, joined, its folders and organization (skipped when an ancestor's policy is unreadable) |
| `org_policy_enforced` | Each listed boolean organization policy constraint is enforced on the project |
| `sa_keys_rotated` | No enabled user-managed service account key is older than the limit (default 90 days) |
| `bucket_not_public` | No Cloud Storage bucket grants a role to allUsers or allAuthenticatedUsers |
| `cloudsql_no_public_ip` | Each Cloud SQL instance has no public IPv4 address |
| `cloudsql_ssl_required` | Each Cloud SQL instance accepts only encrypted connections |
| `firewall_no_open_admin_ports` | No enabled ingress firewall rule allows TCP 22 or 3389 from 0.0.0.0/0 or ::/0 |
| `scc_api_enabled` | The Security Command Center API is enabled on the project |
| `kms_rotation` | Each symmetric Cloud KMS key rotates automatically every 365 days or less |
| `vpc_flow_logs` | Each private subnetwork has VPC flow logs on, in its own `logConfig` or through a Network Management API configuration for it, its network or the organization |
| `vm_os_vulnerabilities` | Each running Compute Engine VM has an OS Config vulnerability report under 7 days old whose `highestUpgradableCveSeverity` is below HIGH; no report fails |
| `cloudsql_backup_runs_succeeded` | Each Cloud SQL instance's latest backup run in the last `--gcp-backup-window-days` (default 7) is `SUCCESSFUL` (`backupRuns.list`, `cloudsql.backupRuns.list`) |
| `log_bucket_retention` | `_Default` and every bucket the organization made keep logs at least `--gcp-log-retention-days` (default 365) (`locations/-/buckets`, `logging.buckets.list` in `roles/logging.viewer`); `_Required` is not judged |

### Jira

**Create:** a Jira Cloud account that holds only the **Browse projects** project permission on the projects the queries name, and an API token for it.

**Credentials:** `JIRA_BASE_URL` (https only), `JIRA_EMAIL`, `JIRA_API_TOKEN`. A token with the one scope `read:jira-work` is enough; the collector finds the gateway such a token needs. It calls `GET /rest/api/3/search/jql`, paging with `nextPageToken`, and asks only for dates, type, status, links and the approval field, never a summary or description; and `GET /rest/api/3/permissionscheme`, to see whether a project is open to the public.

**Options:** `--jira-change-jql` with `--jira-approval-field <field id>`, `--jira-incident-jql` with `--jira-incident-sla-hours` (default 72), `--jira-security-jql` with `--jira-security-max-age-days` (default 30), `--jira-access-request-jql` (judged by the same approval field), `--jira-lookback-days` (default 90), `--jira-population-days` (default 365: how far back changes, incidents and access requests are listed for an auditor's sample). A check whose query is not given is skipped. Each check gives one result per query, with counts and up to 50 failing issue keys.

```sh
node src/cli.ts run --source jira \
  --jira-change-jql 'project = CHG' --jira-approval-field customfield_10050 \
  --jira-incident-jql 'project = INC' --jira-security-jql 'labels = security' \
  --endpoint https://<sos-app host> --key-id <key id> --key sagentix-collector.pem --dry-run
```

These show that change, incident and security-issue records exist and how they are handled. They do not show that the process behind them is sound.

| Check (`jira.`…) | What passes |
| --- | --- |
| `change_approval` | Change records from the last 90 days carry an approval or reviewer |
| `incident_sla` | Incidents from the last 90 days were resolved within the SLA |
| `security_issue_age` | No security issue stays open longer than the allowed age |

### Confluence, Atlassian organization, Statuspage, Bitbucket and Jenkins

Five sources added on 2026-12-14. Each sends GET requests only, names spaces, accounts, repositories and incidents by id or key, and never sends a title, a name or an email. What each passes is in its checks' titles; what it cannot read stays a file you upload.

| Source | Credentials | Main options | What no read-only API shows |
| --- | --- | --- | --- |
| `confluence` | `CONFLUENCE_BASE_URL`, `CONFLUENCE_EMAIL`, `CONFLUENCE_API_TOKEN` (scopes `read:space`, `read:space.permission`, `read:configuration`, `read:page`, `read:group`, `read:user`, each ending in `:confluence`) | `--confluence-confidential-space`, `--confluence-restricted-space`, `--confluence-everyone-group` | the site's anonymous-access switch; public links |
| `atlassian` | `ATLASSIAN_ORG_API_KEY` (scopes `read:accounts:admin`, `read:directories:admin`, `read:domains:admin`, `read:tokens:admin`, `read:keys:admin`, `read:events:admin`) | `--atlassian-org`, `--atlassian-idp` | the authentication policies: single sign-on enforced, two-step verification mandatory |
| `statuspage` | none: the page's public API | `--statuspage-url`, `--statuspage-notice-hours` | anything past the 50 most recent incidents; subscriber counts |
| `bitbucket` | `BITBUCKET_EMAIL`, `BITBUCKET_API_TOKEN` (scopes `read:repository:bitbucket`, `read:pullrequest:bitbucket`, `read:workspace:bitbucket`) | `--bitbucket-workspace`, `--bitbucket-repo`, `--bitbucket-public-repo` | branch restrictions (they need an admin scope to read); required two-step verification |
| `jenkins` | `JENKINS_URL` (https, or the same machine), `JENKINS_USER`, `JENKINS_API_TOKEN` (Overall/Read, Job/Read, Overall/SystemRead) | `--jenkins-deploy-job` | the sign-in realm, who holds which permission, the script approval queue |

`atlassian` can also stand among the identity providers of an HR source: `--bamboohr-idp okta,atlassian` gives one result per leaver and system.

### Zendesk, HubSpot, Slack, Duo, Sentry, Splunk and Azure Virtual Desktop

Six sources and three Azure and Entra ID checks added on 2026-12-14, 32 checks in all. Each sends GET requests only (Zendesk's and Duo's token or signature work happens on the Mac or runner; Zendesk's token request is the one POST, to its own token endpoint), counts people instead of naming them, and never sends an email address. None was run against a live account yet: the checks rest on each vendor's documented answers, read that day.

| Source | Credentials | Main options | What no read-only API shows |
| --- | --- | --- | --- |
| `zendesk` | `ZENDESK_CLIENT_ID`, `ZENDESK_CLIENT_SECRET` (an admin's OAuth client allowed only `read security:read account_settings:read users:read`) | `--zendesk-subdomain`, `--zendesk-max-admins`, `--zendesk-require-ip-restriction` | the API token list; automatic redaction; attachment expiry |
| `hubspot` | `HUBSPOT_SERVICE_KEY` (scopes `settings.users.read`, `account-info.security.read`) | `--hubspot-max-super-admins`, `--hubspot-dormant-days` | whether two-step sign-in or single sign-on is required; connected apps and their scopes |
| `slack` | `SLACK_TOKEN` (a workspace admin's user token: `users:read`, `users:read.email`, `channels:read`, `groups:read`) | `--slack-max-admins`, `--slack-external-channel`, `--slack-sso` | single sign-on or 2FA required, session length, app approval, retention (Enterprise Admin API only) |
| `duo` | `DUO_API_HOST`, `DUO_IKEY`, `DUO_SKEY` (Admin API: Grant resource - Read, Grant administrators - Read; v5 signature) | `--duo-max-owners`, `--duo-require-trusted-endpoints` | account settings (they need Grant settings, which also writes) |
| `sentry` | `SENTRY_AUTH_TOKEN` (service account: `org:read`, `member:read`, `project:read`) | `--sentry-org`, `--sentry-url`, `--sentry-max-owners` | how long events are kept |
| `splunk` | `SPLUNK_TOKEN` (a role with no write capability; Splunk Cloud: the search-api allow list) | `--splunk-url`, `--splunk-index`, `--splunk-admin-role`, `--splunk-quiet-hours`, `--splunk-retention-days` | users, SAML single sign-on, which hosts went quiet (each needs a capability that can also write, or a search, which is a POST) |

Azure reads each Virtual Desktop host pool's redirection settings and diagnostic settings with the Reader role it already holds (`--azure-avd-redirection-allowed` names a pool where redirection is on by intent). Entra ID judges `ca_avd_mfa` when `--entra-avd` is given. `slack` can also stand among the identity providers of an HR source: `--bamboohr-idp okta,slack` looks each leaver up in Slack, which keeps its own accounts.

### Lists for an auditor's sample

Jira changes, incidents and access requests, Bitbucket's merged pull requests, Jenkins deployments and Statuspage's incidents and maintenances come with a `population`: one line per record of the period (id, type, dates, state), at most 5,000. `complete` is false when the source could not read every record, and sos-app then refuses to sample from it. An sos-app older than 2026-12-14 ignores the field.

### Training records (LMS)

No LMS shares an API worth targeting, so this source reads two CSV files the customer exports: `--training-csv` with columns `person_id`, `course`, `completed_on` (ISO date), and `--roster-csv` with columns `person_id`, `role`. Nothing is called over the network and no credential is needed.

**Options:** `--lms-awareness-course` (case-insensitive text a course name must contain; default "security awareness"), `--lms-role-course` (default "role-based"), `--lms-privileged-roles` (default `admin,administrator,privileged`), `--lms-max-age-days` (default 365). Each check gives one result for the roster, with counts and up to 50 person ids; no other column and no other course name leaves the machine.

```sh
node src/cli.ts run --source lms --training-csv lms-export.csv --roster-csv roster.csv \
  --endpoint https://<sos-app host> --key-id <key id> --key sagentix-collector.pem --dry-run
```

| Check (`lms.`…) | What passes |
| --- | --- |
| `security_awareness_current` | Everyone on the roster completed security awareness training within 12 months |
| `role_based_training_current` | People in privileged roles completed role-based training within 12 months |

### HR systems: BambooHR and Rippling

Two sources read joiners, leavers and the org chart from the HR system (2026-11-07), and one shared module judges both (`src/sources/hris_common.ts`): one result per person in the period, named by the HR system's employee id, so an auditor's population of leavers or hires is the list of results. Names, photos and compensation are never asked for; the work email is used only to look the person up in the identity provider and in the LMS export.

The leaver check joins each person who left with the identity provider named by `--bamboohr-idp` or `--rippling-idp` (`okta`, `entra`, `google_workspace` or `jumpcloud`), through `src/sources/directory.ts` and that provider's own read-only variables, so it adds no permission and no second copy of the identity checks. Okta's `statusChanged`, Google's `suspensionTime`, the Entra directory audit (7 or 30 days) and deleted-items list (30 days), and Google's `DELETE_USER` events (6 months) date the removal; JumpCloud records no time. A removal without a time, or no account under the email, passes marked incomplete (`complete: false`), which sos-app does not count as a pass.

**BambooHR.** An API key the customer makes under a user whose access level reads, and edits nothing in, the fields below (BambooHR has no read-only key; the key carries its user's access). `BAMBOOHR_API_KEY`; `--bamboohr-company` is the subdomain. Reads `GET https://<company>.bamboohr.com/api/v1/employees?filter[status]=active|inactive&fields=workEmail,hireDate,terminationDate,supervisorEId,jobTitle[,<ack field>,<background field>]`, following `_links.next`. A field the key's user cannot read (`_restrictedFields`) is reported as unreadable. Docs read 2026-11-07: https://documentation.bamboohr.com/docs/api-details, https://documentation.bamboohr.com/docs/getting-started, https://documentation.bamboohr.com/reference/list-employees, https://documentation.bamboohr.com/docs/list-of-field-names.

**Rippling.** An API token made under Developer > API credentials with the single scope `workers.read` (`RIPPLING_API_TOKEN`). Reads `GET https://rest.ripplingapis.com/workers/?limit=100`, following `next_link`. Rippling revokes a token unused for 30 days. Docs read 2026-11-07: https://developer.rippling.com/documentation/rest-api/essentials/api-tokens, https://developer.rippling.com/documentation/rest-api/reference/list-workers.md, https://developer.rippling.com/documentation/rest-api/essentials/pagination, https://developer.rippling.com/documentation/rest-api/essentials/api-limits.

**Options** (`bamboohr-` or `rippling-` prefix): `-idp`, `-since` (default 365 days ago), `-access-hours` (default 24), `-training-days` (default 30; reads the `lms` source's `--training-csv`), `-max-without-manager` (default 1), `-ack-field` and `-background-field` (the date fields that record the code of conduct or acceptable-use acknowledgement and a background check; without one, its check is skipped).

```sh
node src/cli.ts run --source bamboohr,lms --bamboohr-company acme --bamboohr-idp okta --bamboohr-ack-field customCodeOfConduct \
  --training-csv lms-export.csv --roster-csv roster.csv --endpoint https://<sos-app host> --key-id <key id> --key sagentix-collector.pem --dry-run
```

| Check (`bamboohr.` or `rippling.`…) | What passes |
| --- | --- |
| `leaver_access_removed` | Each leaver of the period lost identity-provider access within `-access-hours` of the end of the last day |
| `hire_acknowledgement` | Each hire of the period has the acknowledgement date recorded |
| `hire_training` | Each hire completed a security awareness course within `-training-days` of starting |
| `hire_background_check` | Each hire has the background-check date recorded |
| `org_chart_complete` | Every active person has a manager in the HR system and a job title; at most `-max-without-manager` have none |

Workday and ADP are not sources yet. ADP's Workforce Now API needs a paid API Central subscription and a certificate (https://apps.adp.com/en-US/apps/410612/adp-api-central-for-adp-workforce-now/features, read 2026-11-07). Workday's public workers API documents no hire or termination date and needs an API client registered for an Integration System User; whether a customer without Workday Extend can register one was not confirmed (https://developer.workday.com/doc/dan1370797991225.md, read 2026-11-07).

### Gusto (`gusto`)

Gusto (2026-11-26) is judged by the same module as BambooHR and Rippling, so it has the five checks above under `gusto.` and the same `gusto-` options, plus two of its own. **Credential:** an OAuth 2.0 (Open Authorization) access token for one company, made through the customer's own Gusto app: "Only primary admins or full access admins on the Gusto account can enable and authenticate a new application's access" (https://docs.gusto.com/app-integrations/docs/oauth2.md, read 2026-11-26). `GUSTO_ACCESS_TOKEN`, with `--gusto-company <company uuid>`. Gusto assigns an app its scopes at review (https://docs.gusto.com/app-integrations/docs/scopes.md); the collector needs `employees:read`, and `employments:read` only when a terminated employee comes back without a termination. A Gusto access token lasts 2 hours and its refresh token works once, so the token must be made just before each run; the collector does not refresh or store it.

Reads `GET https://api.gusto.com/v1/companies/{company_uuid}/employees?terminated=false|true&page=N&per=100` (with `include=custom_fields` only when `-ack-field` or `-background-field` is named), and `GET /v1/employees/{uuid}/terminations` for a leaver whose list entry has no termination, with `X-Gusto-API-Version: 2026-06-15`. `--gusto-demo` reads `api.gusto-demo.com` instead. The list answers with names, personal email and birth date whatever is asked; each employee is cut down to its uuid, work email, dates, manager uuid and job title as it is read. `collector doctor` also reads `GET /v1/token_info`: the token's company must be `--gusto-company`, and a write scope is a least-privilege warning. Docs read 2026-11-26: https://docs.gusto.com/app-integrations/docs/authentication.md, https://docs.gusto.com/app-integrations/reference/get-v1-companies-company_id-employees.md, https://docs.gusto.com/app-integrations/reference/get-v1-employees-employee_id-terminations.md, https://docs.gusto.com/app-integrations/reference/get-v1-token-info.md, https://docs.gusto.com/app-integrations/docs/pagination.md, https://docs.gusto.com/app-integrations/docs/rate-limits.md (200 requests a minute per token).

**Options:** the `gusto-` forms of the options above, `--gusto-onboarding-days` (default 30) and `--gusto-demo`.

| Check (`gusto.`…) | What passes |
| --- | --- |
| `onboarding_complete` | Each hire of the period finished Gusto onboarding (`onboarding_status` `onboarding_completed`) within `--gusto-onboarding-days`; one more line for everyone active who started earlier |
| `termination_recorded` | Every terminated employee has a termination with an effective date (the last day), so the leaver check can time access removal |

A Gusto termination records no time it was entered, so timeliness is judged on identity-provider access after the last day (`gusto.leaver_access_removed`), not on when HR keyed it.

### Vulnerability scanner results (`vulnscan`)

Reads export files the customer's scanner already wrote; it never runs a scan and holds no scanner credential. Formats: a `.nessus` file (NessusClientData_v2), a Tenable Vulnerability Management vulnerability or asset export chunk (`.json`), or a Qualys VMDR host list detection (`.xml`). The exports need the scanner's read-only role: Tenable, "at least the Basic [16] user permission" with "Can View" on the assets; Qualys, Reader. Wiz is not read: its documentation sits behind a sign-in (2026-11-07).

**Options:** `--vulnscan-report <file>` (repeatable), `--vulnscan-inventory <file>` (CSV with a hostname, fqdn, name, ip or address column; a JSON array; or one name per line), `--vulnscan-max-age-days` (default 30: monthly, as FedRAMP's Continuous Monitoring Playbook asks), `--vulnscan-sla critical=30,high=30,medium=90,low=180` (the default, FedRAMP's POA&M windows; FedRAMP's 2026 Vulnerability Detection and Response rules replace them with impact-based timeframes, so set yours).

```sh
node src/cli.ts run --source vulnscan --vulnscan-report scans/monthly.nessus --vulnscan-report scans/assets.json \
  --vulnscan-inventory cmdb.csv --endpoint https://<sos-app host> --key-id <key id> --key sagentix-collector.pem --dry-run
```

| Check (`vulnscan.`…) | What passes |
| --- | --- |
| `authenticated_coverage` | Every inventory asset appears in a scan whose credentials worked (plugin 19506, `last_authenticated_scan_date` at the last scan, or Qualys `LAST_VM_AUTH_SCANNED_DATE` at `LAST_VM_SCANNED_DATE`); skipped without an inventory |
| `scan_recent` | Every asset (the inventory's, else every scanned host) was scanned within `--vulnscan-max-age-days` |
| `findings_within_sla` | No open finding (Tenable OPEN or REOPENED, Qualys confirmed and not Fixed) older than its severity's window since first found; skipped for a `.nessus` file, which has no first-found date |

[Unverified] The `.nessus` tags `host-ip`, `host-fqdn` and `HOST_END_TIMESTAMP`, and plugin 19506's output line `Credentialed checks : yes`, are read but are not shown in Tenable's public documents (read 2026-11-07); a host without a credential record counts as not covered. Results carry counts, ages, severities and plugin or QID numbers, never a finding's output; inventory names appear only for the assets that fail.

### Log correlation records (`logcorrelation`)

Reads the daily record of a correlation job that has already put several audit logs into one timeline and marked each flag explained or unexplained (format `sagentix-log-correlation/1`, 2026-11-30). Sagentix's own SIEM writes it every day (Cloudflare audit log, Workers versions, AWS CloudTrail, GitHub, Google Workspace, Microsoft Entra, Stripe, the application's audit events; until 2026-12-07 a daily Mac job did); a security information and event management (SIEM) system may write the same format from its own correlation. The collector holds no credential for any of those logs. The format: `schema`, `generatedAt`, `sources[]` (each `id`, `status` `ok`, `unavailable` or `error`, and `explained: true` for a gap a person accepted) and `flags[]` (each with `status` `explained` or `unexplained`); the rest of the record (the timeline, actors, addresses) stays local, and results carry counts, source ids and flag categories only.

**Options:** `--logcorrelation-report <file or folder>` (repeatable; for a folder, the newest file named `YYYY-MM-DD.json` directly inside it), `--logcorrelation-max-age-hours` (default 26).

```sh
node src/cli.ts run --source logcorrelation --logcorrelation-report ~/Sagentix-records/log-correlation/siem \
  --endpoint https://<sos-app host> --key-id <key id> --key sagentix-collector.pem --dry-run
```

In a config file: `"sources": { "logcorrelation": { "logcorrelation-report": ["/path/to/records"] } }`.

| Check (`logcorrelation.`…) | What passes |
| --- | --- |
| `ran_recently` | The newest record is at most 26 hours old and every source in it is `ok`, or not `ok` with a reviewed reason |
| `no_unexplained_flags` | No flag in that record is `unexplained`; skipped when the record is too old to describe today |

### Stripe

**Create:** in the Stripe Dashboard (live mode), Developers > API keys > **Create restricted key**, with every permission left at **None** except **Webhook Endpoints: Read**. A secret key (`sk_live_…`, `sk_test_…`) is refused before any request: it can do anything in the account and cannot be narrowed (docs.stripe.com/keys, read 2026-11-02).

**Credentials:** `STRIPE_API_KEY` (`rk_live_…`; an `rk_test_…` sandbox key works and marks each resource "(sandbox)"). The collector calls one endpoint, `GET /v1/webhook_endpoints`, paging with `starting_after`, and sends endpoint ids and URL hosts only, never a path or a signing secret.

Stripe's API does not show team members, their two-step authentication, the API key inventory, key access policies or Radar rules. Those stay manual evidence.

| Check (`stripe.`…) | What passes |
| --- | --- |
| `webhooks_https` | Every enabled webhook endpoint receives events over HTTPS |
| `webhook_events_scoped` | No enabled webhook endpoint subscribes to every event (`*`) |

### Resend

**Start with no key (DNS only, W4-04).** Resend has no read-only permission: its API keys are `full_access` ("Can create, delete, get, and update any resource") or `sending_access` ("Can only send emails"), and a sending key cannot list domains or keys (https://resend.com/docs/api-reference/api-keys/create-api-key, read again 2026-11-26). So the narrowest way is no key at all: `--resend-domain mail.example.com` (comma-separated, or repeated) judges `sending_domains_authenticated` from public DNS, the DKIM key at `resend._domainkey.<domain>` and an SPF record at `send.<domain>` (`--resend-return-path` if the domain was added with a custom Return-Path; https://resend.com/docs/guides/dns/cloudflare and https://resend.com/docs/dashboard/domains/custom-return-path, read 2026-11-26). The two API-key checks are then `skipped`, with that reason.

**Create (only for the API-key checks):** in Resend, API Keys > **Create API key** with **Full access**. The collector only sends `GET` to `https://api.resend.com`; give the key a name of its own, keep it in the vault, and expire it if the machine that holds it is lost. `collector doctor` prints a `WARN least privilege` line whenever such a key is set.

**Credentials:** `RESEND_API_KEY` (`re_…`). The collector calls `GET /domains`, `GET /domains/{id}` and `GET /api-keys`, with a User-Agent header as Resend requires, and sends domain names and key ids only: never a key's name or value, nor a DNS record's value.

**Options:** `--resend-domain` and `--resend-return-path` (DNS only, used when `RESEND_API_KEY` is unset), `--resend-key-max-age-days` (default 365), `--resend-inactive-days` (default 90). A domain's TLS mode is not returned by `GET /domains/{id}`, so it is not judged; DMARC is a DNS record Resend does not manage (the `web` source's `--web-mail-domain` reads it).

| Check (`resend.`…) | What passes |
| --- | --- |
| `sending_domains_authenticated` | Each sending domain is verified, with every SPF and DKIM record verified |
| `api_keys_rotated` | Every API key was created within the allowed age |
| `api_keys_in_use` | Every API key was used in the last 90 days; a key never used fails |
| `training_records_complete` | Every person on the roster has a training record |

## Identity and code sources

Six sources read who can sign in and how code changes: `entra`, `okta`, `jumpcloud`, `google_workspace`, `github` and `gitlab`. They share `src/sources/readonly_http.ts`, a client with a GET method and nothing else. It refuses a next-page link that points at another origin, so a token never leaves the API it was made for. A 429 is retried up to four times, and so are GitHub's 403 with `x-ratelimit-remaining: 0` and Google's 403 `rateLimitExceeded`; the wait comes from `Retry-After`, Okta's `X-Rate-Limit-Reset` or GitHub's `x-ratelimit-reset` (capped at 60 s). Should an API ever echo the credential, the client cuts it out of the response before parsing, and every source scrubs its secret variables from results as well. The only POSTs are the OAuth token requests for Entra ID and Google, in `src/sources/oauth.ts`; neither adds an npm dependency. `collector google-login` adds the one listener the collector ever opens: on 127.0.0.1, for a single sign-in redirect, never during `run`.

Personal data stays out. A result carries counts and the vendor's opaque ids (Entra object id, Okta user id, JumpCloud user id, Google user id, GitHub numeric user id), at most ten per failing detail. No result holds a user principal name, email address, login or display name, even in a failing detail. An assessor who needs the person looks the id up in the tenant.

One exception, decided by Sagentix on 2026-12-17 for the quarterly access review: each identity source sends its account list, and each HR source its people list, into your own sos-app organization, as the list attached to one result per system (`google_workspace.accounts`, `entra.accounts`, `okta.accounts`, `aws.accounts`, `atlassian.accounts`, `github.accounts`, `bamboohr.people`, `rippling.people`, `gusto.people`). An account line holds the id, email, name, roles, an admin flag, status and the day of the last sign-in; a person line holds the work email, status, the manager's work email, the last day and the job title, never a name, a personal email or pay. The result's own text still holds counts only. Each list uses a read its source already makes, with no new permission. Run with `--no-account-lists` to keep every list on your machine; those results are then `skipped`.

An identity tenant or a GitHub organization is one part of a system's boundary, so none of these checks shows a whole control alone.

### Microsoft Entra ID

**Create:** an app registration in the tenant with a client secret or, better, a certificate. Under **API permissions**, add these Microsoft Graph *application* permissions and grant admin consent: `AuditLog.Read.All`, `Policy.Read.All`, `RoleManagement.Read.Directory`, `User.Read.All`, `GroupMember.Read.All`, `LicenseAssignment.Read.All`. Each is the least-privileged one named on its endpoint's reference page, with two exceptions. The two PIM schedule pages now name `RoleAssignmentSchedule.Read.Directory` and `RoleEligibilitySchedule.Read.Directory`, but `RoleManagement.Read.Directory` (needed for role assignments, and accepted by both) covers all three. The transitive group members page (updated 2025-07-23) names `GroupMember.ReadBasic.All`, which the permissions reference (updated 2026-09-15) does not list, so the collector asks for the page's next choice, `GroupMember.Read.All` [Unverified]. Pages read 2026-10-20.

**Env:** `ENTRA_TENANT_ID`, `ENTRA_CLIENT_ID`, and either `ENTRA_CLIENT_SECRET` or `ENTRA_CLIENT_CERT_FILE` (a PEM holding the certificate and its private key; the collector signs a PS256 client assertion with `x5t#S256`).

**Options:** `--entra-max-global-admins` (default 4), `--entra-max-permanent-admins` (default 2, for break-glass accounts), `--entra-stale-days` (default 90), `--entra-mfa-exempt <object id or UPN>` (repeatable or comma-separated: break-glass accounts `users_mfa_covered` lists by object id but does not judge; the UPN never reaches a result).

Licences matter. The registration report (so `mfa_registered`, `admins_phishing_resistant` and `users_mfa_covered`), Conditional Access and `signInActivity` need Entra ID P1; PIM schedules and risk-based policies need P2. The collector reads `/subscribedSkus`, and a P2 check on a tenant without `AAD_PREMIUM_P2` comes back `skipped`.

```sh
node src/cli.ts run --source entra --entra-stale-days 60 \
  --endpoint https://<sos-app host> --key-id <key id> --key sagentix-collector.pem --dry-run
```

| Check (`entra.`…) | What passes |
| --- | --- |
| `mfa_registered` | Every enabled user is registered for MFA (`isMfaRegistered`) |
| `admins_phishing_resistant` | Every user flagged `isAdmin` has FIDO2 or a passkey, Windows Hello for Business, or a certificate registered |
| `ca_mfa_all_users` | An enabled Conditional Access policy requires MFA or an authentication strength for all users and all apps, with no risk, location, platform or client-app condition |
| `ca_blocks_legacy_auth` | An enabled policy blocks client app types `exchangeActiveSync` and `other` for all users |
| `security_defaults` | Security defaults on, or off with `ca_mfa_all_users` met |
| `global_admins_limited` | At most `--entra-max-global-admins` principals hold Global Administrator |
| `pim_no_permanent_admins` | At most `--entra-max-permanent-admins` permanent Global Administrator assignments (P2 or Entra ID Governance) |
| `guest_invites_restricted` | `allowInvitesFrom` is `none` or `adminsAndGuestInviters`; the guest count goes in the detail |
| `stale_accounts` | No enabled account without a successful sign-in (`lastSuccessfulSignInDateTime`; failed attempts do not count) for `--entra-stale-days` days (P1) |
| `audit_log_available` | The directory audit log is readable and not empty; empty is skipped on Entra ID Free (seven days kept), a fail on P1 or P2 (30 days) |
| `risk_policies` | An enabled policy acts on sign-in or user risk (P2) |
| `users_mfa_covered` | Every enabled member account has `isMfaCapable` and is in scope of MFA: security defaults, or a resolved Conditional Access policy (P1) |

`users_mfa_covered` judges each account, where `mfa_registered` and `ca_mfa_all_users` judge the tenant. A policy that exists but leaves people out does not pass it. The accounts come from `GET /users` (guests and disabled accounts are counted, not judged). Each needs `isMfaCapable` in the registration report: Microsoft's flag for a strong method that the authentication methods policy allows (SMS and voice count; a registered method the policy disallows does not). Then it must be covered: security defaults on (Microsoft prompts non-admins only "whenever necessary", which the detail says), or an enabled policy for all apps, with no risk, location, platform or client-app condition, that makes MFA mandatory. A policy that offers MFA as one choice among others under OR does not count: the other control (a managed device, say) lets people in without MFA. Included and excluded groups are resolved through `/groups/{id}/transitiveMembers` and roles through their active assignments, at most 100 lookups. If an exclusion cannot be read, the policy earns no credit, and a result that turns on it is `skipped`. So is a policy that excludes B2B collaboration members, whom the check cannot tell apart from other members. Without the registration report (no P1 or P2, or no `AuditLog.Read.All`) the check is `skipped`. Microsoft advises against the per-user methods API for whole-tenant audits, and its method objects carry phone numbers, so the collector does not fall back to it. Pages read 2026-10-20 are cited in `src/sources/entra.ts` and in the catalogue notes.

Left out: audit log retention (Graph does not expose it), password expiry and smart lockout (the directory setting template behind them is not in the v1.0 reference, so the field names could not be confirmed).

### Okta

**Create:** either an API token made by an admin who holds only the **Read-Only Administrator** role (an SSWS token carries its maker's permissions), or an OAuth service app granted `okta.policies.read`, `okta.authenticators.read`, `okta.roles.read`, `okta.users.read` and `okta.logs.read`. The scopes come from Okta's management OpenAPI, endpoint by endpoint. The collector does not mint the OAuth token itself: pass one you obtained with the service app's private key.

**Env:** `OKTA_DOMAIN` (e.g. `acme.okta.com`) and `OKTA_API_TOKEN`, or `OKTA_ACCESS_TOKEN` for an OAuth token.

**Options:** `--okta-max-super-admins` (default 3), `--okta-stale-days` (default 90), `--okta-min-password-length` (default 12).

Authenticators and app sign-in policies exist on Identity Engine only. On Classic Engine those two checks come back `skipped`.

```sh
node src/cli.ts run --source okta --okta-max-super-admins 2 \
  --endpoint https://<sos-app host> --key-id <key id> --key sagentix-collector.pem --dry-run
```

| Check (`okta.`…) | What passes |
| --- | --- |
| `mfa_enroll_required` | Each active enrollment policy requires an authenticator besides the password (one result per policy) |
| `phishing_resistant_authenticator` | WebAuthn, smart card or Okta Verify FastPass (`signed_nonce`) is active |
| `global_session_requires_mfa` | Every active ALLOW rule of each global session policy has `requireFactor: true`, or has `primaryFactor: PASSWORD_IDP_ANY_FACTOR` while every app sign-in policy requires 2FA |
| `app_policies_require_2fa` | Every active ALLOW rule of each app sign-in policy has `factorMode: 2FA`; method chains are not judged |
| `password_policy` | Each active password policy sets `minLength` ≥ `--okta-min-password-length` |
| `account_lockout` | Each active password policy locks after 1 to 10 failed attempts |
| `super_admins_limited` | At most `--okta-max-super-admins` users hold `SUPER_ADMIN` |
| `inactive_users` | No ACTIVE user without a sign-in for `--okta-stale-days` days |
| `system_log_available` | The System Log is readable and not empty |

A global session policy that leaves MFA to the app sign-in policies (`primaryFactor: PASSWORD_IDP_ANY_FACTOR`, Okta's default) passes `global_session_requires_mfa` only when every app sign-in policy passes `app_policies_require_2fa`; a password-only session rule (`PASSWORD_IDP`) without `requireFactor` still fails.

### JumpCloud

**Create:** an administrator who holds only the **Read Only** role. JumpCloud turns API access off for every new administrator, and only an **Administrator with Billing** can turn it on (Settings > Administrators > the admin > **Enable API access**). That administrator then opens **My API Key** and generates a key (prefix `jca_`). The key carries its administrator's role, and Read Only can view users, devices, organization settings, authentication policies, administrators and System Insights (JumpCloud's Admin Portal Roles table). Set an expiry on the key; JumpCloud defaults new keys to 90 days.

**Env:** `JUMPCLOUD_API_KEY`, sent as `x-api-key`. `JUMPCLOUD_ORG_ID` (or `--jumpcloud-org-id`) is sent as `x-org-id`; without it the collector uses the only organization the key can see, and a multi-tenant key that sees several gets its organization checks skipped.

**Options:** `--jumpcloud-org-id`, `--jumpcloud-region` (`us`, `eu` or `in`; default `us`, which picks `console.jumpcloud.com`, `console.eu.jumpcloud.com` or `console.in.jumpcloud.com`), `--jumpcloud-min-password-length` (default 12), `--jumpcloud-max-admins` (default 5), `--jumpcloud-min-os` (e.g. `macos=15.0`, `windows=10.0.22631`; repeatable; without it `device_os_minimum` is skipped), `--jumpcloud-contact-days` (default 14), `--jumpcloud-max-devices` (default 5000).

Every call is a GET: `/api/organizations` and `/api/organizations/{id}`, `/api/v2/organizations/{id}/administratorlinks`, `/api/systemusers`, `/api/v2/authn/policies` and `/api/systems`. Lists page with `limit=100` and `skip`, sorted by `_id` as JumpCloud's API best-practices article asks. The user and device lists name the fields they need (`fields=`), so usernames, email addresses and hostnames never leave JumpCloud. Endpoints and fields come from the JumpCloud API 1.0 and 2.0 references (OpenAPI files last modified 2026-10-19), read on 2026-10-20.

```sh
node src/cli.ts run --source jumpcloud --jumpcloud-min-os macos=15.0 --jumpcloud-min-os windows=10.0.22631 \
  --endpoint https://<sos-app host> --key-id <key id> --key sagentix-collector.pem --dry-run
```

| Check (`jumpcloud.`…) | What passes |
| --- | --- |
| `users_mfa_enrolled` | Every ACTIVATED, unsuspended user has `mfaEnrollment` ENROLLED (overall, TOTP, Push or WebAuthn), or `totp_enabled` |
| `users_mfa_required` | Every active user has `enable_user_portal_multifactor`; a gap is skipped when an enabled User Portal policy requires MFA |
| `policies_require_mfa` | Every enabled, enforced `allow` authentication policy sets `obligations.mfa.required` |
| `admin_mfa_required` | The organization setting `requireAdminMFA` is true |
| `admins_limited` | At most `--jumpcloud-max-admins` administrators are linked to the organization, every role counted |
| `password_policy` | The default password policy sets `minLength` ≥ `--jumpcloud-min-password-length` |
| `account_lockout` | The default password policy locks after 1 to 10 failed attempts (`maxLoginAttempts`) |
| `device_encrypted` | Each device reports `fde.active` true (FileVault or BitLocker) |
| `device_os_minimum` | Each device's OS version is at or above its platform's `--jumpcloud-min-os` |
| `device_last_contact` | Each device's `lastContact` is within `--jumpcloud-contact-days` |

Left out, because no documented GET shows them: inactive users (a system user has no last sign-in field, and sign-in events come from the Directory Insights API, which takes POST), each administrator's role and MFA (no `GET /administrators` outside the MSP routes), and a screen-lock policy (policy template names and their settings are not in the reference). Staged and suspended users are counted in the user checks' details, not judged. Two readings rest on a field's name, since the reference does not describe them: `requireAdminMFA` as the Global MFA Requirement for admins, and the Windows build numbers in `osVersionDetail`.

### Google Workspace

Two ways in, both with the same two read-only scopes, `https://www.googleapis.com/auth/admin.directory.user.readonly` and `https://www.googleapis.com/auth/admin.reports.audit.readonly`. On a server, in Docker or on a Mac, use the browser sign-in: it needs no service-account key. Google Cloud organizations created since 2024 refuse key creation by default (`constraints/iam.disableServiceAccountKeyCreation`), so the key path there needs an org-policy exception first. GitHub Actions cannot open a browser and stays on the key.

**Browser sign-in (no key).** A Workspace admin signs in once; the collector keeps the refresh token in a file of mode 0600 and gets each access token from it in memory. The OAuth client is yours, in your own Google Cloud project, so no Sagentix app ever holds access to your tenant. The console pages below were checked on 2026-10-20 against the Google guides that link them (each asks you to sign in first).

1. Create a project in your organization, or pick one: <https://console.cloud.google.com/projectcreate>. Its location must be your organization, because only a project inside a Google Cloud organization can have an Internal consent screen.
2. Enable the Admin SDK API in it: <https://console.cloud.google.com/apis/enableflow;apiid=admin.googleapis.com>.
3. Set up the consent screen: <https://console.cloud.google.com/auth/branding>, then **Get started**. Give an app name and a support email, choose **Internal** under Audience, give a contact email, accept the user data policy, then **Create**. No test users and no scopes to add here.
4. Create the client: <https://console.cloud.google.com/auth/clients>, **Create client**, application type **Desktop app**, any name, **Create**, then download the JSON. Save it as `google-oauth-client.json` beside the collector's config and run `chmod 600` on it. Google calls a desktop client's secret non-confidential; the file still stays off shared drives.
5. Choose who signs in: a super admin, or better a user holding a custom admin role with read-only Users and Reports privileges (<https://admin.google.com/ac/roles>).
6. If your Admin console restricts which apps reach Google data (Security → Access and data control → API controls, <https://admin.google.com/ac/owl>), mark this client **Trusted**, or tick **Trust internal apps** under Settings.
7. Sign in once, from the collector's folder: `node src/cli.ts google-login --client google-oauth-client.json --token sagentix-google-token.json`. The browser opens Google's consent page; sign in as the admin from step 5 and allow both scopes. The command prints where it wrote the token, never the token. If a box was left unticked it writes nothing and says which scope is missing.
8. Run as usual, with `GOOGLE_OAUTH_CLIENT_FILE=google-oauth-client.json` and, if you moved it, `GOOGLE_OAUTH_TOKEN_FILE` (default `sagentix-google-token.json` in the folder the collector runs from). Leave `GOOGLE_SA_KEY_FILE` unset; when it is set, the service account wins.

A server with no browser: from your computer, `ssh -L 8765:127.0.0.1:8765 <server>`, then on the server `google-login … --port 8765 --no-browser`, and open the address it prints in your computer's browser. The listener answers only on 127.0.0.1, only the one redirect whose `state` matches, and stops after it (or after five minutes).

How long the sign-in lasts. Google states the 7-day refresh-token expiry for a consent screen of user type External in Testing status ("Refresh token expiration", <https://developers.google.com/identity/protocols/oauth2>, updated 2026-10-16); Google's consent-screen guide asks for test users only when the user type is External (<https://developers.google.com/workspace/guides/configure-oauth-consent>), and an Internal app needs no verification and sees no 100-user cap ("Internal Use apps", <https://support.google.com/cloud/answer/13464323>). No Google page read on 2026-10-20 states a fixed lifetime for an Internal app's token, so this is read from what the 7-day rule names, not from a promise. A token still stops when the admin revokes it (<https://myaccount.google.com/connections>), after six months unused (a daily run keeps it alive), when the account passes 100 refresh tokens for the client (each `google-login` makes one), or when an admin restricts the service. Each case then answers `invalid_grant`, every Google check reports `skipped` with "run `collector google-login` again", and running it again mends it. The token file is refused if group or other can read it, if it was made with another client, or if it lacks a scope the collector now asks for.

The flow is OAuth 2.0 for installed apps (<https://developers.google.com/identity/protocols/oauth2/native-app>, updated 2026-10-16): loopback redirect `http://127.0.0.1:<port>`, PKCE with S256, `prompt=consent` so each sign-in returns a new refresh token. The endpoints are fixed in `src/sources/google_oauth.ts`; the client file's own `auth_uri` and `token_uri` are not read.

**Service account (GitHub Actions, or a key you already have).** Prefer the browser sign-in above: domain-wide delegation lets the key's holder act as any user in the domain, super admins included (Google, "Avoid using domain-wide delegation", https://cloud.google.com/iam/docs/best-practices-service-accounts, read 2026-11-26), and `collector doctor` prints a `WARN least privilege` line whenever `GOOGLE_SA_KEY_FILE` is set for this source. On Windows the sign-in's token file is limited to the collector's account by its access list (inheritance removed, one grant by SID) before the token is written, and a token file a broad group (Everyone, Users, Authenticated Users) can read is refused, as a POSIX file with group or other access is. If you still need the key: Create a Google Cloud service account with a JSON key, enable the Admin SDK API in its project, then in the Admin console (Security → API controls → Domain-wide delegation) authorize its client id for exactly the two scopes above. The account acts as `GOOGLE_ADMIN_EMAIL`; give that user a custom admin role with read-only Users and Reports privileges, not super admin.

**Optional, Drive sharing:** `drive_external_sharing_restricted` reads the Cloud Identity Policy API, the only read-only API that shows Drive's sharing settings. Google states that "only a super administrator can use the Cloud Identity Policy API" (docs.cloud.google.com/identity/docs/concepts/overview-policies, read 2026-10-20). To run it with the service account, enable the Cloud Identity API in its project, add `https://www.googleapis.com/auth/cloud-identity.policies.readonly` to the same domain-wide delegation entry, and set `GOOGLE_POLICY_ADMIN_EMAIL` to a super administrator (default: `GOOGLE_ADMIN_EMAIL`). The collector asks for that scope in a token of its own, which holds no other scope, so an install without it keeps the six checks above and gets this one `skipped`, with the reason. The browser sign-in does not ask for that scope (2026-10-20), so with it this check reports `skipped`.

**Env:** browser sign-in: `GOOGLE_OAUTH_CLIENT_FILE`, `GOOGLE_OAUTH_TOKEN_FILE` (optional). Service account: `GOOGLE_SA_KEY_FILE` (the JSON key), `GOOGLE_ADMIN_EMAIL`. Both: `GOOGLE_CUSTOMER_ID` (default `my_customer`), `GOOGLE_POLICY_ADMIN_EMAIL` (optional, service account only).

**Options:** `--google-max-super-admins` (default 4), `--google-stale-days` (default 90).

```sh
node src/cli.ts run --source google_workspace \
  --endpoint https://<sos-app host> --key-id <key id> --key sagentix-collector.pem --dry-run
```

| Check (`google_workspace.`…) | What passes |
| --- | --- |
| `two_step_enrolled` | Every active user has `isEnrolledIn2Sv` |
| `two_step_enforced` | Every active user has `isEnforcedIn2Sv` |
| `admins_two_step` | Every super or delegated admin is enrolled in 2-Step Verification |
| `super_admins_limited` | At most `--google-max-super-admins` active super admins |
| `inactive_users` | No active user without a sign-in for `--google-stale-days` days; suspended and archived users are counted, not judged |
| `audit_reports_available` | The Admin console audit (Reports API, `admin` application) is readable and not empty |
| `drive_external_sharing_restricted` | Every `drive_and_docs.external_sharing` policy sets `external_sharing_mode` to `DISALLOWED` or `ALLOWLISTED_DOMAINS`, or `allow_publishing_files` to false; an absent field is Google's default (`ALLOWED`, true), and no policy at all fails |

Left out: enforcement of security keys as the only second factor. The Directory and Reports APIs do not expose it.

### GitHub

**Create:** a fine-grained personal access token owned by an organization owner, scoped to the organization and all its repositories, with *read* on Organization **Administration** and **Members**, and Repository **Metadata**, **Administration**, **Contents**, **Dependabot alerts**, **Code scanning alerts**, **Actions** (deployment environments) and **Secret scanning alerts** (open alerts, asked with `hide_secret=true`). A GitHub App installation token with the same read permissions works too. A fine-grained token belongs to one owner, so a repository named with `--github-also-repo` reads with `GITHUB_TOKEN_<OWNER>` (the owner in upper case, other characters `_`, for example `GITHUB_TOKEN_STEPHANERABY1`) when that variable is set, else with `GITHUB_TOKEN`; give it the same repository permissions, read-only. Some fields show only to privileged callers: `two_factor_requirement_enabled`, `default_repository_permission`, `members_can_create_public_repositories` and `members_can_change_repo_visibility` to organization owners ("To see the full details about an organization, the authenticated user must be an organization owner", docs.github.com/rest/orgs/orgs#get-an-organization, read 2026-10-20), `security_and_analysis` to repository admins. A token whose owner lacks the role gets `skipped` for those checks.

**Env:** `GITHUB_TOKEN`.

**Options:** `--github-org` (required), `--github-repo <name>` (repeatable; default every active repository), `--github-also-repo <owner/name>` (repeatable: a repository outside the organization, such as a personal one, checked as well), `--github-max-repos` (default 200), `--github-max-owners` (default 3), `--github-max-outside-collaborators` (default 0), `--github-alert-days` (default 30).

Branch protection is read two ways: classic protection (needs Administration) and the active ruleset rules on the default branch (needs only Metadata). A setting passes when either shows it, and fails only when both were readable and neither does.

```sh
node src/cli.ts run --source github --github-org acme \
  --endpoint https://<sos-app host> --key-id <key id> --key sagentix-collector.pem --dry-run
```

| Check (`github.`…) | What passes |
| --- | --- |
| `org_requires_2fa` | `two_factor_requirement_enabled` is true |
| `actions_token_read_only` | Default workflow permissions `read`, and workflows cannot approve pull requests |
| `actions_allowed_restricted` | `allowed_actions` is `local_only`, or `selected` with no allowed pattern made only of wildcards (`*`, `*/*`, `*/*@*`, read from `selected-actions`), or Actions are off |
| `org_owners_limited` | At most `--github-max-owners` organization owners |
| `outside_collaborators` | At most `--github-max-outside-collaborators` outside collaborators |
| `audit_log_available` | The organization audit log is readable and not empty (Enterprise Cloud) |
| `org_base_permission_read` | `default_repository_permission` is `read` or `none` |
| `org_public_repos_restricted` | Members can neither create a public repository nor change a repository's visibility (`members_can_create_public_repositories` false, or creation off; `members_can_change_repo_visibility` false) |
| `default_branch_reviews` | A pull request with ≥ 1 approving review is required |
| `default_branch_dismiss_stale` | Stale approvals are dismissed on push |
| `default_branch_status_checks` | At least one required status check |
| `default_branch_no_force_push` | Force pushes are blocked |
| `default_branch_signed_commits` | Signed commits are required (advisory for most baselines) |
| `codeowners` | A CODEOWNERS file in `.github/`, the root or `docs/` |
| `secret_scanning` | Secret scanning is enabled |
| `push_protection` | Secret scanning push protection is enabled |
| `dependabot_alerts_enabled` | Dependabot alerts are on (`vulnerability-alerts` answers 204) |
| `dependabot_aged_critical_high` | No open critical or high alert older than `--github-alert-days` days |
| `code_scanning_enabled` | Code scanning has at least one analysis; skipped when Advanced Security is not licensed |

The eight organization checks report once per organization (resource `github org <org>`); the others once per repository (`repo <owner>/<name>`, or `… branch <name>` for the branch rules). With 200 repositories that is about 2,200 results and 2,000 API calls, well under the 5,000-result push limit and GitHub's 5,000 requests an hour. Left out: SAML SSO enforcement and audit log streaming, which no REST field shows for an organization.

### GitLab

**Create:** a token with the single scope `read_api`, which "Grants read access to the API for the token's scope" (https://docs.gitlab.com/security/tokens/access_token_scopes/, read 2026-11-26): a personal access token of a group member, or a group access token (GitLab.com Premium or Ultimate; an Owner makes it and picks its role). `GITLAB_TOKEN`, sent in the `PRIVATE-TOKEN` header with GET requests only. GitLab's pages state no minimum role for the calls below [Unverified]; the token's user must at least see the group and its projects, and `collector doctor` makes the same calls first. A self-managed instance is named with `--gitlab-url https://gitlab.example.com` (https only).

Reads `GET /groups/:id`, `GET /groups/:id/projects?include_subgroups=true&archived=false` (following the `Link` header), and per project `GET /projects/:id/protected_branches`, `/approval_rules` and `/approvals` (https://docs.gitlab.com/api/groups/, https://docs.gitlab.com/api/protected_branches/, https://docs.gitlab.com/api/merge_request_approvals/, read 2026-11-26). The two approval endpoints are Premium and Ultimate; on Free their checks are skipped, never failed. No user name or id reaches a result.

**Options:** `--gitlab-group` (required, id or full path), `--gitlab-url` (default `https://gitlab.com`), `--gitlab-project <path>` (repeatable; default every active project of the group and its subgroups), `--gitlab-max-projects` (default 200), `--gitlab-min-approvals` (default 1), `--gitlab-max-2fa-grace-hours` (default 48).

```sh
node src/cli.ts run --source gitlab --gitlab-group acme \
  --endpoint https://<sos-app host> --key-id <key id> --key sagentix-collector.pem --dry-run
```

| Check (`gitlab.`…) | What passes |
| --- | --- |
| `group_requires_2fa` | `require_two_factor_authentication` is true, with `two_factor_grace_period` at most `--gitlab-max-2fa-grace-hours` |
| `default_branch_protected` | A protected-branch rule (name or `*` wildcard) covers the default branch and none lets the Developer role push |
| `default_branch_no_force_push` | `allow_force_push` is false on every rule that covers the default branch |
| `mr_approvals_required` | An approval rule that applies to the default branch requires at least `--gitlab-min-approvals` |
| `mr_author_approval_blocked` | `merge_requests_author_approval` is false |
| `mr_approvals_reset_on_push` | `reset_approvals_on_push` is true |

The group check reports once (resource `gitlab group <path>`); the others once per project (`gitlab project <path>`, or `… branch <name>` for the branch rules). A two-factor requirement set on a parent group or the whole instance is not read.

## Device sources

Four sources read what laptops look like: `fleet` (the open-source Fleet server in front of fleetd and osquery), `intune`, `jamf` and `kandji` (Iru Endpoint Management, formerly Kandji). Sagentix approved this on 2026-10-15, with Fleet as the device agent and Intune and Jamf Pro as the second path for customers who already run one of them; `kandji` joined on 2026-10-20 for small Mac-based firms. They use the same GET-only client as the identity sources (`src/sources/readonly_http.ts`), and their shared helpers live in `src/sources/device_common.ts`. A fifth, `defender_endpoint` (2026-10-20), reads the EDR and antivirus side of the same laptops from Microsoft Defender for Endpoint. Six more joined on 2026-10-28 for customers who already run another endpoint manager: `workspace_one` (Omnissa Workspace ONE UEM), `configmgr` (Microsoft Configuration Manager, read from a domain-joined Windows host as a service account, with no stored secret), `google_endpoints` (Google endpoint management, through the `google_workspace` service-account key), `ivanti_mdm` (Ivanti Neurons for MDM), `ninjaone` (NinjaOne) and `endpoint_central` (ManageEngine Endpoint Central, cloud edition only).

Each device check reports once per device. A device is named by the vendor's id and its hardware serial (`fleet host 12 serial C02…`, `intune device <id> serial …`, `jamf computer 7 serial …`); Defender's machine entity has no serial, so its devices are `defender device <machine id>`. Hostnames, computer names, display names, user principal names, email addresses and usernames are never put in a result; the Intune device list asks Graph for seven fields with `$select`, and the Jamf call never requests the `USER_AND_LOCATION` section. When a device has not reported a value, the result is `skipped`. A 401 or 403 also gives `skipped` with the HTTP status in the detail, so an expired token shows as a collector error rather than a fleet of failing laptops.

### Fleet

Fleet's MIT-licensed core only. The collector calls one endpoint, `GET /api/v1/fleet/hosts?populate_policies=true`, which Fleet Free serves; it uses no Fleet Premium parameter and no code from Fleet's `ee/` directory, which carries a commercial licence.

**Create:** an API-only user with the global **Observer** role, which is read-only and part of Fleet Free:

```sh
fleetctl user create --name 'Sagentix collector' --api-only --global-role observer
```

**Env:** `FLEET_URL` (https only, e.g. `https://fleet.example.com`) and `FLEET_API_TOKEN` (the API-only user's token).

**Options:** `--fleet-seen-days` (default 14), `--fleet-max-hosts` (default 5000), `--fleet-policy <check>=<id>[,<id>]` (repeatable), `--fleet-min-os <platform>=<version>` (repeatable, e.g. `darwin=15.0`, `windows=10.0.22631`).

Screen lock, OS currency, firewall and EDR come from the customer's own Fleet policies, the osquery queries that answer pass or fail on each host. A policy counts when `--fleet-policy` names its id; without that, when its name matches the check's pattern in `src/sources/fleet.ts` (for example `firewall`, or `crowdstrike|sentinelone|defender|xprotect|antivirus|edr`). If no host has a matching policy, the check gives one `skipped` result for the whole server, naming the flag to set. The collector cannot see what a customer's SQL tests, so a screen-lock policy that allows a 60-minute idle time still passes here.

| Check (`fleet.`…) | What passes |
| --- | --- |
| `disk_encryption` | `disk_encryption_enabled` is true (Fleet omits it when it does not know) |
| `screen_lock` | Every matching policy answers pass on the host; a pass from a query allowing `InactivityTimeoutSecs` above 900 s (Fleet's library Windows policy allows 1800) does not count |
| `os_up_to_date` | Matching policies pass, and `os_version` meets the `--fleet-min-os` floor when one is given; a pass from a `version >=` query below that floor, or at Fleet's unchanged library floor 14.1.1, does not count |
| `firewall` | Every matching policy answers pass |
| `edr_present` | Every matching policy answers pass |
| `mdm_enrolled` | `mdm.enrollment_status` starts with "On" (any MDM Fleet detects); Linux hosts are skipped |
| `last_seen` | `seen_time` within `--fleet-seen-days` |

### Microsoft Intune

**Create:** an Entra app registration with these Microsoft Graph *application* permissions, admin consent granted: `DeviceManagementManagedDevices.Read.All` (for `GET /deviceManagement/managedDevices`) and `DeviceManagementConfiguration.Read.All` (for `GET /deviceManagement/deviceCompliancePolicies` and each policy's `/assignments`). The tenant needs an active Intune licence. The same app registration as `entra` can carry them.

**Env:** `INTUNE_TENANT_ID`, `INTUNE_CLIENT_ID`, and `INTUNE_CLIENT_SECRET` or `INTUNE_CLIENT_CERT_FILE`. Each falls back to its `ENTRA_*` twin, and the token request is the one `entra` makes.

**Options:** `--intune-sync-days` (default 14), `--intune-max-lock-minutes` (default 15), `--intune-min-os <operatingSystem>=<version>` (repeatable, e.g. `Windows=10.0.22631`, `macOS=14.0`).

| Check (`intune.`…) | What passes |
| --- | --- |
| `policy_requires_encryption` | For Windows and macOS (where a device is managed), an assigned compliance policy sets `storageRequireEncryption` (or `bitLockerEnabled` on Windows) |
| `policy_requires_screen_lock` | An assigned policy sets `passwordRequired` and `passwordMinutesOfInactivityBeforeLock` from 1 to `--intune-max-lock-minutes` |
| `policy_min_os` | An assigned policy sets `osMinimumVersion` (at or above `--intune-min-os` when given) |
| `device_compliant` | `complianceState` is `compliant`; `unknown` and `configManager` are skipped |
| `device_encrypted` | `isEncrypted` is true |
| `device_os_minimum` | `osVersion` meets `--intune-min-os`, or else the highest `osMinimumVersion` among the platform's assigned policies |
| `device_last_sync` | `lastSyncDateTime` within `--intune-sync-days` |
| `device_wipe_recorded` | Each device with a wipe, retire or delete in the remote action audit within `--intune-wipe-days` (default 365) has a `done` wipe or retire; `failed`, `canceled`, `notSupported`, pending over 7 days, or a `delete` alone fails |

`device_wipe_recorded` reads `GET /beta/deviceManagement/remoteActionAudits` (Graph beta only; the v1.0 page redirects there) with the same `DeviceManagementManagedDevices.Read.All`, read 2026-11-07 in https://learn.microsoft.com/en-us/graph/api/intune-devices-remoteactionaudit-list?view=graph-rest-beta. A wipe is `factoryReset` or `factoryResetKeepEnrollmentData`, a retire `removeCompanyData`, a Fresh Start `cleanWindowsDevice`. Device names and user principal names in the audit are never read into a result.

Policy results report once per platform (`intune tenant <id> Windows`). Settings pushed by configuration profiles instead of compliance policies are not read.

### Jamf Pro

**Create:** in Jamf Pro, an API role holding two privileges, **Read Computers** and **View MDM command information in Jamf Pro API** (the second since 2026-11-07, for `device_wipe_recorded`), and an API client with only that role. The collector exchanges its id and secret at `POST /api/v1/oauth/token` (then `/api/oauth/token` on a server that answers 404) and reads `GET /api/v4/computers-inventory` with the `GENERAL`, `DISK_ENCRYPTION`, `OPERATING_SYSTEM` and `HARDWARE` sections. Jamf marks v1, v2 and v3 of that endpoint deprecated; a server without v4 answers on the next older one.

**Env:** `JAMF_URL` (https only, e.g. `https://acme.jamfcloud.com`), `JAMF_CLIENT_ID`, `JAMF_CLIENT_SECRET`.

**Options:** `--jamf-min-os` (e.g. `15.0`; without it `os_minimum` is skipped), `--jamf-inventory-days` (default 14), `--jamf-max-computers` (default 5000), `--jamf-wipe-days` (default 365).

| Check (`jamf.`…) | What passes |
| --- | --- |
| `filevault` | `partitionFileVault2State` is `ENCRYPTED`, or `fileVault2Enabled` when the state is unknown |
| `os_minimum` | `operatingSystem.version` at or above `--jamf-min-os` |
| `last_inventory` | `general.reportDate` within `--jamf-inventory-days` |
| `managed` | `general.remoteManagement.managed` is true |
| `device_wipe_recorded` | Each device with an `ERASE_DEVICE` command sent within `--jamf-wipe-days` has it `ACKNOWLEDGED`; `ERROR`, `COMMAND_FORMAT_ERROR`, or `PENDING`/`NOT_NOW` over 7 days fails |

`device_wipe_recorded` reads `GET /api/v2/mdm/commands?filter=command==ERASE_DEVICE;dateSent=ge=<start>` (https://developer.jamf.com/jamf-pro/reference/get_v2-mdm-commands, read 2026-11-07). Jamf Pro has no unmanage command type, so a Mac taken out of management without an erase is the `managed` check's to find.

### Iru Endpoint Management (formerly Kandji)

Kandji renamed itself Iru; the API reference is now titled "Iru Endpoint Management API" (https://api-docs.kandji.io/ redirects to https://api-docs.iru.com/), while tenant API hosts stay on kandji.io. Endpoints and fields below were read in that reference on 2026-10-20, Prism category meanings in https://support.kandji.io/kb/prism and token creation in https://support.kandji.io/kb/kandji-api, same date.

**Create:** under Settings → Access, an API token (Add API Token) whose permissions are these six GET endpoints and nothing else: `GET /api/v1/devices` (List Devices), `GET /api/v1/devices/{device_id}/status` (Get Device Status), `GET /api/v1/devices/{device_id}/commands` (Get Device Commands, since 2026-11-07), and the Prism categories `GET /api/v1/prism/application_firewall`, `/gatekeeper_and_xprotect` and `/startup_settings`. Token permissions are granted per endpoint and method. A permission left off skips only the checks that read it: without `startup_settings`, `sip` reports one `skipped` result naming HTTP 403. The token belongs to the admin who made it and is removed with that admin.

**Env:** `KANDJI_API_URL`, the tenant's API URL from the same page (https only: `https://<subdomain>.api.kandji.io` in the US, `https://<subdomain>.api.eu.kandji.io` in the EU), and `KANDJI_API_TOKEN`.

**Options:** `--kandji-min-os` (e.g. `15.0`; without it `os_minimum` is skipped), `--kandji-checkin-days` (default 14), `--kandji-max-devices` (default 1000), `--kandji-wipe-days` (default 365).

Only Macs are read (`platform=Mac`, Prism `device_families=Mac`). List Devices pages by `limit=300` and `offset`, ordered by `device_id`; Prism pages by its opaque `cursor`, starting from an empty one and stopping when the answer's cursor is null. The tenant may make 10,000 requests an hour, and each Mac costs one Get Device Status call, so 1,000 Macs take about 1,010 requests (about 2,010 with Get Device Commands). The screen saver and lock settings are left out: Prism's Desktop and Screensaver category documents no idle-time or password field. Device names, assigned users, Prism's `device__user_*` fields and library item logs are never read into a result.

| Check (`kandji.`…) | What passes |
| --- | --- |
| `filevault` | The Mac is listed under `filevault_enabled=true`; under `false` it fails, in neither it is skipped |
| `os_minimum` | `os_version` at or above `--kandji-min-os` |
| `last_checkin` | `last_check_in` (the agent check-in) within `--kandji-checkin-days` |
| `managed` | `mdm_enabled` is true |
| `library_items` | No library item is `ERROR` or `failed`, and at least one is `PASS` or `success` |
| `parameters` | No parameter is `ERROR` or `WARNING` (a muted alert), and at least one is `PASS` or `REMEDIATED` |
| `firewall` | Prism Application firewall `status` is true |
| `gatekeeper` | Prism Gatekeeper and XProtect `gatekeeper_status` is true |
| `sip` | Prism Startup settings `sip` is true |
| `device_wipe_recorded` | Each listed Mac with an `EraseDevice` command (Apple's request type) within `--kandji-wipe-days` has it completed (status 3); failed (4), or pending, running or Not Now over 7 days, fails |

```sh
node src/cli.ts run --source fleet --fleet-min-os darwin=15.0 \
  --endpoint https://<sos-app host> --key-id <key id> --key sagentix-collector.pem --dry-run
```

### Microsoft Defender for Endpoint

The collector reads Defender's own API at `https://api.security.microsoft.com/api` (version V1.0), not Microsoft Graph. Graph took over advanced hunting (the old `/api/advancedhunting/run` stops returning data on 2027-02-01) and alerts, but its security API overview (graph-rest-1.0, ms.date 2026-01-21) has no device or antivirus health resource. Every endpoint, permission, limit and field below was read on learn.microsoft.com/defender-endpoint/api on 2026-10-20; the page dates are in the header of `src/sources/defender_endpoint.ts`.

**Create:** an Entra app registration with these **WindowsDefenderATP** *application* permissions (API permissions → APIs my organization uses → WindowsDefenderATP), admin consent granted: `Machine.Read.All` (`GET /api/machines`, `GET /api/deviceavinfo`), `Vulnerability.Read.All` (`GET /api/vulnerabilities/machinesVulnerabilities`) and `SecurityRecommendation.Read.All` (`GET /api/recommendations`, `GET /api/recommendations/{id}/machineReferences`). The token is requested for `https://api.securitycenter.microsoft.com/.default`: Microsoft's app-context page (ms.date 2026-07-28) warns that some of these APIs answer 403 to any other audience. The tenant needs Defender for Endpoint Plan 1 or 2, or Defender for Business; exposure levels, vulnerabilities and recommendations come from Defender Vulnerability Management, and without it those three checks report `skipped`. The same app registration as `entra` can carry the permissions. US Government clouds use other hosts and are not supported.

**Env:** `DEFENDER_TENANT_ID`, `DEFENDER_CLIENT_ID`, and `DEFENDER_CLIENT_SECRET` or `DEFENDER_CLIENT_CERT_FILE`. Each falls back to its `ENTRA_*` twin.

**Options:** `--defender-seen-days` (default 14), `--defender-max-exposure` (default 0), `--defender-max-devices` (default 100000; 10000 before W4-05), `--defender-allow-passive`.

Lists are read 10,000 rows at a time (the documented `$top` ceiling), following `@odata.nextLink` when the API gives one and `$skip` otherwise. At that size a 10,000-device tenant takes about five calls, far inside the documented limits (machines 100 a minute, antivirus health 30 a minute); a 429 is retried after its `Retry-After`. When a list stops at `--defender-max-devices` with an `@odata.nextLink` or a full page still left, every device read is judged and each affected check also gets one skipped result for the tenant, marked incomplete, saying the devices past the cap were not judged. The machine and antivirus APIs take no `$select`, so computer names and IP addresses reach the collector, and no result carries them.

| Check (`defender_endpoint.`…) | What passes |
| --- | --- |
| `device_onboarded` | `onboardingStatus` is `onboarded`; `CanBeOnboarded` (discovered, never onboarded) fails; `Unsupported` and `InsufficientInfo` are skipped |
| `sensor_healthy` | `healthStatus` is `Active` and `lastSeen` (the last full device report) within `--defender-seen-days` |
| `av_active_mode` | `avMode` is `0` (Active); `2` (Disabled) fails; `1`, `4` and `5` (Passive, EDRBlocked, PassiveAudit) fail unless `--defender-allow-passive` |
| `av_signatures_current` | `avIsSignatureUpToDate` and `avIsEngineUpToDate` are both `True` |
| `high_exposure_devices` | At most `--defender-max-exposure` onboarded machines at `exposureLevel` High (one tenant result) |
| `critical_vulnerability_devices` | At most `--defender-max-exposure` machines with a `Critical` vulnerability; the detail counts those a missing Microsoft update fixes (`fixingKbId`) |
| `tamper_protection` | The "Turn on Tamper Protection" security recommendation lists 0 exposed machines; skipped when the recommendation is not listed |

Real-time protection has no check. No documented field of these APIs reports it (`avMode` is the antivirus mode, not the real-time setting), and the collector does not guess from undocumented columns. The antivirus checks report once per machine in the health export, which covers Windows, macOS and Linux (`osKind`).

### Omnissa Workspace ONE UEM (`workspace_one`)

Workspace ONE UEM is Omnissa's product since VMware sold its end-user computing business; the console and API hosts still use `awmdm.com`. Every endpoint, field and permission below was read on 2026-10-28 in the release 2607 OpenAPI documents of the Omnissa Developer Portal (`mdmv3.json`, `mdmv1.json`), in "Using UEM Functionality With a REST API" (docs.omnissa.com, page dated 2026-08-25) and in the portal's Bruno getting-started page; the header of `src/sources/workspace_one.ts` quotes them.

**Create:** an admin role holding only the REST permission **REST API Devices Read** (REST > Devices, marked Read Only), then an OAuth client with that role under Groups & Settings > Configurations > OAuth Client Management. The secret is shown once. OAuth is supported "only in SaaS environments", so an on-premises console is not supported.

**Env:** `WS1_API_URL` (https only, the REST API URL from Groups & Settings > All Settings > System > Advanced > API > REST API, e.g. `https://as1234.awmdm.com`), `WS1_TOKEN_URL` (one of `https://na.uemauth.workspaceone.com/connect/token` for the United States and Canada, `https://emea.uemauth.workspaceone.com/connect/token` for the United Kingdom and Germany, `https://apac.uemauth.workspaceone.com/connect/token` for India, Japan, Singapore, Australia and Hong Kong; any other host is refused), `WS1_CLIENT_ID`, `WS1_CLIENT_SECRET`.

**Options:** `--workspace-one-min-os <platform>=<version>` (repeatable: `macos`, `windows`, `ios`, `android`, `chromeos`, `linux` or a `device_type` such as `APPLE_OS_X`; without it `os_minimum` is skipped), `--workspace-one-seen-days` (default 14), `--workspace-one-max-devices` (default 2000).

The device list is `GET /api/mdm/devices/search` on MDM API V3 (`Accept: application/json;version=3`), 500 devices a page from page 0 until `total`. Encryption is one `GET /api/mdm/devices/{uuid}/security/encryption-status` call per device (MDM API V1); a 401 or 403 on it stops the calls and skips the check. No rate limit is stated on the pages read; a 429 is retried after its `Retry-After`. Devices that are retired, unenrolled, being wiped or blacklisted are skipped. Firewall and screen lock are left out: no firewall field is documented, and the only per-device passcode fields come from `GET /devices/{id}/security`, whose answer also carries `PersonalRecoveryKey`, `StaticRecoveryKey` and `UnlockPin`, so the collector never asks for it.

| Check (`workspace_one.`…) | What passes |
| --- | --- |
| `disk_encryption` | `encryption_status` is true |
| `os_minimum` | `operating_system` at or above `--workspace-one-min-os` for the device type |
| `last_seen` | `last_seen` within `--workspace-one-seen-days` |
| `enrolled` | `enrollment_status` is `ENROLLED`; `PENDING_AGENT`, `REGISTERED` and the other not-yet states fail |
| `compliant` | `compliance_status` is `COMPLIANT`; `NOT_COMPLIANT`, `BLOCKED` and `QUARANTINED` fail; pending and unknown are skipped |
| `compromised` | `compromised_status` is false |

### Microsoft Configuration Manager (`configmgr`)

Configuration Manager (ConfigMgr, once MECM and SCCM) is on premises, so this source reads the site's **administration service**, the SMS Provider's OData REST API at `https://<SMS Provider FQDN>/AdminService/wmi/<Class>`, from inside the network. Every route, class and property below was read on 2026-10-28 on learn.microsoft.com (administration service overview, set-up, usage and FAQ; the class references; role-based administration); the dates are in the header of `src/sources/configmgr.ts`.

**Create:** a domain service account, added under Administration > Security > Administrative Users > Add User or Group with the built-in security role **Read-only Analyst** ("Grants permissions to view all Configuration Manager objects") and the All Systems collection. Microsoft's pages allow only domain users or groups there.

**Runner:** Windows only, and it needs network reach. The administration service takes Windows authentication, which Node's `fetch` cannot send, so each GET is Windows PowerShell 5.1 `Invoke-WebRequest -Method Get -UseDefaultCredentials` (the call Microsoft's usage page documents, with the status code kept), run as the service account itself: a scheduled task on a domain-joined Windows host that reaches the SMS Provider on port 443. That host must trust the provider's certificate (the site's self-signed one by default, or a PKI certificate). No secret is stored. The cloud management gateway route is not supported: it needs a Microsoft Entra token for a user account, and no page documents an app-only token for it.

**Env:** `CONFIGMGR_PROVIDER`, the SMS Provider's FQDN (e.g. `cm01.corp.example.com`). Requests go to that host under `/AdminService/` only, with redirects off.

**Options:** `--configmgr-seen-days` (default 14), `--configmgr-signature-days` (default 7), `--configmgr-patch-days` (default 30), `--configmgr-max-devices` (default 10000).

Four GETs: `SMS_CombinedDeviceResources`, `SMS_SoftwareUpdate?$filter=IsDeployed eq true`, `SMS_UpdateComplianceStatus?$filter=Status eq 2 or Status eq 0` and `SMS_G_System_CI_ComplianceState`. `@odata.nextLink` is followed when the service gives one; no page documents its paging or rate limits. Unknown and obsolete device records are not counted. Disk encryption, firewall, OS version and screen lock are left out: no documented server class carries them (BitLocker reports read hardware inventory classes the reference does not document, and the device classes give only a free-form OS string). A configuration baseline that tests them shows in `baselines_compliant`.

| Check (`configmgr.`…) | What passes |
| --- | --- |
| `client_installed` | `IsClient` is true; a discovered device without a client fails and skips the rest |
| `last_seen` | `LastActiveTime` (client health), else `LastPolicyRequest`, within `--configmgr-seen-days` |
| `antimalware_enabled` | `EPEnabled` and `EPAntivirusEnabled` are true; skipped when Configuration Manager does not manage the antimalware |
| `antimalware_signatures_current` | `EPAntivirusSignatureLastUpdateDateTime` within `--configmgr-signature-days` |
| `updates_installed` | No deployed, unexpired update published (`DatePosted`) more than `--configmgr-patch-days` ago has `Status` 2 (required); `Status` 0 (unknown) gives skipped |
| `baselines_compliant` | No configuration item is `ComplianceState` 2 (Non-Compliant) or 4 (Error), and one is 1 (Compliant) |

A client that never ran an update scan has no row in `SMS_UpdateComplianceStatus` and passes `updates_installed`; read `last_seen` beside it. A device is named by its `ResourceID` and serial; `Name`, `UserName` and `UserDomainName` come back and never reach a result.

### Google endpoint management (`google_endpoints`)

The devices a Google Workspace or Cloud Identity customer manages: Windows, macOS, Linux and ChromeOS computers that report through Endpoint Verification, and Android and iOS phones. The source reads the Cloud Identity Devices API, `GET https://cloudidentity.googleapis.com/v1/devices`, with GET only. Every parameter, field and scope below was read on 2026-10-28 in the devices.list reference (last updated 2025-12-16), the cloudidentity v1 discovery document (revision 20261026), "Set up the Devices API" and Endpoint Verification's "Device attributes" page (both last updated 2026-10-26).

**Create:** nothing new beyond `google_workspace`'s service account. Google says "Authenticating directly to the Devices API using a service account isn't supported", so it goes through domain-wide delegation: enable the Cloud Identity API in the service account's project, then in the Admin console (Security > Access and data control > API controls > Manage Domain Wide Delegation, as a super administrator) edit the client and add `https://www.googleapis.com/auth/cloud-identity.devices.readonly`. The token the collector asks for holds that scope only. `google_workspace`'s browser sign-in does not ask for it, so this source needs the service-account key.

**Env:** the `google_workspace` names: `GOOGLE_SA_KEY_FILE`, `GOOGLE_ADMIN_EMAIL` (the admin the service account acts as) and `GOOGLE_CUSTOMER_ID` (default `my_customer`).

**Options:** `--google-endpoints-min-os <deviceType>=<version>` (repeatable: `mac_os`, `windows`, `linux`, `chrome_os`, `android`, `ios`, or `macos`/`chromeos`; without it `os_minimum` is skipped), `--google-endpoints-sync-days` (default 14), `--google-endpoints-max-devices` (default 5000).

The list asks for `view=USER_ASSIGNED_DEVICES` ("all devices with at least one user registered on the device") at the documented maximum of 100 a page, following `nextPageToken`. No Devices API quota page was found; a 429 or a 403 `rateLimitExceeded` is retried. Screen lock is left out: Endpoint Verification collects `is_secured_with_screenlock` for access levels, but the Devices API's Device resource has no such field. The Admin console privilege a delegated (non-super) admin needs for this call is not named on the pages read.

| Check (`google_endpoints.`…) | What passes |
| --- | --- |
| `disk_encryption` | `encryptionState` is `ENCRYPTED`; `NOT_ENCRYPTED` fails; `UNSUPPORTED_BY_DEVICE` is skipped |
| `firewall` | Endpoint Verification's `additionalSignals.is_os_native_firewall_enabled` is true; devices without Endpoint Verification are skipped |
| `os_minimum` | `osVersion` at or above `--google-endpoints-min-os` for the `deviceType` |
| `last_sync` | `lastSyncTime` within `--google-endpoints-sync-days` |
| `compromised` | `compromisedState` is `UNCOMPROMISED` |

A device is named by its id (from `name`, `devices/{id}`) and serial. Host names, other accounts on the device, MAC addresses, IMEI and browser profiles never reach a result.

### Ivanti Neurons for MDM (formerly MobileIron Cloud)

Ivanti renamed MobileIron Cloud to Ivanti Neurons for MDM; its API keeps the old names in places (the Basics page is still `MobileIron Cloud API Basics.htm`, and device spaces are `dmPartitionId`). Every endpoint, parameter and field below was read on 2026-10-28 in the Customer Integration API Guide (https://help.ivanti.com/mi/help/en_us/CLD/8x/api/default.htm, revision history last entry 2026-10-15), its OpenAPI file (`test.json`, version NA2) and the Administrator Guide 128; the pages are cited in the header of `src/sources/ivanti_mdm.ts`.

**Create:** under Users → Users, **+Add** → **Single User**, a dedicated user with a password, then **Actions** → **Assign Roles** → only **Device Read Only** (space-specific) for the device space to read. The guide says the device search and Get Device Details need "Tenant Admin credentials", its name for the API role behind every tenant-level call, and names Device Read Only only for other device GETs; whether Device Read Only alone is accepted for these two is not stated. The collector sends GET only, so a role that falls short gives HTTP 403 and `skipped`, never a write. Basic authentication does not work when the admin portal requires a password and PIN; token-based (OIDC client) authentication is not supported yet, because its token request sends the client id and secret in a Basic header and `oauth.ts` sends them in the form body.

**Env:** `IVANTI_MDM_URL` (the tenant's admin portal origin, https only), `IVANTI_MDM_USERNAME`, `IVANTI_MDM_PASSWORD`.

**Options:** `--ivanti-mdm-space-id` (default: `defaultDmPartitionId` from `GET /api/v1/metadata/tenant`), `--ivanti-mdm-min-os <platformType>=<version>` (repeatable: `osx=15.0` or `macos=15.0`, `ios=18.0`, `android=14`; without it `os_minimum` is skipped), `--ivanti-mdm-checkin-days` (default 14), `--ivanti-mdm-max-devices` (default 5000).

The device search, `GET /api/v1/device?dmPartitionId=…&rows=500`, is sorted by `id` and paged with `searchAfterValues[0]=<last id>`, the method the guide gives for large tenants; 500 rows is its documented ceiling, and paging stops at `totalCount`. Each Mac costs one `GET /api/v1/device/{id}` for FileVault, firewall and SIP; a 401 or 403 there stops those calls. No numeric rate limit is published; the guide tells integrations to retry 429 and 503, which the shared client does. Retired, wiped and pending devices (`registrationState` other than `ACTIVE`) are counted in the detail, not judged. A GDPR profile on the API user obfuscates serial numbers in the answers.

| Check (`ivanti_mdm.`…) | What passes |
| --- | --- |
| `device_compliant` | `complianceState` is true |
| `disk_encryption` | Mac: `osxFdeEnabled` is true; other devices reporting `bitLockerEncryptionStatus`: `FULLY_ENCRYPTED` (`UNKNOWN` is skipped); iOS and Android are not judged |
| `os_minimum` | `platformVersion` at or above the `--ivanti-mdm-min-os` floor for its `platformType` |
| `last_checkin` | `lastCheckin` within `--ivanti-mdm-checkin-days` |
| `passcode_compliant` | iOS and Android: `passcodeCompliantWithProfiles` (else `passcodeCompliant`) is true |
| `firewall` | Mac: `osxFirewallSettings.firewallEnabled` is true |
| `system_integrity` | Mac: `osxSystemIntegrityProtectionEnabled` is true |

Left out: the Windows firewall (`firewallStatus` has no documented meaning), pending OS updates (`availableOSUpdates` is an undescribed string list) and the idle time before lock (no field). The `platformType` a Windows 10 or 11 desktop reports is not in the documented enum, so BitLocker is read wherever a device reports `bitLockerEncryptionStatus`. A device is named by its Ivanti id and serial; names, email addresses, phone numbers, IMEI, location and IP addresses are never put in a result.

### NinjaOne

The collector reads the NinjaOne Public API v2 with an API Services (machine-to-machine) client app holding one scope, Monitoring, which NinjaOne's registration page describes as "read-only access to monitoring data and organization structure". Endpoints, fields and scopes were read on 2026-10-28 in the Public API reference (https://app.ninjarmm.com/apidocs-beta/, `NinjaRMM-API-v2.yaml` version 2.0.9-draft) and its articles on machine-to-machine apps and the client-credentials flow. The same reference answered that day on the five instances: `app`, `us2`, `eu`, `ca` and `oc` `.ninjarmm.com`.

**Create:** under Configuration → Apps → API → Client App IDs, click **Add**, choose **API Services (machine-to-machine)**, tick only the **Monitoring** scope and keep only the **Client Credentials** grant type. **Management** and **Control** change devices and open remote access; the collector never asks for them. The token request is `POST /ws/oauth/token` with `scope=monitoring`, the only POST.

**Env:** `NINJAONE_URL` (one of the five instances above, https only; any other host is refused), `NINJAONE_CLIENT_ID`, `NINJAONE_CLIENT_SECRET`.

**Options:** `--ninjaone-min-os <platform>=<version>` (repeatable, platform `windows`, `macos` or `linux`, e.g. `windows=10.0.26100`; without it `os_minimum` is skipped once), `--ninjaone-contact-days` (default 14), `--ninjaone-max-pending-patches` (default 0), `--ninjaone-max-devices` (default 5000), `--ninjaone-include-servers`.

The source calls `GET /v2/devices` (paged with `after`, the last node id) and four query reports, `computer-systems`, `volumes?include=bl`, `operating-systems` and `device-health`, so a fleet of any size costs a handful of calls. The reports page by a named server-side cursor; the spec calls the parameter only "Cursor name", so the collector passes back the last answer's `cursor.name` and stops at an empty page. Workstations are judged (`WINDOWS_WORKSTATION`, `MAC`, `LINUX_WORKSTATION`); servers only with `--ninjaone-include-servers`, network and cloud monitors never. The spec's global security block names `monitoring`, `management` and `control` and no operation used here overrides it, so that Monitoring alone answers rests on the registration page's wording; a 401 or 403 gives `skipped`. The spec does not state the unit of `lastContact`: below 1e11 it is read as epoch seconds, above as milliseconds. No endpoint reports the firewall, the screen lock or FileVault, so those checks do not exist.

| Check (`ninjaone.`…) | What passes |
| --- | --- |
| `disk_encryption` | On a Windows device, the `C:` volume's `bitLockerStatus` has `conversionStatus` `FULLY_ENCRYPTED` and `protectionStatus` `PROTECTED`; Macs and Linux hosts are skipped |
| `os_minimum` | Windows `10.0.<buildNumber>`, or the version in the OS name elsewhere, at or above `--ninjaone-min-os` |
| `os_patches` | `failedOSPatchesCount` is 0 and `pendingOSPatchesCount` at most `--ninjaone-max-pending-patches` |
| `last_contact` | `lastContact` within `--ninjaone-contact-days` |
| `approved` | `approvalStatus` is `APPROVED`; `PENDING` or `STAGED` fails, `DECOMMISSIONED` is skipped |

A device is `ninjaone device <id> serial <serial>`, the serial from the computer-systems report. Display, system, DNS and NetBIOS names, the assigned owner, `userData`, logged-on users and tags are never put in a result.

### ManageEngine Endpoint Central (cloud)

The collector reads the Endpoint Central cloud API with a Zoho self client whose refresh token was generated for two scopes, both with the operation READ: `DesktopCentralCloud.Inventory.READ` and `DesktopCentralCloud.PatchMgmt.READ`. Every endpoint, scope, `Accept` type, field and request limit below was read on 2026-10-28 in the cloud API guide (https://www.manageengine.com/products/desktop-central/help/api/cloud/), and role permissions in `help/access-management/user_role_and_permission.html`, same date.

**Create:** first a user with the predefined **Guest** role, which has Read Access to Inventory and Patch Management; the token acts as the user who makes it, and a missing role answers 401 `UAC_UNAUTHORIZED`. Signed in as that user, open the **Self Client** in the Zoho API console of the organization's data centre, generate a code for exactly the two scopes above under **Generate Code**, and exchange it once at `POST {accounts}/oauth/v2/token` (`grant_type=authorization_code`) for a refresh token that does not expire. The collector trades it for a one-hour access token (`grant_type=refresh_token`), the only POST, with the parameters in the query string as the guide shows them.

**Env:** `ENDPOINT_CENTRAL_URL` (https only, one of the nine data centres on the guide's "Multiple data centres" page: `https://endpointcentral.manageengine.<com|eu|in|com.au|cn|jp|ca|uk|sa>`), `ENDPOINT_CENTRAL_CLIENT_ID`, `ENDPOINT_CENTRAL_CLIENT_SECRET`, `ENDPOINT_CENTRAL_REFRESH_TOKEN`, and optionally `ENDPOINT_CENTRAL_ACCOUNTS_URL`. The accounts server defaults to `https://accounts.zoho.<same suffix>`, as that page lists; for Canada, Zoho's own `accounts.zoho.com/oauth/serverinfo` names `https://accounts.zohocloud.ca` instead, so set the variable if the default answers an error.

**Options:** `--endpoint-central-min-os <platform>=<version>` (repeatable, platform `windows`, `macos` or `linux`; without it `os_minimum` is skipped once), `--endpoint-central-contact-days` (default 14), `--endpoint-central-max-missing-os-patches` (default 0), `--endpoint-central-max-computers` (default 500), `--endpoint-central-call-gap-ms` (default 600).

The computer list is `GET /dcapi/inventory/viewData/scanComputers?toolID=2131` (Accept `application/InventoryMobileAPI.v1+json`), followed by `Links.next` until it is null. Each computer with an installed agent then costs two calls, `GET /dcapi/inventory/computers/{resourceID}/diskEncryptionStatus` and `/firewall`, each with its own documented `Accept` type. Those endpoints allow 120 calls a minute and lock the caller out for 5 minutes beyond that, so the calls are spaced 600 ms apart: 500 computers take about ten minutes. The patch report, `GET /dcapi/patch/reports/systemHealth` (50 calls a minute), has no resource id; a row is matched to a computer by name and domain, and a name two computers share is skipped rather than guessed. A 401 or 403 on a per-computer endpoint skips that check for the rest of the run and stops its calls.

The on-premises edition is not supported. Its documented API (`/api/1.4/desktop/authentication`) signs in with a console user's password, and no page documents the `/dcapi` endpoints or a read-only API key for it. The screen lock has no check: no endpoint used reports it.

| Check (`endpoint_central.`…) | What passes |
| --- | --- |
| `disk_encryption` | Every drive in `diskEncryptionStatusDetails` reports `Encrypted`; any `Not Encrypted` fails, removable drives included |
| `firewall` | `domainProfileStatus`, `privateProfileStatus` and `publicProfileStatus` all `Enabled`, or a third-party firewall with `protectionStatus` `Enabled`; neither reported is skipped |
| `os_minimum` | `os_version` at or above `--endpoint-central-min-os` for the computer's `os_platform` |
| `os_patches` | `MissingOsPatches` at most `--endpoint-central-max-missing-os-patches`; third-party, driver and BIOS patches are not judged |
| `last_contact` | `agent_last_contact_time` within `--endpoint-central-contact-days` |
| `agent_installed` | `installation_status` 22 (installed); 21, 23, 24 and 29 fail |

A computer is `endpoint_central computer <resource_id> serial <service tag>`. Computer names, the logged-on user, FQDN, IP and MAC addresses, and the patch report's owner fields are never put in a result.

### This Windows PC (`windows`)

For a firm with no device management, which for a small Canadian defence supplier usually means Windows laptops without Intune. The source reads the Windows 10 or 11 PC the collector runs on, through Windows PowerShell 5.1 (`powershell.exe -NoProfile -NonInteractive -EncodedCommand`) and `whoami.exe`. It is the Windows counterpart of `macos`: no credential, no network call, nothing written to the PC, and it runs as the signed-in user. Off Windows, every check is skipped.

Every command, field and value was written on 2026-10-20 from Microsoft Learn, each page cited with its last-updated date in the header of `src/sources/windows.ts` and in the catalogue's `notes`. Sagentix ran it on 2026-10-20 on a Windows 11 Pro 25H2 PC (build 26200, a Parallels VM), as a standard user and elevated, and checked each result against the same cmdlets run by hand; `test/windows.test.ts` uses outputs shaped from those pages' examples.

Two checks need an administrator, and Microsoft says so: `Get-BitLockerVolume` reads `Win32_EncryptableVolume` ("You must have administrator privileges"), and `Confirm-SecureBootUEFI` "requires that Windows PowerShell be run in administrator mode". No documented read works without elevation. On a standard user's run both are `skipped` with that reason; running the collector once from PowerShell opened as administrator fills them. The daily scheduled run stays unelevated.

**Options:** `--windows-max-lock-seconds` (default 900), `--windows-signature-days` (default 7), `--windows-update-days` (default 35), `--windows-min-build` (default: Microsoft's Home and Pro end-of-updates dates on the run date, from Windows 11 release information read 2026-10-26: 26200 (25H2) passes until 2027-10-12, then 26300 (26H2) is the floor; an Enterprise or Education firm on 24H2 sets 26100), `--windows-releases` (a JSON release table, `[{build, version, endOfUpdates}]` or `{read, releases}`, used instead of the built-in one in `src/sources/windows_releases.ts`). Since W4-05 a build newer than every row of the table is skipped, not passed: the table cannot say when its updates end.

| Check (`windows.`…) | What passes |
| --- | --- |
| `disk_encryption` | `Get-BitLockerVolume` on the system drive: `FullyEncrypted`, protection `On` (administrator only) |
| `os_updates_installed` | The Windows Update Agent's `LastInstallationSuccessDate` and the newest `Get-HotFix` `InstalledOn` both within `--windows-update-days` |
| `automatic_updates` | Policy `NoAutoUpdate` is not 1, `AUOptions` is not 1 or 2, `wuauserv` is not Disabled, Automatic Updates' `ServiceEnabled` is true |
| `os_supported` | `Win32_OperatingSystem.BuildNumber` at or above `--windows-min-build`, or by default a version Microsoft still updates for Home and Pro on the run date |
| `malware_protection` | `Get-MpComputerStatus`: `AMRunningMode` Normal, antimalware service, antivirus and real-time protection on |
| `malware_definitions_current` | Defender's `AntivirusSignatureLastUpdated` within `--windows-signature-days` |
| `firewall` | `Get-NetFirewallProfile -PolicyStore ActiveStore`: Domain, Private and Public all enabled |
| `screen_lock` | The machine inactivity limit, or a password-protected screen saver, locks within `--windows-max-lock-seconds` |
| `auto_login_off` | Winlogon `AutoAdminLogon` is not 1 |
| `user_not_admin` | The signed-in account's token holds no S-1-5-32-544 (`whoami /groups`) |
| `secure_boot` | `Confirm-SecureBootUEFI` answers True (administrator only) |

The PC is named by its BIOS serial (`pc serial <serial> Windows 10.0.26200`), never by its computer name or a user name. `AutoAdminLogon` is read alone, never the `DefaultUserName` or `DefaultPassword` values beside it; the Administrators group is counted, never listed. Error messages are cut to 160 characters, with any `C:\Users\<name>` path and email address removed.

```powershell
node src/cli.ts run --source windows --endpoint https://<sos-app host> --key-id <key id> --key sagentix-collector.pem --dry-run
```

sos-app's "Connect your environment" screen generates `sagentix-collector.ps1` and a scheduled task for the signed-in user (`Register-ScheduledTask`, daily at 06:17 with `-StartWhenAvailable`), run with `-ExecutionPolicy Bypass` for that one process, since Restricted is the Windows client default. The application scanners are not offered on Windows: their steps are bash.

## Websites and APIs by URL (`web`)

The `web` source looks at a site the way a browser does, for URLs the organization declared and proved it controls. It reads only the exact URLs it is given: no crawling, no link or redirect followed, no form, no POST, no vulnerability probe. Each URL gets two TLS handshakes to port 443, one GET of the URL and one GET of its `http://` form, and each host one GET of `robots.txt`; each mail domain gets DNS lookups and one DNS-over-HTTPS query. Requests to one host are at least a second apart by default, each times out after 15 s, and each carries the User-Agent `sagentix-evidence-collector/<version> (+https://github.com/Sagentix-Advisors-Inc/sagentix-collector)`.

**Prove control first.** sos-app issues a token per host when the URL is declared. Publish it one of two ways:

```
_sagentix-collector.www.example.ca.  TXT  "sagentix-collector-verification=<token>"
```

or serve `https://www.example.ca/.well-known/sagentix-collector.txt` with the line `sagentix-collector-verification=<token>`. Then pass `--web-proof www.example.ca=<token>`. The collector checks the proof itself before anything else goes to the host. A host with no `--web-proof` gets no request at all, and all ten URL checks come back `skipped` with the record to publish; a wrong token costs one TXT lookup and one GET of the well-known file (redirect not followed, first 4 KB read). `--web-skip-proof` runs the checks without proof, every detail then starts "control not proven (dry run only)", and the CLI accepts it only with `--dry-run`, which sends nothing.

**Accepted URLs:** https only, the default port, no user name or password, a host name rather than an IP address (an IP cannot be proven by DNS).

**Options:** `--web-url <https URL>` (repeatable), `--web-proof <host>=<token>` (repeatable), `--web-mail-domain <domain>` (repeatable; default the last two labels of each host, which is wrong under a two-label public suffix such as `gc.ca`, so give it there), `--web-delay-ms` (default 1000, at least 200), `--web-cert-min-days` (default 14), `--web-skip-proof` (dry run only).

The mail domain's checks run only beside a proven host: the same domain, a parent, or a sibling under the same two labels.

```sh
node src/cli.ts run --source web --web-url https://www.example.ca/ --web-proof www.example.ca=<token> \
  --web-mail-domain example.ca --endpoint https://<sos-app host> --key-id <key id> --key sagentix-collector.pem --dry-run
```

Each check was written against a page read on 2026-10-18: CCCS ITSP.40.062 v3 (January 2025), section 3, for TLS versions; the Government of Canada's "Web Sites and Services Management Configuration Requirements" (canada.ca, page details 2024-10-25) for HTTPS only, the HTTP redirect, HSTS and TLS 1.2 or later; RFC 6797 (HSTS), RFC 7208 (SPF), RFC 7489 (DMARC) and RFC 8659 (CAA); the OWASP HTTP Headers Cheat Sheet for the response headers; Cloudflare's DNS-over-HTTPS JSON API for the DS lookup. The citations sit in `src/sources/web.ts`.

| Check (`web.`…) | What passes |
| --- | --- |
| `tls_min_version` | A handshake offering only TLS 1.0 and 1.1 fails, and a default one lands on TLS 1.2 or 1.3 |
| `certificate_valid` | The chain verifies for the host name, with more than `--web-cert-min-days` days left |
| `https_redirect` | `http://` answers 301, 302, 307 or 308 to `https://` on the same host, or port 80 refuses connections |
| `hsts` | Strict-Transport-Security on the HTTPS answer with max-age ≥ 31536000 |
| `csp` | An enforced Content-Security-Policy with script-src or default-src that allows neither `*`, a bare scheme (`https:`, `http:`, `data:`) without `'strict-dynamic'` and a nonce or hash, nor `'unsafe-inline'` without a nonce or hash; Report-Only alone fails |
| `content_type_options` | `X-Content-Type-Options: nosniff` |
| `frame_protection` | CSP `frame-ancestors`, or X-Frame-Options DENY or SAMEORIGIN |
| `referrer_policy` | A Referrer-Policy whose effective value is not `unsafe-url` or `no-referrer-when-downgrade` |
| `no_version_banner` | No digit in Server; no X-Powered-By, X-AspNet-Version or X-AspNetMvc-Version |
| `spf` | Exactly one `v=spf1` record, ending in `-all` or `~all` |
| `dmarc` | `_dmarc` of the domain, or else of its parents down to two labels, has `p`, `sp` and `np` each `quarantine` or `reject` (RFC 9989 §4.7; `sp` and `np` default to `p`, `t=y` lowers each a level), and pct 100; a parent's record governs the domain by its `sp` |
| `dnssec` | A DS record exists for the domain (recommended) |
| `caa` | A CAA record set at the domain or its nearest parent (recommended) |
| `consent_banner` | The declared page loads a known consent-management platform (OneTrust, Osano, Cookiebot, Usercentrics, TrustArc, Termly, iubenda, Didomi, CookieYes, Transcend, by the script host each vendor's install page names); a page with no script from another site is skipped |
| `privacy_notice_published` | `--web-privacy-url` answers 200 with an HTML page whose title or first heading names privacy or personal information |
| `privacy_notice_dated` | A "Last updated", "Effective date" or "Dernière mise à jour" date at most `--web-privacy-max-age-days` old (default 365) |
| `privacy_notice_topics` | Seven topics found, in English or French: what is collected, purposes, disclosure, retention, access and correction, contact, consent and withdrawal |
| `privacy_request_channel` | A privacy mailbox (privacy@, dpo@, …) or a link to a privacy-request form on the notice; only the mail domain is reported |

**Privacy notice and consent (2026-11-07).** `--web-privacy-url <https URL>` (repeatable, on a proven host) names the notice; `--web-privacy-max-age-days` sets its review period. The page bodies these checks need (the declared page for `consent_banner`, the notice for the others) are read only where the host's `robots.txt` lets this User-Agent read them (RFC 9309: the group naming `sagentix-evidence-collector` wins over `*`, the longest rule wins; a 4xx means no rule, a 5xx or network failure means do not read). `robots.txt` is fetched once per host, and each body is cut at 2 MB. The topic list follows NIST SP 800-53 Rev. 5 PT-5, PIPEDA Schedule 1 clauses 4.5 and 4.8.2 and the Office of the Privacy Commissioner of Canada's Guidelines for obtaining meaningful consent; the citations sit in `src/sources/web_privacy.ts`.

A TLS 1.1 probe that this machine's OpenSSL cannot make, or a network failure, gives `skipped`, never a pass. The certificate handshake reads the certificate without trusting it (`rejectUnauthorized: false`) and judges the verification result itself; nothing is sent on that connection. The DMARC walk approximates RFC 7489's Organizational Domain without the Public Suffix List. A result names the URL or the domain, header values, protocol versions and dates; never page content, a cookie or a person.

## Layout

- `src/cli.ts`: `keygen`, `run`, `agent` and `config-schema`; exit codes; the guard around each source.
- `src/channel.ts`, `src/report.ts`, `src/agent.ts`, `src/release_keys.ts`: the check-in and signed updates, the run report and its scrubbing, resident mode, and the release public keys; tests in `test/channel.test.ts`.
- `src/config.ts` and `collector.config.schema.json`: the config file and its schema (a test holds the two equal).
- `src/sources/web.ts`: websites by URL, with proof of control; tests in `test/web.test.ts` over a fake network.
- `src/payload.ts`: the v2 body, catalogue vetting, the 5,000-result limit.
- `src/catalog.ts`: reads `apps/sos-app/src/data/checks/*.json`.
- `src/sources/index.ts`: the list of sources. A new source is a file in `src/sources/` that exports `{ name, options, emits, describe, run }`, plus one line in this list, plus its catalogue JSON in sos-app.
- `src/sources/cloudflare.ts` and `src/sources/cloudflare/`: the API client (GET only), zone and account checks, and the OPA sub-source.
- `src/sources/entra.ts`, `okta.ts`, `jumpcloud.ts`, `google_workspace.ts`, `github.ts`, `gitlab.ts`: the identity and code sources (JumpCloud also reads devices, with `device_common.ts`); `readonly_http.ts` (GET-only client, retry, pagination, redaction) serves all six and `oauth.ts` (token requests) serves Entra ID and Google; `google_oauth.ts` and `src/google_login.ts` are Google's browser sign-in and its token file (`test/google_oauth.test.ts`). Their tests are `test/{entra,okta,jumpcloud,google_workspace,github,gitlab}.test.ts` over the fakes and shared contract suite in `test/rest_fakes.ts`.
- `src/sources/fleet.ts`, `intune.ts`, `jamf.ts`, `kandji.ts`, `defender_endpoint.ts`, `workspace_one.ts`, `configmgr.ts`, `google_endpoints.ts`, `ivanti_mdm.ts`, `ninjaone.ts`, `endpoint_central.ts`: the device sources, listed through `device_sources.ts`, with helpers in `device_common.ts`; tests in `test/{fleet,intune,jamf,kandji,defender_endpoint,workspace_one,configmgr,google_endpoints,ivanti_mdm,ninjaone,endpoint_central}.test.ts`.
- `src/sources/bamboohr.ts`, `rippling.ts` and `gusto.ts`: the HR sources, judged by `hris_common.ts` and joined with an identity provider through `directory.ts`; tests in `test/hris.test.ts` and `test/gusto.test.ts`.
- `src/sources/macos.ts` and `windows.ts`: the Mac or Windows PC the collector runs on, read with the operating system's own tools through an injectable command runner; also listed through `device_sources.ts`, tested in `test/{macos,windows}.test.ts` with fake runners.
- `src/v1/`: the v1 FedRAMP push behind `--fedramp-target`.
- `src/sources/prowler.ts` and `runner/`: Prowler as an engine (`--source prowler`) and the container that runs it; see `runner/README.md`. More than 5,000 results (or 4 MB) go out as several signed pushes, each with its own nonce.
- `src/sources/stig.ts`, `kubescape.ts`, `checkov.ts`: Cinc Auditor with MITRE's DISA STIG profiles (`--source stig`, which runs `cinc-auditor` over SSH or WinRM, or reads an InSpec report), and the Kubescape and Checkov report readers; listed through `engines.ts`, documented in `runner/README.md`, tested in `test/host_iac_engines.test.ts` with hand-built reports. Their catalogues (`stig_<profile>.json`, `kubescape.json`, `checkov.json`) come from `apps/sos-app/scripts/build_{stig,kubescape,checkov}_catalog.py`.
- `test/`: node:test suites with a fake Cloudflare API, a fake `opa` and a fake sos-app; one suite runs the real `opa` when it is installed.
- `src/doctor.ts`: `collector doctor`, one self-test per source (a test fails when a source has none); `src/pool.ts`: the bounded pool behind `--concurrency`.
- `test/e2e.test.ts` and `test/e2e_fixtures.ts`: every source in one run against recorded replies, no network: the payload's shape, the signature over the exact bytes, and the results against the golden file `test/fixtures/e2e/golden-results.jsonl` (`UPDATE_GOLDEN=1 node --test test/e2e.test.ts` rewrites it after a deliberate change). The replies are the ones each source's own suite uses, kept in `test/fixtures/rest/`, `cloud/` and `local/`. `test/run_qa.test.ts` covers concurrency, retries, timeouts, the call log, the doctor, and a check that no known secret reaches stdout, stderr, the payload or the run report even when a provider echoes it. `node test/bench.ts --latency-ms 20` times a full dry run.
- `npm run coverage` runs every suite with Node's coverage and fails below 98% of lines, 82% of branches or 94% of functions (the level of 2026-11-07); `.github/workflows/collector-qa.yml` runs it, the doctor, a dry run as a process and the timing on every push that touches the collector.
