# otp-service

[![CI](https://github.com/Reyouf44/otp-service/actions/workflows/ci.yml/badge.svg)](https://github.com/Reyouf44/otp-service/actions/workflows/ci.yml)

## What it is

A small one-time password (OTP) service for Saudi mobile numbers, built with FastAPI and SQLite. A caller sends a code to a phone with `POST /otp/send`, then checks what the user typed with `POST /otp/verify`. It is built for agent callers: every error has the same JSON shape with a stable machine-readable `code` and a `message` that says what to do next, and the OpenAPI spec documents every error with an example. SMS delivery is mocked for now.

## Quick start

### Local (PowerShell, uv)

```powershell
uv venv .venv --python 3.14
uv pip install --python .venv -e ".[dev]"

# Two different secrets, each at least 32 characters
$env:OTP_HMAC_SECRET = (.venv\Scripts\python -c "import secrets; print(secrets.token_urlsafe(48))")
$env:OTP_API_KEY     = (.venv\Scripts\python -c "import secrets; print(secrets.token_urlsafe(48))")

.venv\Scripts\uvicorn app.main:create_app --factory --no-proxy-headers
```

Open http://127.0.0.1:8000/docs. The app refuses to start without both secrets.

### Docker

```powershell
docker build -t otp-service .

# Uses the two $env: variables generated above. "-e NAME" passes the value
# without writing it on the command line.
docker run --rm -p 8000:8000 -e OTP_HMAC_SECRET -e OTP_API_KEY -v otp-data:/data otp-service
```

The container runs as a non-root user, stores the database in the `/data` volume and has a health check on `/health`.

## API

| Method | Path | Auth | Purpose |
|---|---|---|---|
| `GET` | `/health` | none | 200 if the service and database are up |
| `POST` | `/otp/send` | `X-API-Key` | Send a 6-digit code, returns a `request_id` |
| `POST` | `/otp/verify` | `X-API-Key` | Check a code for a `request_id` |

The spec is at `/openapi.json` (interactive docs at `/docs`).

**Send.** `phone` accepts `+9665XXXXXXXX`, `9665XXXXXXXX` or `05XXXXXXXX` (ASCII digits, no spaces) and is normalized to `+9665XXXXXXXX`.

```bash
curl -X POST http://localhost:8000/otp/send \
  -H "Content-Type: application/json" -H "X-API-Key: $OTP_API_KEY" \
  -d '{"phone": "0512345678"}'
# 201 {"request_id": "3hbh7YUU...", "phone": "+966512345678", "expires_in": 300}
```

**Verify.** `code` must be a string of exactly 6 digits (keep leading zeros).

```bash
curl -X POST http://localhost:8000/otp/verify \
  -H "Content-Type: application/json" -H "X-API-Key: $OTP_API_KEY" \
  -d '{"request_id": "3hbh7YUU...", "code": "042917"}'
# 200 {"verified": true}
```

The examples use bash syntax (Git Bash, WSL, macOS, Linux). In PowerShell, use `curl.exe` and `$env:OTP_API_KEY`, or `Invoke-RestMethod`.

### Errors

Every error looks like `{"error": {"code": "...", "message": "..."}}`. Some add `attempts_remaining`, `retry_after_seconds`, `limit_scope` or `details`.

| Code | HTTP | Meaning | Next step |
|---|---|---|---|
| `UNAUTHORIZED` | 401 | Missing or wrong API key | Send the key in the `X-API-Key` header |
| `INVALID_PHONE` | 422 | Not a Saudi mobile number in an accepted format | Fix the number and resend |
| `INVALID_CODE_FORMAT` | 422 | Code is not exactly 6 ASCII digits as a string. Does not use an attempt | Send the code as a 6-digit string |
| `VALIDATION_ERROR` | 422 | Other body problems (missing fields, bad JSON). `details` lists each field | Fix the fields in `details` |
| `RATE_LIMITED` | 429 | A send limit was hit. `limit_scope` is `phone`, `ip` or `global` | Wait `retry_after_seconds` (also in `Retry-After`) |
| `REQUEST_NOT_FOUND` | 404 | Unknown `request_id` | Use the ID from `/otp/send`, or send a new code |
| `INVALID_CODE` | 400 | Wrong code. `attempts_remaining` is included | Ask the user again, or send a new code |
| `OTP_LOCKED` | 423 | 5 wrong attempts. The code is locked, even for the right code | Send a new code |
| `OTP_EXPIRED` | 410 | More than 5 minutes since sending | Send a new code |
| `OTP_SUPERSEDED` | 410 | A newer code was sent to the same phone | Use the `request_id` from the latest send |
| `OTP_ALREADY_USED` | 409 | This code was already verified | Send a new code if you need to verify again |
| `NOT_FOUND` | 404 | Unknown path | Check the path against `/openapi.json` |
| `METHOD_NOT_ALLOWED` | 405 | Wrong HTTP method for the path | Use the method from `/openapi.json` |
| `SERVICE_UNAVAILABLE` | 503 | `/health` only: the database is unreachable | Retry later, check the volume |

`limit_scope` values: `phone` (this number), `ip` (your client IP), `global` (all callers combined).

## Configuration

| Variable | Default | Required | Notes |
|---|---|---|---|
| `OTP_HMAC_SECRET` | none | yes | Key for hashing codes. At least 32 characters |
| `OTP_API_KEY` | none | yes | Callers send it as `X-API-Key`. At least 32 characters, must differ from `OTP_HMAC_SECRET` |
| `OTP_DB_PATH` | `otp.db` (`/data/otp.db` in Docker) | no | SQLite file path |
| `OTP_PHONE_RATE_LIMIT_MAX` | `3` | no | Sends per phone number per window |
| `OTP_PHONE_RATE_LIMIT_WINDOW_SECONDS` | `600` | no | |
| `OTP_IP_RATE_LIMIT_MAX` | `10` | no | Sends per client IP per window |
| `OTP_IP_RATE_LIMIT_WINDOW_SECONDS` | `600` | no | |
| `OTP_GLOBAL_RATE_LIMIT_MAX` | `100` | no | Sends across all callers per window |
| `OTP_GLOBAL_RATE_LIMIT_WINDOW_SECONDS` | `60` | no | |
| `OTP_TRUST_PROXY` | `false` | no | `true` only behind exactly one reverse proxy, see below |
| `ENV` | `development` | no | `production` refuses to start with the mock sender |
| `OTP_DEBUG_LOG_CODES` | `false` | no | `true` lets the mock sender log plain codes. Local debugging only |

Numbers must be whole and greater than 0, and booleans must be `true`/`false` (or `1`/`0`). Invalid values stop the app at startup. The 5-minute expiry and 5-attempt lockout are fixed in code. See `.env.example`.

## Security design

- **Hashed codes.** Only `HMAC-SHA256(OTP_HMAC_SECRET, request_id + ":" + code)` is stored. A plain hash of a 6-digit code could be brute-forced from a leaked database in milliseconds. The key prevents that, and binding the hash to the `request_id` means equal codes give different hashes.
- **Constant-time compares.** Code hashes and the API key are compared with `hmac.compare_digest` / `secrets.compare_digest`. The key is compared as bytes, so a non-ASCII header gets 401, not a 500.
- **No races.** Rate-limit checks and attempt counting run inside SQLite `BEGIN IMMEDIATE` transactions. A test fires 20 wrong guesses in parallel and expects exactly 4 `INVALID_CODE` and 16 `OTP_LOCKED`. Another fires 10 parallel sends for one phone and expects exactly 3 to succeed.
- **Lockout.** The 5th wrong attempt locks the code for good, so the correct code is rejected after that.
- **Single use.** A verified code returns `OTP_ALREADY_USED` if used again.
- **Supersession.** A new send invalidates older pending codes for that phone, so only the latest code works.
- **ASCII-only digits.** Python's and Pydantic's `\d` also match Arabic-Indic digits such as `١٢٣٤٥٦`. The first test run caught `١٢٣٤٥٦` being accepted as a code, and `05١٢٣٤٥٦٧٨` would have passed as a phone. Both patterns now use `[0-9]`, and tests cover these inputs.
- **Three-layer send limits against SMS pumping.** A per-phone limit alone does not stop one caller from sending to thousands of numbers at your expense. Sends are limited per phone, per client IP and globally, using sliding windows. Rejected requests are not counted, and `Retry-After` is exact.
- **Proxy trust model.** By default `X-Forwarded-For` is ignored, because any client can set it. With `OTP_TRUST_PROXY=true`, the app assumes exactly one reverse proxy that appends the client address. It uses the rightmost entry, since anything to its left came from the client. If that entry is not a valid IP, the app falls back to the peer address. The Dockerfile runs uvicorn with `--no-proxy-headers`, because uvicorn otherwise trusts `X-Forwarded-For` from 127.0.0.1 and rewrites the client address before the app sees it.
- **No codes in logs.** The mock sender logs only the masked phone (`+9665****5678`) and the `request_id`. Codes never appear in API responses.
- **Fail closed.** The app refuses to start with missing or short secrets, identical secrets, invalid limits, or `ENV=production` with the mock sender.

## Limitations and next steps

- **Mock SMS only.** No real SMS provider is connected, so `ENV=production` refuses to start. The next step is adding a real `Sender` implementation.
- **One instance.** SQLite works for a single process or container with a volume. Running several instances needs a shared store such as Postgres or Redis for codes and rate-limit counters.
- **Public docs.** `/docs` and `/openapi.json` need no API key. That is useful for agents, but hide them if the API surface should stay private.
- **Malformed JSON is checked before the key.** A body that is not valid JSON gets `422 VALIDATION_ERROR` before the API key check, because FastAPI parses the body first. It reveals nothing beyond that.

## Testing and CI

```powershell
.venv\Scripts\python -m pytest -W error
```

There are 141 tests covering every rule above. `-W error` turns every warning into a failure. Tests use their own secrets and a fake clock, so expiry and window tests run instantly.

[GitHub Actions](.github/workflows/ci.yml) runs on every push and pull request to `main`:

- **test:** Python 3.14 with uv, `pytest -W error`.
- **docker:** builds the image and starts it with a freshly generated, masked HMAC secret and API key. It then checks that:
  - `/health` returns 200 within 30 seconds
  - `POST /otp/send` without the key returns 401
  - with the key, it returns no 5xx
  - the container logs contain the masked send line and no 6-digit code

  The job then prints the logs and removes the container.

## How I built this with AI agents

I built this with Claude Code, in small steps, reviewing each one before moving on.

1. **Plan before code.** I gave the agent the requirements and asked for a plan first: structure, endpoints, data model and security. Its plan went beyond the brief in two places: HMAC instead of a plain hash (a plain hash of a 6-digit code can be brute-forced) and single-use codes. It ended with three open questions, and I answered them before any code was written.
2. **My decisions on the plan.**
   - Accept the common Saudi formats (05..., 9665..., +9665...) and normalize them. The agent had recommended accepting +9665 only.
   - Make new codes invalidate older pending ones, and return 404 for unknown request IDs. Both were options the agent raised.
   - Add `/health`, `.gitignore` and `.env.example`, and require the HMAC secret from the environment so a real secret is never committed.
3. **Small steps, one commit each:** core API and tests, Docker, CI, three hardening commits, then this README. Each step had to pass `pytest -W error`, and once CI existed, the pipeline too.
4. **Review and hardening.** When I asked what came next, the agent flagged three gaps:
   - anyone could call the endpoints
   - a per-phone limit alone doesn't stop SMS pumping
   - the mock sender logged plain codes, which were visible in the public CI logs

   I chose to fix all three and set the requirements:
   - an `X-API-Key` header compared in constant time
   - per-IP and global limits configurable by env
   - `X-Forwarded-For` trusted only when `OTP_TRUST_PROXY=true`
   - no codes in logs unless `OTP_DEBUG_LOG_CODES=true`
   - refusing to start with the mock sender in production

**Who caught what**

| Issue | Caught by | Outcome |
|---|---|---|
| `\d` accepted Arabic-Indic digits, so `١٢٣٤٥٦` passed as a valid code | The tests, on the first run | Fixed with `[0-9]` |
| The same flaw in the phone regex (`05١٢٣٤٥٦٧٨` would pass) | The agent, while fixing the above. No test covered it yet | Fixed, tests added |
| The agent replaced the test dependency `httpx` with `httpx2` on its own, to silence a deprecation warning | Me. I asked for the author, homepage, the exact warning and proof it was legitimate, or a switch back | Verified (owned by Pydantic on PyPI, published from GitHub Actions with verified provenance, imported by Starlette's TestClient), so kept and pinned |
| uvicorn trusts `X-Forwarded-For` from 127.0.0.1 by default, which would bypass `OTP_TRUST_PROXY` | The agent | `--no-proxy-headers` in the Dockerfile, with a test |
| The mock sender's masked log line at INFO level would not appear under uvicorn | The agent | Logged at WARNING |
| A CI edit failed to apply, and the API key commit was made without it | The agent, before pushing | Amended before push, so every pushed commit is consistent |

**What the agent got wrong:** its first version used `\d` to validate digits. In Python and Pydantic, `\d` also matches Arabic-Indic digits. The tests caught the code case, and the agent then found the same flaw in the phone pattern. Both now use `[0-9]`, with tests for these inputs. For a Saudi service, where users may type on an Arabic keyboard, this matters. It also changed a dependency without verifying it until I asked. Docker was not installed on my machine, so the image was first built and tested by CI.

**What I checked myself:** I reviewed the plan and made the design decisions above. I audited the one dependency change. I required the tests and CI to pass before each step counted as done. I read every change before committing and ran the test suite locally myself, in addition to the agent's runs.
