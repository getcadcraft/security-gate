# Webhook receiver (event-driven inspection)

The sweep runs every ten minutes. This receiver makes the common case faster: when a pull request is opened, gets a new
commit, is reopened or retargeted, gets a review, or when a default branch moves, GitHub calls this process within a
second or two, and it asks the gate to inspect straight away. **It is an accelerator, not a dependency.** If it is down,
nothing is lost: the sweep is the reconciliation and the watchdog (`gate/watchdog.py`) raises an issue if the sweep
itself stops.

## What it can and cannot do

| | |
|---|---|
| Reads | the webhook body (after the HMAC signature is right) |
| Does | `workflow_dispatch` of `Security inspection` on `getcadcraft/security-gate`, with `repo` and `pr` inputs |
| Never | read, fetch, check out or run anything from a pull request; post a check or a verdict; use the security-gate app's identity |
| Its one credential | `Actions: write` on the **security-gate repository only** |
| If that credential leaks | someone can ask for inspections that would happen anyway. They cannot create a check, change a verdict or read private data |
| If the receiver is compromised | same as above. The verdict is still issued only by the keyless run on `main` |

The verdict itself is posted by the existing keyless path (the `cadcraft-security-gate` app, token issued by GitHub to
`security-inspection.yml` on `main`). Nothing here widens that.

## What it does with each event

| Event | Action |
|---|---|
| `pull_request` opened, reopened, synchronize, ready_for_review | inspect that pull request |
| `pull_request` edited | only if the base branch changed (retargeted); a new title changes no code |
| `pull_request_review` submitted, dismissed, edited | inspect that pull request again (an approval can clear a finding) |
| `push` to a repository's default branch | inspect that repository's open pull requests (the gate skips those already current) |
| `push` to the default branch of `security-gate` | inspect everything (the engine or policy changed, so every verdict is stale) |
| anything else, any other owner or repository, any pull request not against the default branch | ignored |

Bursts are merged (15 s debounce), a repository-level request replaces that repository's single ones, a redelivered
event (same `X-GitHub-Delivery`) is ignored, and a failed dispatch is retried with backoff (a refusal such as a bad
credential is not).

## What you need to set up (administrator steps; nothing here has been done)

1. **A host** that GitHub can reach over HTTPS, with a reverse proxy in front of `127.0.0.1:8765` (the receiver binds to
   localhost by default). Python 3 and `openssl` only; no packages.
2. **A dispatch credential**, either:
   * a GitHub App, say `cadcraft-security-dispatch`, with **only** `Actions: write`, installed **only** on `security-gate`;
     keep its private key file on the host (mode 0600). Set `APP_ID`, `APP_KEY_FILE`, `INSTALLATION_ID`. The receiver asks
     GitHub for a token narrower than the app (security-gate, Actions only), valid for one hour; or
   * a fine-grained personal access token limited to `security-gate` with `Actions: Read and write` and nothing else, in a
     file named by `DISPATCH_TOKEN_FILE`. (It expires; put a reminder on the calendar.)
3. **An organization webhook** (Organization settings, Webhooks): payload URL `https://<host>/webhook`, content type
   `application/json`, a long random secret (saved in a file, `WEBHOOK_SECRET_FILE`), SSL verification on, and only the
   events **Pull requests**, **Pull request reviews** and **Pushes**. An organization webhook needs no new permission on
   the security-gate app and covers all repositories, including ones created later (those are still ignored until they
   are added to `gate/config.json`).
4. **Run it** under a service manager as an unprivileged user:

```
WEBHOOK_SECRET_FILE=/etc/gate/secret APP_ID=... APP_KEY_FILE=/etc/gate/key.pem INSTALLATION_ID=... \
GATE_CONFIG=/path/to/gate/config.json python3 receiver/webhook_receiver.py
```

5. Check `https://<host>/healthz` (counters, queue, last event, last dispatch, last failure) and GitHub's webhook
   "Recent deliveries" page. A `401` there means the secret differs.

`/healthz` shows only counters and `repo#number` names. If you expose it publicly, that is all anyone learns.

## Tests

`python3 receiver/test_receiver.py` (33 tests: signature, every event shape, coalescing, retry, a real RS256 JWT verified
with openssl, the narrowed token request, and the HTTP server end to end). Ten deliberate breakages of the guards were
each caught by the tests.
