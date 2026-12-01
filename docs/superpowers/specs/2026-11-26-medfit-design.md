# Medfit auto-booker: design

Date: 2026-11-26

## Goal

A Rust service that books Medfit gym classes automatically at the moment booking opens. It has a web page that lists classes, lets users define recurring rules and one-off picks, and shows booking results. Several family members use it, each with their own gym account. It runs in the homelab Kubernetes cluster and is reachable from the internet through the existing cloudflared tunnel.

## Non-goals

- Payments, cancelling bookings, or any gym feature other than booking group classes.
- Self-signup. Accounts are invite-only.

## Findings about the gym site

The site `medfit.goactivebooking.com` is a React single-page app over the BRP Systems JSON API at `https://medfit.brpsystems.com/brponline`. No browser automation is needed.

- Every request needs the header `X-REQUEST-SOURCE: mobilityweb`. Without it the API returns 403.
- `POST /api/ver3/auth/login` with `{"username","password"}` returns a bearer token (JWT). The token's `sub` is the customer id and it lives 7 days.
- `GET /api/ver3/apps/126/groupactivities?businessUnit=26&webCategory=3&groupActivitiesFor=web&period.start=<ISO>&period.end=<ISO>` lists classes. It works without authentication.
- `GET /api/ver3/customers/{id}/bookings/groupactivities?startTimePoint=<ISO>` lists the customer's bookings (needs a token).
- `POST /api/ver3/customers/{id}/bookings/groupactivities` with `{"groupActivity":<class id>,"allowWaitingList":false}` books a class (needs a token).

Fields per class: `id`, `name`, `duration.start/end`, `instructors[].name`, `cancelled`, `slots.leftToBook`, `slots.hasWaitingList`, `bookableEarliest`, `bookableLatest`.

Booking opens at 05:00 UTC, either 7 or 14 days ahead depending on the class. The scheduler reads `bookableEarliest` from each class and doesn't hard-code the offset.

Captured responses to the booking POST:

| Case | Response |
|---|---|
| Booked | 2xx with a booking object |
| Class full | HTTP 403 `{"errorCode":"NO_FREE_SLOTS_AVAILABLE"}` |
| Not open yet | HTTP 403 `{"errorCode":"TOO_EARLY_TO_BOOK","earliestTimepoint":"<ISO time>"}` |
| Already booked | HTTP 403 `{"errorCode":"NO_FREE_SLOTS_AVAILABLE"}`, identical to "full" |
| Wrong login | HTTP 401 |

Because "full" and "already booked" look the same, the scheduler checks the customer's bookings to tell them apart.

The class list refuses a `period` of 14 days or more (HTTP 403, `TIMERANGE_MUST_BE_SHORTER_THAN`). The client fetches longer ranges in 7-day chunks.

The gym has more than one location. Medfit Flemingsberg is business unit 26 and Medfit Farsta is 165. The class list is requested per business unit, and `my bookings` covers all of them.

## Architecture

One binary, `medfit`, one Deployment with one replica.

- **Web (axum):** server-rendered pages (askama templates) with plain HTML forms and redirects. No JavaScript, so no build step and a strict Content-Security-Policy.
- **Scheduler (tokio tasks in the same process):** sync loop plus one timer per planned booking.
- **Gym client:** isolated module wrapping the BRP API. Interface: `login`, `list_classes`, `list_my_bookings`, `book`. Depends only on `reqwest`. Tested against recorded JSON fixtures.
- **Storage:** Postgres on rp5 (`192.168.1.124:5432`), database `medfit`, dedicated user, migrations with `sqlx`.
- **Single-instance guard:** the scheduler takes a Postgres advisory lock at start. A second instance idles instead of double-booking. The unique key on `bookings` is a second backstop.

## Data model

| Table | Columns |
|---|---|
| `users` | id, email (unique), display_name, role (`admin`/`user`), password_hash (Argon2id, empty until the invite is accepted), active |
| `invites` | id, user_id, token_hash, expires_at, used_at |
| `gym_accounts` | user_id (unique), gym_username, password_enc (AES-256-GCM, random nonce per row), status (`ok`/`needs_attention`), last_login_at |
| `rules` | id, user_id, business_unit, weekday, start_time (local time), name_match, allow_waiting_list, enabled |
| `picks` | id, user_id, business_unit, gym_class_id, class_name, class_start, allow_waiting_list, created_at |
| `bookings` | id, user_id, gym_class_id, business_unit, class_name, class_start, source (`rule`/`pick`), status (`attempting`/`booked`/`already_booked`/`full`/`failed`), message, attempted_at; unique `(user_id, gym_class_id)` |
| `sessions` | token_hash, user_id, csrf_secret, expires_at |

Class data is not stored. It is fetched from the public list and cached in memory for about one minute.

Every query is scoped by the signed-in `user_id`.

## Scheduling

1. **Sync loop, every 5 minutes.** Fetch classes for the next 15 days, once per business unit that any user's rules or picks mention. For each active user with a working gym account, select classes matching a rule (weekday, local start time in `Europe/Stockholm`, name contains `name_match`) or a pick. Skip classes that are cancelled, already in `bookings`, or already booked at the gym (checked with `list_my_bookings`).
2. **Timer per match.** Schedule a tokio timer at `bookableEarliest`. Re-planning on each sync is idempotent: timers are keyed by `(user_id, gym_class_id)`.
3. **Pre-warm.** 60 seconds before a window opens, make sure the user has a token with more than 10 minutes left, and log in again if not.
4. **Fire.** POST the booking at the open instant. If the API says the class isn't open yet, retry every 200 ms for up to 10 seconds. The rule's or pick's waiting-list flag is sent with the request (default off), so the gym decides whether a full class takes a waiting-list place. If the answer is `NO_FREE_SLOTS_AVAILABLE`, the customer's bookings are checked to record `already_booked` or `full`. Any other error is recorded as failed.
5. **Record.** Insert into `bookings` before the POST (status `attempting`) and update after, so a crash never causes a duplicate attempt. A Postgres advisory lock lets only one scheduler run at a time.
6. **Restart recovery.** The next sync rebuilds timers. A class that is already open when it is planned (for example a rule created today, or after a restart) is booked immediately, as long as it has not started and has no row in `bookings`. At startup, rows still in `attempting` are set to `failed` ("interrupted by restart"), because their result is unknown. They are not retried automatically.
7. **Failed login.** Mark the gym account `needs_attention` and stop trying that user until they re-enter the password.

## Web interface

Plain HTML forms; every action is a form post followed by a redirect. Mobile-first layout, light and dark.

| Route | Purpose |
|---|---|
| `/login`, `/logout` | Email and password sign-in. Five failures per email or per client address block further attempts for 15 minutes. |
| `/invite/<token>` | One-time link (valid 7 days). The invited person sets a password and is signed in. |
| `/` Classes | Classes per location from N days ahead (default 7, each user can set 0-14 in Settings) up to 14 days ahead, counted in whole Stockholm days and grouped by day, with spots left, when booking opens and a status badge (by rule, picked, booked, full, failed, cancelled). "Book automatically" creates a pick, with an optional waiting-list box. A pick can be removed until the scheduler has attempted it. |
| `/rules` | Add, pause, resume and delete recurring rules (location, weekday, local start time, class-name text, waiting list). At most 50 per user. |
| `/history` | The user's last 100 booking attempts with status and message. |
| `/settings` | Class list: the first day shown, and a list of words to hide (a class whose name contains one is left out; picked, rule-matched and attempted classes are never hidden; a "Hide" button on each class adds its name; hidden classes can be shown again with `?show=hidden`). Change the app password (signs out other sessions). Save the gym login: the app tries it once against the gym and refuses to save a login the gym rejects, so typos cannot flag the account. |
| `/healthz` | Probe endpoint (checks the database). |

Name and start time of a pick come from the gym's class list on the server, never from the form. The Classes page does not ask the gym for the user's bookings on each view, so a class booked by hand on the gym's site does not show as booked here (the scheduler still skips it).

Users are invited from the command line: `medfit invite <email> <name>` prints a link. An admin page in the web interface is not built yet; the `admin` role exists but gives no extra rights in the web interface.

Locations are fixed in code: 26 Flemingsberg and 165 Farsta.

## Security

- **Two layers in front of the app:** Cloudflare Access (email allow-list, includes every family member) and the app's own login.
- The app verifies the `Cf-Access-Jwt-Assertion` header on every request except `/healthz`: RS256 signature against the team's published keys (`https://<team>.cloudflareaccess.com/cdn-cgi/access/certs`, cached for an hour, refetched for an unknown key id at most every 30 seconds), issuer `https://<team>.cloudflareaccess.com`, the application's audience tag, and expiry (5 seconds of clock tolerance). Other algorithms (including `none` and HMAC) and tokens without an email (service tokens) are refused. A request without a valid token gets 403; if the keys cannot be fetched it gets 503, so the site stays closed.
- The Access email must be the signed-in account's email: signing in, using a session and redeeming an invite all check it. A session cookie is therefore useless to someone with a different Access identity.
- Access checking is configured with `MEDFIT_ACCESS_TEAM_DOMAIN` and `MEDFIT_ACCESS_AUD`. Setting only one stops the app from starting. Setting neither turns the check off with a warning, for local testing only.
- The tunnel sends `medfit.stuvsta.win` straight to the Kubernetes Service (no Ingress), like the camera and UniFi hostnames, so the client-address header from Cloudflare reaches the login rate limiter.
- App passwords are hashed with Argon2id (minimum 12 characters). Unknown emails are checked against a dummy hash so they take as long as wrong passwords.
- Sessions are random 256-bit tokens; only their SHA-256 hash is stored. They last 14 days. Cookies are `HttpOnly`, `SameSite=Strict` and `Secure` (switchable off only for plain-HTTP testing). Deactivating a user ends their sessions; changing the password signs out all other sessions.
- Every form post carries a per-session CSRF token. Every query that touches user data filters on the signed-in user's id.
- Pages are sent with `Content-Security-Policy: default-src 'none'; style-src 'self'; form-action 'self'`, `X-Frame-Options: DENY`, `nosniff`, and `Cache-Control: no-store`. Templates escape all output.
- The login rate limit is kept in memory, so it resets when the pod restarts.
- Gym passwords are encrypted with a 32-byte key from the environment (SOPS secret). The key is not in the database.
- Gym passwords, tokens and app passwords are never logged. Logs identify users by id only.
- A dedicated Postgres user with access to the `medfit` database only. Its password is not shared with any other service.
- The gym API receives only the minimum: login once per token lifetime, plus the list and booking calls.

## Error handling

- All outbound HTTP has timeouts (10 s default). Retries are bounded as described above.
- Gym API errors are classified into: not open yet, full, already booked, auth failed, other. Unknown responses are stored verbatim (truncated, without secrets) for diagnosis.
- Database outage: the scheduler skips the sync cycle and logs. It does not fire bookings it cannot record.

## Testing

- **Unit:** rule matching (including DST changes in `Europe/Stockholm`), window calculation, encryption round trip, Access JWT validation.
- **Gym client:** `wiremock` serving fixtures captured from the real API.
- **Scheduler:** driven by a fake clock to verify firing time, retry behaviour and the no-duplicate guarantee.
- **Database:** `sqlx` tests against a throwaway Postgres.
- **Manual:** one real run with a rule for a class the owner wants.

## Deployment

- **Image:** multi-stage Dockerfile, multi-arch (amd64 and arm64), distroless or slim runtime, non-root. Pushed to `ghcr.io/ybergeek/medfit:<version>`.
- **Flux:** new `apps/medfit/` in the homelab repo, following the `homeich` layout: namespace, Deployment (1 replica, `Recreate` strategy), Service, Ingress (`medfit.stuvsta.win`), GHCR pull secret, and a SOPS secret with `DATABASE_URL`, `ENCRYPTION_KEY`, `CF_ACCESS_TEAM_DOMAIN`, `CF_ACCESS_AUD`.
- **Tunnel:** add `medfit.stuvsta.win` to `apps/cloudflared/configmap.yaml` (pointing at ingress-nginx like the other hosts) and create the DNS route with `cloudflared tunnel route dns`.
- **Cloudflare Access:** an application for `medfit.stuvsta.win` with an allow policy listing the family's emails.
- **Postgres:** create database `medfit` and user `medfit` on rp5, and allow the cluster's source address in `pg_hba.conf`.
- **Probes:** `/healthz` for liveness and readiness. The scheduler publishes simple Prometheus metrics (attempts, successes, failures) for the existing observability stack.
- **Timezone and clock:** the container uses UTC internally. The cluster nodes must have working NTP, since the timing matters to the second.

## Build order

1. Gym client with fixtures.
2. Database schema and rule matching.
3. Scheduler with fake-clock tests.
4. Web interface and auth.
5. Dockerfile and Flux manifests.
6. Live test with one real class.
