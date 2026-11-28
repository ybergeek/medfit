# Medfit auto-booker: design

Date: 2026-11-26

## Goal

A Rust service that books Medfit gym classes automatically at the moment booking opens. It has a web page that lists classes, lets users define recurring rules and one-off picks, and shows booking results. Several family members use it, each with their own gym account. It runs in the homelab Kubernetes cluster and is reachable from the internet through the existing cloudflared tunnel.

## Non-goals

- Payments, cancelling bookings, or any gym feature other than booking group classes.
- Self-signup. Accounts are invite-only.
- Multiple gym locations. Business unit 26 (Medfit Flemingsberg) is the only one supported at first, kept in config.

## Findings about the gym site

The site `medfit.goactivebooking.com` is a React single-page app over the BRP Systems JSON API at `https://medfit.brpsystems.com/brponline`. No browser automation is needed.

- Every request needs the header `X-REQUEST-SOURCE: mobilityweb`. Without it the API returns 403.
- `POST /api/ver3/auth/login` with `{"username","password"}` returns a bearer token (JWT). The token's `sub` is the customer id and it lives 7 days.
- `GET /api/ver3/apps/126/groupactivities?businessUnit=26&webCategory=3&groupActivitiesFor=web&period.start=<ISO>&period.end=<ISO>` lists classes. It works without authentication.
- `GET /api/ver3/customers/{id}/bookings/groupactivities?startTimePoint=<ISO>` lists the customer's bookings (needs a token).
- `POST /api/ver3/customers/{id}/bookings/groupactivities` with `{"groupActivity":<class id>,"allowWaitingList":false}` books a class (needs a token).

Fields per class: `id`, `name`, `duration.start/end`, `instructors[].name`, `cancelled`, `slots.leftToBook`, `slots.hasWaitingList`, `bookableEarliest`, `bookableLatest`.

Booking opens at 05:00 UTC, either 7 or 14 days ahead depending on the class. The scheduler reads `bookableEarliest` from each class and doesn't hard-code the offset.

The responses to the booking POST (success, full, not yet open) have not been captured. The client logs them on the first live run, and error classification is adjusted from that.

## Architecture

One binary, `medfit`, one Deployment with one replica.

- **Web (axum):** server-rendered pages (askama templates, htmx for small updates, no JS build step).
- **Scheduler (tokio tasks in the same process):** sync loop plus one timer per planned booking.
- **Gym client:** isolated module wrapping the BRP API. Interface: `login`, `list_classes`, `list_my_bookings`, `book`. Depends only on `reqwest`. Tested against recorded JSON fixtures.
- **Storage:** Postgres on rp5 (`192.168.1.124:5432`), database `medfit`, dedicated user, migrations with `sqlx`.
- **Single-instance guard:** the scheduler takes a Postgres advisory lock at start. A second instance idles instead of double-booking. The unique key on `bookings` is a second backstop.

## Data model

| Table | Columns |
|---|---|
| `users` | id, email (unique), display_name, role (`admin`/`user`), password_hash (Argon2id), active |
| `invites` | id, user_id, token_hash, expires_at, used_at |
| `gym_accounts` | user_id (unique), gym_username, password_enc (AES-256-GCM, random nonce per row), status (`ok`/`needs_attention`), last_login_at |
| `rules` | id, user_id, weekday, start_time (local time), name_match, allow_waiting_list, enabled |
| `picks` | id, user_id, gym_class_id, class_name, class_start, allow_waiting_list, created_at |
| `bookings` | id, user_id, gym_class_id, source (`rule`/`pick`), status, message, attempted_at; unique `(user_id, gym_class_id)` |
| `sessions` | token_hash, user_id, csrf_secret, expires_at |

Class data is not stored. It is fetched from the public list and cached in memory for about one minute.

Every query is scoped by the signed-in `user_id`.

## Scheduling

1. **Sync loop, every 5 minutes.** Fetch classes for the next 15 days. For each active user with a working gym account, select classes matching a rule (weekday, local start time in `Europe/Stockholm`, name contains `name_match`) or a pick. Skip classes that are cancelled, already in `bookings`, or already booked at the gym (checked with `list_my_bookings`).
2. **Timer per match.** Schedule a tokio timer at `bookableEarliest`. Re-planning on each sync is idempotent: timers are keyed by `(user_id, gym_class_id)`.
3. **Pre-warm.** 60 seconds before a window opens, make sure the user has a token with more than 10 minutes left, and log in again if not.
4. **Fire.** POST the booking at the open instant. If the API says the class isn't open yet, retry every 200 ms for up to 10 seconds. If the class is full, book the waiting list only when the rule or pick allows it (default off). Any other error is recorded as failed.
5. **Record.** Insert into `bookings` before the POST (status `attempting`) and update after, so a crash never causes a duplicate attempt.
6. **Restart recovery.** The next sync rebuilds timers. A class whose window opened less than 10 minutes ago is still attempted.
7. **Failed login.** Mark the gym account `needs_attention` and stop trying that user until they re-enter the password.

## Web interface

- **Classes:** day-by-day list of upcoming classes with instructor, spots left, booking-opens time, and a "book automatically" button (creates a pick). Booked and attempted classes show their status.
- **Rules:** list and add/remove recurring rules.
- **History:** the user's booking attempts and results.
- **Settings:** change app password, update gym login.
- **Admin (admin role only):** create user (generates an invite link), deactivate user.

## Security

- **Two layers in front of the app:** Cloudflare Access (email allow-list, includes every family member) and the app's own login.
- The app verifies the `Cf-Access-Jwt-Assertion` header (signature against the team's JWKS, audience tag, expiry) on every request except `/healthz`. The Access email must match the signed-in app user.
- App passwords are hashed with Argon2id. Sessions use random tokens stored hashed. Cookies are `Secure`, `HttpOnly`, `SameSite=Strict`. State-changing requests carry a CSRF token. Login and invite endpoints are rate-limited.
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
