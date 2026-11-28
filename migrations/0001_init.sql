CREATE TABLE users (
    id            BIGSERIAL PRIMARY KEY,
    email         TEXT NOT NULL UNIQUE,
    display_name  TEXT NOT NULL,
    role          TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('admin', 'user')),
    password_hash TEXT,
    active        BOOLEAN NOT NULL DEFAULT TRUE,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE gym_accounts (
    user_id        BIGINT PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    gym_username   TEXT NOT NULL,
    password_enc   BYTEA NOT NULL,
    status         TEXT NOT NULL DEFAULT 'ok' CHECK (status IN ('ok', 'needs_attention')),
    status_message TEXT,
    last_login_at  TIMESTAMPTZ
);

CREATE TABLE rules (
    id                 BIGSERIAL PRIMARY KEY,
    user_id            BIGINT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    business_unit      BIGINT NOT NULL,
    weekday            SMALLINT NOT NULL CHECK (weekday BETWEEN 1 AND 7), -- ISO, Monday = 1
    start_time         TIME NOT NULL,                                     -- local time, Europe/Stockholm
    name_match         TEXT NOT NULL,
    allow_waiting_list BOOLEAN NOT NULL DEFAULT FALSE,
    enabled            BOOLEAN NOT NULL DEFAULT TRUE
);

CREATE TABLE picks (
    id                 BIGSERIAL PRIMARY KEY,
    user_id            BIGINT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    business_unit      BIGINT NOT NULL,
    gym_class_id       BIGINT NOT NULL,
    class_name         TEXT NOT NULL,
    class_start        TIMESTAMPTZ NOT NULL,
    allow_waiting_list BOOLEAN NOT NULL DEFAULT FALSE,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (user_id, gym_class_id)
);

CREATE TABLE bookings (
    id            BIGSERIAL PRIMARY KEY,
    user_id       BIGINT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    gym_class_id  BIGINT NOT NULL,
    business_unit BIGINT NOT NULL,
    class_name    TEXT NOT NULL,
    class_start   TIMESTAMPTZ NOT NULL,
    source        TEXT NOT NULL CHECK (source IN ('rule', 'pick')),
    status        TEXT NOT NULL CHECK (status IN ('attempting', 'booked', 'already_booked', 'full', 'failed')),
    message       TEXT,
    attempted_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (user_id, gym_class_id)
);
