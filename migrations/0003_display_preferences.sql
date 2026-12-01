-- Per-user display preferences for the Classes page.
ALTER TABLE users
    ADD COLUMN list_from_days SMALLINT NOT NULL DEFAULT 7
    CHECK (list_from_days BETWEEN 0 AND 14);

CREATE TABLE hidden_names (
    id         BIGSERIAL PRIMARY KEY,
    user_id    BIGINT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    name       TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX hidden_names_user_name ON hidden_names (user_id, lower(name));
