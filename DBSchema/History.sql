--This SQL script creates the "history" table: an activity log of everything that happens on a GoThru account.
--It only records WHAT happened (the action type), WHICH site it was about and WHICH fields changed, never the saved values or passwords themselves.
CREATE TABLE IF NOT EXISTS history (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    account_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    action TEXT NOT NULL,              --e.g. login, login_failed, credential_saved, credential_updated, credential_deleted
    site TEXT NOT NULL DEFAULT '',     --the saved login it was about, empty for account events like login
    details TEXT NOT NULL DEFAULT '',  --extra info that is safe to show, e.g. which fields an edit changed
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

--Speeds up "show this user's newest activity first".
CREATE INDEX IF NOT EXISTS history_account_time_idx ON history (account_id, created_at DESC);
