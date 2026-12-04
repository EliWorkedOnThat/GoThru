--This SQL script creates the "credentials" table: the logins a user saves for other sites or apps.
--Each row belongs to one GoThru account and is deleted with it. The password is stored encrypted (AES-GCM), never as plain text.
CREATE TABLE IF NOT EXISTS credentials (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    site TEXT NOT NULL,
    username TEXT NOT NULL DEFAULT '',
    email TEXT NOT NULL DEFAULT '',
    password_encrypted BYTEA NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

--Speeds up "show me all of this user's saved logins".
CREATE INDEX IF NOT EXISTS credentials_account_id_idx ON credentials (account_id);
