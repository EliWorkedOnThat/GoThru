--This SQL script creates the "accounts" table in the PostgreSQL database for the GoThru Authentication API. The table stores user account information, including a unique identifier, username, email, password hash, and the timestamp of when the account was created.
CREATE TABLE IF NOT EXISTS accounts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    username TEXT NOT NULL UNIQUE,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);