CREATE TABLE api_keys (
    id UUID PRIMARY KEY,
    public_key VARCHAR(512) NOT NULL,
    created_at TIMESTAMP NOT NULL
);
