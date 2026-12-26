-- Opt-in rule: ban-alter-extension
CREATE EXTENSION IF NOT EXISTS citext;
ALTER EXTENSION citext UPDATE;
