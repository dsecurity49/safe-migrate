-- expect: ban-drop-extension
CREATE EXTENSION IF NOT EXISTS citext;
DROP EXTENSION citext;
