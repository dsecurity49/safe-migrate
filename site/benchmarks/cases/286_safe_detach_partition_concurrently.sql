SET lock_timeout = '2s';
SET statement_timeout = '5min';
ALTER TABLE events DETACH PARTITION events_2025 CONCURRENTLY;
