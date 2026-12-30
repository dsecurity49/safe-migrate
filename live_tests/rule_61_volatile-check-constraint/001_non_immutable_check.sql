-- expect: volatile-check-constraint
-- forbid: chain-conflict
CREATE TABLE public.timed_events (
    id integer PRIMARY KEY,
    happened_at timestamptz CHECK (happened_at <= now())
);
