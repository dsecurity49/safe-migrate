-- expect: require-btree-gist-extension
-- forbid: chain-conflict
CREATE TABLE public.bookings (
    id integer PRIMARY KEY,
    room_id integer,
    EXCLUDE USING gist (room_id WITH =)
);
