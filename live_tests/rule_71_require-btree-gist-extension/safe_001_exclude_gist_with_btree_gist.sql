-- forbid: require-btree-gist-extension chain-conflict
CREATE EXTENSION btree_gist;
CREATE TABLE public.bookings_ok (
    id integer PRIMARY KEY,
    room_id integer,
    EXCLUDE USING gist (room_id WITH =)
);
