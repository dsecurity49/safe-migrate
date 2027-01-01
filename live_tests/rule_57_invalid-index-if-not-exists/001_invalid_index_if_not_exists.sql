-- expect: invalid-index-if-not-exists
-- ON ONLY creates an INVALID parent index when partitions exist; IF NOT EXISTS silently skips it.
CREATE TABLE public.invalid_idx_parent (id integer) PARTITION BY LIST (id);
CREATE TABLE public.invalid_idx_part PARTITION OF public.invalid_idx_parent FOR VALUES IN (1);
CREATE INDEX idx_invalid_parent_id ON ONLY public.invalid_idx_parent (id);
CREATE INDEX IF NOT EXISTS idx_invalid_parent_id ON public.invalid_idx_parent (id);
