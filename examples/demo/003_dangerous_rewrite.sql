ALTER TABLE public.orders
    ALTER COLUMN total_cents TYPE bigint;

DELETE FROM public.orders;
