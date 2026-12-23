SET lock_timeout = '5s';
SET statement_timeout = '15min';

CREATE INDEX orders_user_id_idx
    ON public.orders (user_id);
