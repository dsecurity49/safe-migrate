-- expect: ban-add-enum-value
-- forbid: chain-conflict
CREATE TYPE public.order_status AS ENUM ('pending', 'paid');
ALTER TYPE public.order_status ADD VALUE 'shipped';
