-- forbid: ban-add-enum-value chain-conflict
CREATE TYPE public.order_status_safe AS ENUM ('pending', 'paid', 'shipped');
