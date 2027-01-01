SET statement_timeout = '30s';
UPDATE orders SET note = 'reviewed' WHERE id BETWEEN 1 AND 1000;
