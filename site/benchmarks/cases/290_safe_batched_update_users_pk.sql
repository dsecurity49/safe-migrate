SET statement_timeout = '30s';
UPDATE users SET tier = 2 WHERE id BETWEEN 1 AND 500;
