INSERT INTO feature_flags (key, enabled, rollout_pct) VALUES ('new_checkout', true, 10) ON CONFLICT (key) DO NOTHING;
