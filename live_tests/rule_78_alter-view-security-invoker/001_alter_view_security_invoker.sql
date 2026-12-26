-- pg-min: 15
-- expect: alter-view-security-invoker
-- forbid: chain-conflict
ALTER VIEW sm_core.myview SET (security_invoker = true);
