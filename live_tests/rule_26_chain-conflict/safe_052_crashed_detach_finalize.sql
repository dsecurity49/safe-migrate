-- expect: chain-conflict
ALTER TABLE sm_core.pending_finalize_range_parent DETACH PARTITION sm_core.pending_finalize_range_child FINALIZE;