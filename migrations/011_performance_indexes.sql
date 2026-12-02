-- Performance indexes for session lookup, metrics pruning, instance activity,
-- and scoped job queries.

CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_metrics_ts ON metrics(ts);
CREATE INDEX IF NOT EXISTS idx_activity_target_id ON activity(target, id DESC);
CREATE INDEX IF NOT EXISTS idx_activity_owner_id ON activity(owner_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_jobs_status_owner_created ON jobs(status, owner_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_jobs_created_at ON jobs(created_at DESC);
