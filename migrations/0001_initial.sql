CREATE TABLE administrators (id TEXT PRIMARY KEY, email TEXT NOT NULL, last_seen INTEGER NOT NULL);
CREATE TABLE collection_policies (id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE, body TEXT NOT NULL);
INSERT INTO collection_policies VALUES ('default','Default','{"heartbeat":60,"system":60,"processes":300,"packages":86400,"enabled":["system"],"applications":[]}');
CREATE TABLE device_groups (id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE);
CREATE TABLE enrollment_codes (
  digest TEXT PRIMARY KEY, expires INTEGER NOT NULL, used_by TEXT, policy_id TEXT NOT NULL REFERENCES collection_policies(id)
);
CREATE TABLE endpoints (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, os TEXT NOT NULL, agent_version TEXT NOT NULL,
  last_seen INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0,
  policy_id TEXT NOT NULL REFERENCES collection_policies(id), group_id TEXT REFERENCES device_groups(id)
);
CREATE TABLE device_credentials (
  digest TEXT PRIMARY KEY, device_id TEXT NOT NULL UNIQUE REFERENCES endpoints(id) ON DELETE CASCADE
);
CREATE TABLE device_limits (
  device_id TEXT NOT NULL REFERENCES endpoints(id) ON DELETE CASCADE, minute INTEGER NOT NULL,
  requests INTEGER NOT NULL, PRIMARY KEY (device_id,minute)
);
CREATE TABLE telemetry (
  id TEXT PRIMARY KEY, device_id TEXT NOT NULL REFERENCES endpoints(id) ON DELETE CASCADE,
  category TEXT NOT NULL CHECK(category IN ('system','processes','packages','security')), observed TEXT NOT NULL,
  received INTEGER NOT NULL, body TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'new'
);
CREATE INDEX telemetry_device ON telemetry(device_id,category,observed DESC);
CREATE INDEX telemetry_category ON telemetry(category,observed DESC);
CREATE INDEX telemetry_retention ON telemetry(received);
CREATE VIEW system_metrics AS SELECT * FROM telemetry WHERE category='system';
CREATE VIEW process_resource_summaries AS SELECT * FROM telemetry WHERE category='processes';
CREATE VIEW security_events AS SELECT * FROM telemetry WHERE category='security';
CREATE TABLE detection_rules (id TEXT PRIMARY KEY, enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0,1)));
INSERT INTO detection_rules(id) VALUES ('authentication_failures'),('privilege_change'),('service_change'),
('security_updates'),('resource_pressure'),('integrity_change'),('input_permissions'),('health_failure'),('policy_change');
CREATE TABLE alerts (
  id TEXT PRIMARY KEY, device_id TEXT NOT NULL REFERENCES endpoints(id) ON DELETE CASCADE,
  event_id TEXT REFERENCES telemetry(id) ON DELETE CASCADE, rule_id TEXT NOT NULL REFERENCES detection_rules(id),
  severity TEXT NOT NULL, explanation TEXT NOT NULL, remediation TEXT NOT NULL, evidence TEXT NOT NULL,
  created INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'open'
);
CREATE INDEX alerts_device ON alerts(device_id);
CREATE INDEX alerts_created ON alerts(created DESC);
CREATE UNIQUE INDEX alerts_event_rule ON alerts(event_id,rule_id) WHERE event_id IS NOT NULL;
CREATE TABLE audit_logs (id TEXT PRIMARY KEY, actor TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL, created INTEGER NOT NULL);
CREATE INDEX audit_created ON audit_logs(created DESC);
CREATE TABLE retention_settings (id INTEGER PRIMARY KEY CHECK(id=1), telemetry_days INTEGER NOT NULL, audit_days INTEGER NOT NULL);
INSERT INTO retention_settings VALUES (1,30,90);
