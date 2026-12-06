ALTER TABLE retention_settings ADD COLUMN keyboard_days INTEGER NOT NULL DEFAULT 30;

CREATE TABLE telemetry_v2 (
  id TEXT PRIMARY KEY, device_id TEXT NOT NULL REFERENCES endpoints(id) ON DELETE CASCADE,
  category TEXT NOT NULL CHECK(category IN ('system','processes','packages','security','keyboard_activity')),
  observed TEXT NOT NULL, received INTEGER NOT NULL, body TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'new'
);
INSERT INTO telemetry_v2 SELECT * FROM telemetry;
DROP VIEW system_metrics;
DROP VIEW process_resource_summaries;
DROP VIEW security_events;
DROP TABLE telemetry;
ALTER TABLE telemetry_v2 RENAME TO telemetry;
CREATE INDEX telemetry_device ON telemetry(device_id,category,observed DESC);
CREATE INDEX telemetry_category ON telemetry(category,observed DESC);
CREATE INDEX telemetry_retention ON telemetry(received);
CREATE VIEW system_metrics AS SELECT * FROM telemetry WHERE category='system';
CREATE VIEW process_resource_summaries AS SELECT * FROM telemetry WHERE category='processes';
CREATE VIEW security_events AS SELECT * FROM telemetry WHERE category='security';
CREATE VIEW keyboard_activity AS SELECT * FROM telemetry WHERE category='keyboard_activity';
