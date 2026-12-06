ALTER TABLE detection_rules ADD COLUMN threshold INTEGER CHECK(threshold BETWEEN 1 AND 100000);
