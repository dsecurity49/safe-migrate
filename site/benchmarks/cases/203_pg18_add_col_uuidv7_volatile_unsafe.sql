ALTER TABLE orders ADD COLUMN event_uuid uuid NOT NULL DEFAULT uuidv7();
