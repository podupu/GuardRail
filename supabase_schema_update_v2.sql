-- Add columns for Demographic Data and Digital Identifiers
ALTER TABLE policies ADD COLUMN IF NOT EXISTS block_demographic BOOLEAN DEFAULT FALSE;
ALTER TABLE policies ADD COLUMN IF NOT EXISTS redact_demographic BOOLEAN DEFAULT FALSE;
ALTER TABLE policies ADD COLUMN IF NOT EXISTS block_digital_id BOOLEAN DEFAULT FALSE;
ALTER TABLE policies ADD COLUMN IF NOT EXISTS redact_digital_id BOOLEAN DEFAULT FALSE;
