-- Add new columns to the policies table to support ISO 27001 controls

ALTER TABLE policies 
ADD COLUMN IF NOT EXISTS block_pii BOOLEAN DEFAULT FALSE,
ADD COLUMN IF NOT EXISTS block_secrets BOOLEAN DEFAULT FALSE,
ADD COLUMN IF NOT EXISTS block_confidential BOOLEAN DEFAULT FALSE,
ADD COLUMN IF NOT EXISTS block_source_code BOOLEAN DEFAULT FALSE;

-- Update the existing demo row to have some defaults
UPDATE policies 
SET 
  block_pii = FALSE,
  block_secrets = TRUE,
  block_confidential = FALSE,
  block_source_code = FALSE
WHERE org_id = '11111111-1111-1111-1111-111111111111';
