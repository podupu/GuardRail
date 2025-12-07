-- Add redaction columns to the policies table
ALTER TABLE policies 
ADD COLUMN IF NOT EXISTS redact_emails BOOLEAN DEFAULT FALSE,
ADD COLUMN IF NOT EXISTS redact_credit_cards BOOLEAN DEFAULT FALSE,
ADD COLUMN IF NOT EXISTS redact_pii BOOLEAN DEFAULT FALSE,
ADD COLUMN IF NOT EXISTS redact_secrets BOOLEAN DEFAULT FALSE,
ADD COLUMN IF NOT EXISTS redact_confidential BOOLEAN DEFAULT FALSE;

-- Update the existing demo row
UPDATE policies 
SET 
  redact_emails = FALSE,
  redact_credit_cards = FALSE,
  redact_pii = FALSE,
  redact_secrets = FALSE,
  redact_confidential = FALSE
WHERE org_id = '11111111-1111-1111-1111-111111111111';
