-- Ensure policies table exists with all required columns
CREATE TABLE IF NOT EXISTS public.policies (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  created_at TIMESTAMPTZ DEFAULT NOW()
);

-- Add columns if they don't exist
ALTER TABLE public.policies 
  ADD COLUMN IF NOT EXISTS org_id UUID,
  ADD COLUMN IF NOT EXISTS name TEXT DEFAULT 'Default Policy',
  ADD COLUMN IF NOT EXISTS block_emails BOOLEAN DEFAULT false,
  ADD COLUMN IF NOT EXISTS block_credit_cards BOOLEAN DEFAULT true,
  ADD COLUMN IF NOT EXISTS block_api_keys BOOLEAN DEFAULT true,
  ADD COLUMN IF NOT EXISTS block_pii BOOLEAN DEFAULT false,
  ADD COLUMN IF NOT EXISTS block_secrets BOOLEAN DEFAULT true,
  ADD COLUMN IF NOT EXISTS block_confidential BOOLEAN DEFAULT false,
  ADD COLUMN IF NOT EXISTS block_source_code BOOLEAN DEFAULT false,
  ADD COLUMN IF NOT EXISTS redact_emails BOOLEAN DEFAULT true,
  ADD COLUMN IF NOT EXISTS redact_credit_cards BOOLEAN DEFAULT true,
  ADD COLUMN IF NOT EXISTS redact_pii BOOLEAN DEFAULT true,
  ADD COLUMN IF NOT EXISTS redact_secrets BOOLEAN DEFAULT true,
  ADD COLUMN IF NOT EXISTS redact_confidential BOOLEAN DEFAULT true,
  ADD COLUMN IF NOT EXISTS block_demographic BOOLEAN DEFAULT false,
  ADD COLUMN IF NOT EXISTS redact_demographic BOOLEAN DEFAULT true,
  ADD COLUMN IF NOT EXISTS block_digital_id BOOLEAN DEFAULT false,
  ADD COLUMN IF NOT EXISTS redact_digital_id BOOLEAN DEFAULT true,
  ADD COLUMN IF NOT EXISTS enabled BOOLEAN DEFAULT true,
  ADD COLUMN IF NOT EXISTS created_by UUID REFERENCES auth.users(id),
  ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ DEFAULT NOW();

-- Ensure logs table exists
CREATE TABLE IF NOT EXISTS public.logs (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  created_at TIMESTAMPTZ DEFAULT NOW()
);

-- Add columns to logs if they don't exist
ALTER TABLE public.logs
  ADD COLUMN IF NOT EXISTS org_id UUID,
  ADD COLUMN IF NOT EXISTS user_id UUID REFERENCES auth.users(id),
  ADD COLUMN IF NOT EXISTS url TEXT,
  ADD COLUMN IF NOT EXISTS violation_type TEXT,
  ADD COLUMN IF NOT EXISTS action_taken TEXT,
  ADD COLUMN IF NOT EXISTS severity TEXT DEFAULT 'medium';

-- Enable RLS
ALTER TABLE public.policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.logs ENABLE ROW LEVEL SECURITY;

-- Drop existing policies to avoid conflicts
DROP POLICY IF EXISTS "users_view_own_policies" ON public.policies;
DROP POLICY IF EXISTS "users_insert_own_policies" ON public.policies;
DROP POLICY IF EXISTS "users_update_own_policies" ON public.policies;

-- Create RLS policies
CREATE POLICY "users_view_own_policies" ON public.policies
  FOR SELECT
  USING (auth.uid() = org_id);

CREATE POLICY "users_insert_own_policies" ON public.policies
  FOR INSERT
  WITH CHECK (auth.uid() = org_id);

CREATE POLICY "users_update_own_policies" ON public.policies
  FOR UPDATE
  USING (auth.uid() = org_id);

-- Drop existing log policies
DROP POLICY IF EXISTS "users_view_own_logs" ON public.logs;
DROP POLICY IF EXISTS "users_insert_own_logs" ON public.logs;

-- Create RLS policies for logs
CREATE POLICY "users_view_own_logs" ON public.logs
  FOR SELECT
  USING (auth.uid() = org_id);

CREATE POLICY "users_insert_own_logs" ON public.logs
  FOR INSERT
  WITH CHECK (auth.uid() = org_id);
