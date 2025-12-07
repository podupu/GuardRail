-- Enable RLS on policies table
ALTER TABLE public.policies ENABLE ROW LEVEL SECURITY;

-- Drop existing policies to avoid conflicts and ensure clean state
DROP POLICY IF EXISTS "users_view_own_policies" ON public.policies;
DROP POLICY IF EXISTS "users_insert_own_policies" ON public.policies;
DROP POLICY IF EXISTS "users_update_own_policies" ON public.policies;
DROP POLICY IF EXISTS "Users can view their own policies" ON public.policies;
DROP POLICY IF EXISTS "Users can insert their own policies" ON public.policies;
DROP POLICY IF EXISTS "Users can update their own policies" ON public.policies;

-- Allow users to view their own policies
CREATE POLICY "users_view_own_policies" ON public.policies
  FOR SELECT
  USING (auth.uid() = org_id);

-- Allow users to insert their own policies
CREATE POLICY "users_insert_own_policies" ON public.policies
  FOR INSERT
  WITH CHECK (auth.uid() = org_id);

-- Allow users to update their own policies
CREATE POLICY "users_update_own_policies" ON public.policies
  FOR UPDATE
  USING (auth.uid() = org_id);

-- Enable RLS on logs table
ALTER TABLE public.logs ENABLE ROW LEVEL SECURITY;

-- Drop existing policies for logs
DROP POLICY IF EXISTS "users_view_own_logs" ON public.logs;
DROP POLICY IF EXISTS "users_insert_own_logs" ON public.logs;
DROP POLICY IF EXISTS "Users can view their own logs" ON public.logs;
DROP POLICY IF EXISTS "Users can insert their own logs" ON public.logs;

-- Allow users to view their own logs
CREATE POLICY "users_view_own_logs" ON public.logs
  FOR SELECT
  USING (auth.uid() = org_id);

-- Allow users to insert their own logs
CREATE POLICY "users_insert_own_logs" ON public.logs
  FOR INSERT
  WITH CHECK (auth.uid() = org_id);
