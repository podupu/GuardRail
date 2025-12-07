-- 1. Create organizations table if it doesn't exist
CREATE TABLE IF NOT EXISTS public.organizations (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name TEXT NOT NULL,
  created_at TIMESTAMPTZ DEFAULT NOW(),
  updated_at TIMESTAMPTZ DEFAULT NOW(),
  settings JSONB DEFAULT '{}'::jsonb,
  plan TEXT DEFAULT 'free',
  max_users INT DEFAULT 5
);

-- 2. Enable RLS
ALTER TABLE public.organizations ENABLE ROW LEVEL SECURITY;

-- 3. Add policies for organizations
DROP POLICY IF EXISTS "Users can view their organization" ON public.organizations;
DROP POLICY IF EXISTS "Users can update their organization" ON public.organizations;

CREATE POLICY "Users can view their organization" ON public.organizations
  FOR SELECT
  USING (auth.uid() = id);

CREATE POLICY "Users can update their organization" ON public.organizations
  FOR UPDATE
  USING (auth.uid() = id);

-- 4. Backfill missing organizations for existing users
-- This is the CRITICAL fix for the "Key is not present in table organizations" error
INSERT INTO public.organizations (id, name, invite_code)
SELECT id, 'My Organization', encode(gen_random_bytes(8), 'hex')
FROM auth.users
WHERE id NOT IN (SELECT id FROM public.organizations)
ON CONFLICT (id) DO NOTHING;

-- 5. Create user_profiles table if it doesn't exist
CREATE TABLE IF NOT EXISTS public.user_profiles (
  id UUID PRIMARY KEY REFERENCES auth.users(id) ON DELETE CASCADE,
  org_id UUID REFERENCES public.organizations(id) ON DELETE CASCADE,
  full_name TEXT,
  avatar_url TEXT,
  role TEXT DEFAULT 'member',
  created_at TIMESTAMPTZ DEFAULT NOW(),
  updated_at TIMESTAMPTZ DEFAULT NOW()
);

-- 6. Enable RLS for user_profiles
ALTER TABLE public.user_profiles ENABLE ROW LEVEL SECURITY;

-- 7. Add policies for user_profiles
DROP POLICY IF EXISTS "Users can view their own profile" ON public.user_profiles;
DROP POLICY IF EXISTS "Users can update their own profile" ON public.user_profiles;

CREATE POLICY "Users can view their own profile" ON public.user_profiles
  FOR SELECT
  USING (auth.uid() = id);

CREATE POLICY "Users can update their own profile" ON public.user_profiles
  FOR UPDATE
  USING (auth.uid() = id);

-- 8. Backfill missing user_profiles
INSERT INTO public.user_profiles (id, org_id, full_name, role)
SELECT id, id, email, 'owner'
FROM auth.users
WHERE id NOT IN (SELECT id FROM public.user_profiles)
ON CONFLICT (id) DO NOTHING;

-- 9. Ensure the trigger exists for FUTURE users
CREATE OR REPLACE FUNCTION public.handle_new_user()
RETURNS TRIGGER AS $$
BEGIN
  -- Create organization
  INSERT INTO public.organizations (id, name, invite_code)
  VALUES (
    NEW.id, 
    COALESCE(NEW.raw_user_meta_data->>'organization_name', 'My Organization'),
    encode(gen_random_bytes(8), 'hex')
  );
  
  -- Create user profile
  INSERT INTO public.user_profiles (id, org_id, full_name, role)
  VALUES (
    NEW.id, 
    NEW.id, 
    COALESCE(NEW.raw_user_meta_data->>'full_name', NEW.email),
    'owner'
  );
  
  RETURN NEW;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

DROP TRIGGER IF EXISTS on_auth_user_created ON auth.users;
CREATE TRIGGER on_auth_user_created
  AFTER INSERT ON auth.users
  FOR EACH ROW EXECUTE FUNCTION public.handle_new_user();
