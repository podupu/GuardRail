-- 1. Create Organizations table (Required for foreign keys)
create table if not exists public.organizations (
  id uuid default gen_random_uuid() primary key,
  name text not null,
  invite_code text not null default 'DEMO-CODE',
  created_at timestamp with time zone default timezone('utc'::text, now()) not null
);

-- Enable RLS on organizations
alter table public.organizations enable row level security;
create policy "Public read for demo org" on public.organizations for select using (true);

-- Insert the Demo Org (so the hardcoded ID works)
insert into public.organizations (id, name, invite_code)
values ('11111111-1111-1111-1111-111111111111', 'Demo Corp', 'DEMO-CODE')
on conflict (id) do nothing;

-- 2. Create Members table (Required for the "Users can view their own org logs" policy)
create table if not exists public.members (
  id uuid default gen_random_uuid() primary key,
  org_id uuid references public.organizations(id) not null,
  user_id uuid references auth.users(id) not null,
  role text default 'member',
  created_at timestamp with time zone default timezone('utc'::text, now()) not null
);

-- Enable RLS on members
alter table public.members enable row level security;

-- 3. Create Logs table
create table if not exists public.logs (
  id uuid default gen_random_uuid() primary key,
  created_at timestamp with time zone default timezone('utc'::text, now()) not null,
  org_id uuid references public.organizations(id) not null,
  url text not null,
  violation_type text not null, -- e.g., "Credit Card", "Email", "API Key"
  action_taken text not null,   -- e.g., "blocked", "redacted"
  metadata jsonb default '{}'::jsonb -- Store extra info like browser, platform, etc.
);

-- Enable RLS on logs
alter table public.logs enable row level security;

-- Policy: Allow anyone to insert logs (for the extension)
create policy "Allow anonymous inserts"
  on public.logs for insert
  with check (true);

-- Policy: Allow users to view logs for their organization
create policy "Users can view their own org logs"
  on public.logs for select
  using ( auth.uid() in (
    select user_id from public.members where org_id = logs.org_id
  ));

-- For the demo/MVP with hardcoded ID, we'll allow public read for now
create policy "Allow public read for demo"
  on public.logs for select
  using (true);
