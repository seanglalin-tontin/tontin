-- TontineManagementSystem Cloud schema
-- Run this entire script in Supabase SQL Editor as project owner.
-- Never put service_role keys or database passwords in the browser.

create extension if not exists pgcrypto;

create table if not exists public.tontine_workspaces (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  created_by uuid not null references auth.users(id) on delete restrict,
  created_at timestamptz not null default now()
);

create table if not exists public.tontine_workspace_members (
  workspace_id uuid not null references public.tontine_workspaces(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  role text not null check (role in ('owner','admin','treasurer','editor','member')),
  joined_at timestamptz not null default now(),
  primary key (workspace_id,user_id)
);

create table if not exists public.tontine_app_state (
  workspace_id uuid primary key references public.tontine_workspaces(id) on delete cascade,
  data jsonb not null default '{"appName":"TontineManagementSystem","groups":[]}'::jsonb,
  updated_by uuid references auth.users(id),
  updated_at timestamptz not null default now(),
  revision bigint not null default 1
);

create table if not exists public.tontine_workspace_invites (
  invite_code text primary key,
  workspace_id uuid not null references public.tontine_workspaces(id) on delete cascade,
  created_by uuid not null references auth.users(id) on delete cascade,
  expires_at timestamptz not null default (now() + interval '7 days'),
  used_at timestamptz,
  created_at timestamptz not null default now()
);

alter table public.tontine_workspaces enable row level security;
alter table public.tontine_workspace_members enable row level security;
alter table public.tontine_app_state enable row level security;
alter table public.tontine_workspace_invites enable row level security;

drop policy if exists "workspace members can view workspace" on public.tontine_workspaces;
create policy "workspace members can view workspace" on public.tontine_workspaces
for select to authenticated using (exists (
  select 1 from public.tontine_workspace_members m
  where m.workspace_id=id and m.user_id=auth.uid()
));

drop policy if exists "users can view own membership" on public.tontine_workspace_members;
create policy "users can view own membership" on public.tontine_workspace_members
for select to authenticated using (user_id=auth.uid());

drop policy if exists "members can read shared app state" on public.tontine_app_state;
create policy "members can read shared app state" on public.tontine_app_state
for select to authenticated using (exists (
  select 1 from public.tontine_workspace_members m
  where m.workspace_id=tontine_app_state.workspace_id and m.user_id=auth.uid()
));

drop policy if exists "authorized roles can insert app state" on public.tontine_app_state;
create policy "authorized roles can insert app state" on public.tontine_app_state
for insert to authenticated with check (exists (
  select 1 from public.tontine_workspace_members m
  where m.workspace_id=tontine_app_state.workspace_id and m.user_id=auth.uid()
  and m.role in ('owner','admin','treasurer','editor')
));

drop policy if exists "authorized roles can update app state" on public.tontine_app_state;
create policy "authorized roles can update app state" on public.tontine_app_state
for update to authenticated
using (exists (
  select 1 from public.tontine_workspace_members m
  where m.workspace_id=tontine_app_state.workspace_id and m.user_id=auth.uid()
  and m.role in ('owner','admin','treasurer','editor')
))
with check (exists (
  select 1 from public.tontine_workspace_members m
  where m.workspace_id=tontine_app_state.workspace_id and m.user_id=auth.uid()
  and m.role in ('owner','admin','treasurer','editor')
));

create or replace function public.tontine_my_workspace_id()
returns uuid language sql security definer set search_path=public stable
as $$
  select workspace_id from public.tontine_workspace_members
  where user_id=auth.uid() order by joined_at limit 1;
$$;

create or replace function public.tontine_create_workspace(workspace_name text)
returns uuid language plpgsql security definer set search_path=public
as $$
declare new_id uuid;
begin
  if auth.uid() is null then raise exception 'Authentication required'; end if;
  if exists(select 1 from public.tontine_workspace_members where user_id=auth.uid()) then
    raise exception 'This account already belongs to a workspace';
  end if;
  insert into public.tontine_workspaces(name,created_by)
  values(coalesce(nullif(trim(workspace_name),''),'Tontine Workspace'),auth.uid())
  returning id into new_id;
  insert into public.tontine_workspace_members(workspace_id,user_id,role)
  values(new_id,auth.uid(),'owner');
  insert into public.tontine_app_state(workspace_id,data,updated_by)
  values(new_id,'{"appName":"TontineManagementSystem","groups":[]}'::jsonb,auth.uid());
  return new_id;
end;
$$;

create or replace function public.tontine_create_invite()
returns text language plpgsql security definer set search_path=public
as $$
declare wid uuid; code text;
begin
  select workspace_id into wid from public.tontine_workspace_members
  where user_id=auth.uid() and role in ('owner','admin') order by joined_at limit 1;
  if wid is null then raise exception 'Only workspace owners/admins can create invites'; end if;
  code := upper(substr(encode(gen_random_bytes(8),'hex'),1,12));
  insert into public.tontine_workspace_invites(invite_code,workspace_id,created_by)
  values(code,wid,auth.uid());
  return code;
end;
$$;

create or replace function public.tontine_join_workspace(invite_code text)
returns uuid language plpgsql security definer set search_path=public
as $$
declare inv public.tontine_workspace_invites%rowtype;
begin
  if auth.uid() is null then raise exception 'Authentication required'; end if;
  if exists(select 1 from public.tontine_workspace_members where user_id=auth.uid()) then
    raise exception 'This account already belongs to a workspace';
  end if;
  select * into inv from public.tontine_workspace_invites i
  where i.invite_code=upper(trim(tontine_join_workspace.invite_code))
  and i.used_at is null and i.expires_at>now() limit 1;
  if inv.workspace_id is null then raise exception 'Invite code is invalid, expired, or already used'; end if;
  insert into public.tontine_workspace_members(workspace_id,user_id,role)
  values(inv.workspace_id,auth.uid(),'member');
  update public.tontine_workspace_invites set used_at=now() where invite_code=inv.invite_code;
  return inv.workspace_id;
end;
$$;

grant execute on function public.tontine_my_workspace_id() to authenticated;
grant execute on function public.tontine_create_workspace(text) to authenticated;
grant execute on function public.tontine_create_invite() to authenticated;
grant execute on function public.tontine_join_workspace(text) to authenticated;
grant select on public.tontine_workspaces, public.tontine_workspace_members, public.tontine_app_state to authenticated;
grant insert, update on public.tontine_app_state to authenticated;

-- Invite codes are single-use and expire after 7 days.
-- Members have read-only access. Owner/admin/treasurer/editor can edit shared data.
