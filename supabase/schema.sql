-- GOAE Centro de Mando: autenticación por usuario/contraseña y mapas compartidos.
-- Ejecutar una sola vez en Supabase > SQL Editor.

create extension if not exists pgcrypto;

create table if not exists public.goae_profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  username text not null unique,
  status text not null default 'pending' check (status in ('pending','approved','rejected')),
  role text not null default 'member' check (role in ('member','admin')),
  created_at timestamptz not null default now()
);

create table if not exists public.goae_maps (
  id text primary key,
  name text not null default 'Mapa',
  data jsonb not null,
  updated_at timestamptz not null default now(),
  updated_by uuid references auth.users(id) on delete set null
);

create or replace function public.goae_is_approved()
returns boolean
language sql stable security definer
set search_path = public
as $$
  select exists (
    select 1 from public.goae_profiles p
    where p.id = auth.uid() and p.status = 'approved'
  );
$$;

create or replace function public.goae_is_admin()
returns boolean
language sql stable security definer
set search_path = public
as $$
  select exists (
    select 1 from public.goae_profiles p
    where p.id = auth.uid() and p.status = 'approved' and p.role = 'admin'
  );
$$;

create or replace function public.goae_create_profile()
returns trigger
language plpgsql security definer
set search_path = public
as $$
declare
  chosen_username text;
begin
  chosen_username := lower(trim(coalesce(new.raw_user_meta_data->>'username', split_part(new.email, '@', 1))));
  insert into public.goae_profiles (id, username, status, role)
  values (new.id, chosen_username, 'pending', 'member');
  return new;
end;
$$;

drop trigger if exists goae_auth_user_created on auth.users;
create trigger goae_auth_user_created
after insert on auth.users
for each row execute procedure public.goae_create_profile();

alter table public.goae_profiles enable row level security;
alter table public.goae_maps enable row level security;

drop policy if exists "Users can read their own profile" on public.goae_profiles;
create policy "Users can read their own profile"
on public.goae_profiles for select to authenticated
using (id = auth.uid());

drop policy if exists "Admins can read all profiles" on public.goae_profiles;
create policy "Admins can read all profiles"
on public.goae_profiles for select to authenticated
using (public.goae_is_admin());

drop policy if exists "Admins can update requests" on public.goae_profiles;
create policy "Admins can update requests"
on public.goae_profiles for update to authenticated
using (public.goae_is_admin())
with check (public.goae_is_admin());

drop policy if exists "Approved users can read maps" on public.goae_maps;
create policy "Approved users can read maps"
on public.goae_maps for select to authenticated
using (public.goae_is_approved());

drop policy if exists "Approved users can create maps" on public.goae_maps;
create policy "Approved users can create maps"
on public.goae_maps for insert to authenticated
with check (public.goae_is_approved() and updated_by = auth.uid());

drop policy if exists "Approved users can update maps" on public.goae_maps;
create policy "Approved users can update maps"
on public.goae_maps for update to authenticated
using (public.goae_is_approved())
with check (public.goae_is_approved() and updated_by = auth.uid());

drop policy if exists "Approved users can delete maps" on public.goae_maps;
create policy "Approved users can delete maps"
on public.goae_maps for delete to authenticated
using (public.goae_is_approved());

grant select, update on public.goae_profiles to authenticated;
grant select, insert, update, delete on public.goae_maps to authenticated;

-- Activar cambios Postgres en tiempo real para los mapas.
do $$
begin
  if not exists (
    select 1 from pg_publication_tables
    where pubname = 'supabase_realtime'
      and schemaname = 'public'
      and tablename = 'goae_maps'
  ) then
    alter publication supabase_realtime add table public.goae_maps;
  end if;
end $$;

alter table public.goae_maps replica identity full;

-- IMPORTANTE: después de crear la primera cuenta desde la web, sustituye
-- 'TU_USUARIO_ADMIN' por el nombre elegido y ejecuta esta instrucción:
-- update public.goae_profiles
-- set status = 'approved', role = 'admin'
-- where username = lower('TU_USUARIO_ADMIN');
