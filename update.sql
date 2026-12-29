-- RehzDropRoom update: room PIN and real file delete.
-- Run once in Supabase > SQL Editor (safe to run again). No items are removed.
create extension if not exists pgcrypto with schema extensions;

create table if not exists public.rooms (
  room text primary key check (room ~ '^[A-Z0-9]{6}$'),
  pin_hash text not null,
  token uuid not null default gen_random_uuid(),
  fails int not null default 0,
  locked_until timestamptz
);
alter table public.rooms enable row level security;

-- Short-lived permission to erase one stored file
create table if not exists public.purge (path text primary key, until timestamptz not null);
alter table public.purge enable row level security;

create or replace function public.allowed(p_room text, p_token uuid)
returns boolean language sql security definer set search_path = public as $$
  select not exists (select 1 from rooms where room = p_room and token is distinct from p_token);
$$;

-- Check a PIN. 10 wrong tries locks PIN entry for 5 minutes.
create or replace function public.room_access(p_room text, p_pin text)
returns json language plpgsql security definer set search_path = public, extensions as $$
declare r rooms;
begin
  select * into r from rooms where room = p_room for update;
  if not found then return json_build_object('status', 'open'); end if;
  if r.locked_until > now() then return json_build_object('status', 'locked'); end if;
  if r.pin_hash = crypt(p_pin, r.pin_hash) then
    update rooms set fails = 0, locked_until = null where room = p_room;
    return json_build_object('status', 'ok', 'token', r.token);
  end if;
  update rooms set fails = case when fails >= 9 then 0 else fails + 1 end,
    locked_until = case when fails >= 9 then now() + interval '5 minutes' end
  where room = p_room;
  return json_build_object('status', 'wrong');
end $$;

-- Set, change (p_pin) or remove (p_pin = null) a room PIN
create or replace function public.set_pin(p_room text, p_pin text, p_token uuid default null)
returns uuid language plpgsql security definer set search_path = public, extensions as $$
declare t uuid := gen_random_uuid();
begin
  if not allowed(p_room, p_token) then raise exception 'PIN_REQUIRED'; end if;
  if p_pin is null then delete from rooms where room = p_room; return null; end if;
  if p_pin !~ '^[0-9]{4,8}$' then raise exception 'The PIN must be 4 to 8 digits.'; end if;
  insert into rooms (room, pin_hash, token) values (p_room, crypt(p_pin, gen_salt('bf')), t)
  on conflict (room) do update set pin_hash = excluded.pin_hash, token = t, fails = 0, locked_until = null;
  return t;
end $$;

-- Replace the old functions with PIN-aware ones
drop function if exists public.add_item(text, text, text, text);
drop function if exists public.get_items(text);
drop function if exists public.delete_item(text, bigint);
drop function if exists public.log_download(text, bigint, text, text);
drop function if exists public.get_downloads(text);

create or replace function public.add_item(p_room text, p_kind text, p_content text, p_name text default null, p_token uuid default null)
returns void language plpgsql security definer set search_path = public as $$
begin
  if not allowed(p_room, p_token) then raise exception 'PIN_REQUIRED'; end if;
  insert into items (room, kind, content, name) values (p_room, p_kind, p_content, p_name);
end $$;

create or replace function public.get_items(p_room text, p_token uuid default null)
returns setof items language plpgsql security definer set search_path = public as $$
begin
  if not allowed(p_room, p_token) then raise exception 'PIN_REQUIRED'; end if;
  return query select * from items
    where room = p_room and created_at > now() - interval '24 hours'
    order by created_at desc limit 100;
end $$;

-- Removes the item and returns the stored file path, if any, so it can be erased
create or replace function public.delete_item(p_room text, p_id bigint, p_token uuid default null)
returns text language plpgsql security definer set search_path = public as $$
declare gone items;
begin
  if not allowed(p_room, p_token) then raise exception 'PIN_REQUIRED'; end if;
  delete from items where id = p_id and room = p_room returning * into gone;
  if gone.kind is distinct from 'file' or gone.content not like p_room || '/%' then return null; end if;
  insert into purge values (gone.content, now() + interval '1 minute')
  on conflict (path) do update set until = excluded.until;
  return gone.content;
end $$;

-- Files in this room that are older than 24 hours
create or replace function public.stale_files(p_room text, p_token uuid default null)
returns setof text language plpgsql security definer set search_path = public as $$
begin
  if p_room !~ '^[A-Z0-9]{6}$' or not allowed(p_room, p_token) then return; end if;
  return query
    insert into purge
    select name, now() + interval '1 minute' from storage.objects
    where bucket_id = 'drops' and name like p_room || '/%' and created_at < now() - interval '24 hours'
    limit 50
    on conflict (path) do update set until = excluded.until
    returning path;
end $$;

create or replace function public.log_download(p_room text, p_item bigint, p_name text, p_device text, p_token uuid default null)
returns void language sql security definer set search_path = public as $$
  insert into downloads (item_id, name, device)
  select id, left(p_name, 30), left(p_device, 20) from items
  where id = p_item and room = p_room and allowed(p_room, p_token);
$$;

create or replace function public.get_downloads(p_room text, p_token uuid default null)
returns setof downloads language sql security definer set search_path = public as $$
  select d.* from downloads d join items i on i.id = d.item_id
  where i.room = p_room and allowed(p_room, p_token) and i.created_at > now() - interval '24 hours'
  order by d.created_at desc limit 500;
$$;

create or replace function public.purgeable(p_path text)
returns boolean language sql security definer set search_path = public as $$
  select exists (select 1 from purge where path = p_path and until > now())
     and not exists (select 1 from items where content = p_path and created_at > now() - interval '24 hours');
$$;

revoke execute on function public.allowed(text, uuid) from public, anon;
grant execute on function public.room_access, public.set_pin, public.add_item, public.get_items,
  public.delete_item, public.stale_files, public.log_download, public.get_downloads, public.purgeable to anon;

drop policy if exists "see files being erased" on storage.objects;
create policy "see files being erased" on storage.objects
for select to anon using (bucket_id = 'drops' and public.purgeable(name));
drop policy if exists "erase removed files" on storage.objects;
create policy "erase removed files" on storage.objects
for delete to anon using (bucket_id = 'drops' and public.purgeable(name));
