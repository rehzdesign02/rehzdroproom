create table public.items (
  id bigint generated always as identity primary key,
  room text not null check (room ~ '^[A-Z0-9]{6}$'),
  kind text not null check (kind in ('text','file')),
  content text not null check (length(content) <= 20000),
  name text check (length(name) <= 200),
  created_at timestamptz not null default now()
);
create index on public.items (room, created_at);

-- No direct table access, so nobody can list other people's rooms
alter table public.items enable row level security;

create function public.add_item(p_room text, p_kind text, p_content text, p_name text default null)
returns void language sql security definer set search_path = public as $$
  insert into items (room, kind, content, name) values (p_room, p_kind, p_content, p_name);
$$;

-- Items disappear from the site after 24 hours
create function public.get_items(p_room text)
returns setof items language sql security definer set search_path = public as $$
  select * from items
  where room = p_room and created_at > now() - interval '24 hours'
  order by created_at desc limit 100;
$$;

grant execute on function public.add_item, public.get_items to anon;

-- File storage, 50 MB per file
insert into storage.buckets (id, name, public, file_size_limit)
values ('drops', 'drops', true, 52428800);

create policy "anyone can upload" on storage.objects
for insert to anon with check (bucket_id = 'drops');
