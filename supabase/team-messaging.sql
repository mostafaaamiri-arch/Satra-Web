-- SATRA: team messaging schema (additive migration; does not alter existing app tables)
begin;

create table if not exists public.team_messages (
  id uuid primary key default gen_random_uuid(),
  sender_id uuid not null references auth.users(id) on delete cascade,
  title text not null check (length(btrim(title)) between 1 and 180),
  body text not null check (length(btrim(body)) between 1 and 12000),
  category text not null default 'گزارش',
  status text not null default 'new'
    check (status in ('new','reviewing','decided','archived')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists public.team_message_recipients (
  message_id uuid not null references public.team_messages(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  created_at timestamptz not null default now(),
  primary key (message_id,user_id)
);

create table if not exists public.team_message_replies (
  id uuid primary key default gen_random_uuid(),
  message_id uuid not null references public.team_messages(id) on delete cascade,
  sender_id uuid not null references auth.users(id) on delete cascade,
  body text not null check (length(btrim(body)) between 1 and 8000),
  created_at timestamptz not null default now()
);

create table if not exists public.team_message_attachments (
  id uuid primary key default gen_random_uuid(),
  message_id uuid not null references public.team_messages(id) on delete cascade,
  uploaded_by uuid not null references auth.users(id) on delete cascade,
  file_name text not null,
  storage_path text not null unique,
  mime_type text,
  file_size bigint not null check (file_size between 0 and 15728640),
  created_at timestamptz not null default now()
);

create index if not exists team_messages_created_at_idx on public.team_messages(created_at desc);
create index if not exists team_messages_sender_idx on public.team_messages(sender_id);
create index if not exists team_message_recipients_user_idx on public.team_message_recipients(user_id);
create index if not exists team_message_replies_message_idx on public.team_message_replies(message_id,created_at);
create index if not exists team_message_attachments_message_idx on public.team_message_attachments(message_id);

-- SECURITY DEFINER helpers avoid recursive RLS checks between message tables.
create or replace function public.satra_is_message_admin()
returns boolean language sql stable security definer
set search_path = public, auth
as $$
  select exists (
    select 1 from public.profiles p
    where p.id = auth.uid() and lower(coalesce(p.role,'')) = 'admin'
  );
$$;

create or replace function public.satra_can_view_message(p_message_id uuid)
returns boolean language sql stable security definer
set search_path = public, auth
as $$
  select
    public.satra_is_message_admin()
    or exists (
      select 1 from public.team_messages m
      where m.id = p_message_id and m.sender_id = auth.uid()
    )
    or exists (
      select 1 from public.team_message_recipients r
      where r.message_id = p_message_id and r.user_id = auth.uid()
    );
$$;

revoke all on function public.satra_is_message_admin() from public;
revoke all on function public.satra_can_view_message(uuid) from public;
grant execute on function public.satra_is_message_admin() to authenticated;
grant execute on function public.satra_can_view_message(uuid) to authenticated;

alter table public.team_messages enable row level security;
alter table public.team_message_recipients enable row level security;
alter table public.team_message_replies enable row level security;
alter table public.team_message_attachments enable row level security;

drop policy if exists "satra messages read" on public.team_messages;
create policy "satra messages read" on public.team_messages
for select to authenticated
using (sender_id = auth.uid() or public.satra_can_view_message(id));

drop policy if exists "satra messages insert" on public.team_messages;
create policy "satra messages insert" on public.team_messages
for insert to authenticated with check (sender_id = auth.uid());

drop policy if exists "satra messages admin update" on public.team_messages;
create policy "satra messages admin update" on public.team_messages
for update to authenticated
using (public.satra_is_message_admin())
with check (public.satra_is_message_admin());

drop policy if exists "satra recipients read" on public.team_message_recipients;
create policy "satra recipients read" on public.team_message_recipients
for select to authenticated
using (user_id = auth.uid() or public.satra_can_view_message(message_id));

drop policy if exists "satra recipients insert by sender" on public.team_message_recipients;
create policy "satra recipients insert by sender" on public.team_message_recipients
for insert to authenticated
with check (
  exists (select 1 from public.team_messages m
          where m.id = message_id and m.sender_id = auth.uid())
);

drop policy if exists "satra replies read" on public.team_message_replies;
create policy "satra replies read" on public.team_message_replies
for select to authenticated
using (public.satra_can_view_message(message_id));

drop policy if exists "satra replies insert" on public.team_message_replies;
create policy "satra replies insert" on public.team_message_replies
for insert to authenticated
with check (sender_id = auth.uid() and public.satra_can_view_message(message_id));

drop policy if exists "satra attachments read" on public.team_message_attachments;
create policy "satra attachments read" on public.team_message_attachments
for select to authenticated
using (public.satra_can_view_message(message_id));

drop policy if exists "satra attachments insert" on public.team_message_attachments;
create policy "satra attachments insert" on public.team_message_attachments
for insert to authenticated
with check (
  uploaded_by = auth.uid()
  and exists (select 1 from public.team_messages m
              where m.id = message_id and m.sender_id = auth.uid())
);

grant select, insert, update on public.team_messages to authenticated;
grant select, insert on public.team_message_recipients to authenticated;
grant select, insert on public.team_message_replies to authenticated;
grant select, insert on public.team_message_attachments to authenticated;

-- Private bucket used by the current web app for message attachments.
insert into storage.buckets (id, name, public, file_size_limit)
values ('satra-message-files','satra-message-files',false,15728640)
on conflict (id) do update set public = false, file_size_limit = 15728640;

drop policy if exists "satra message files read" on storage.objects;
create policy "satra message files read" on storage.objects
for select to authenticated
using (
  bucket_id = 'satra-message-files'
  and public.satra_can_view_message((storage.foldername(name))[1]::uuid)
);

drop policy if exists "satra message files upload" on storage.objects;
create policy "satra message files upload" on storage.objects
for insert to authenticated
with check (
  bucket_id = 'satra-message-files'
  and (storage.foldername(name))[2] = auth.uid()::text
  and exists (
    select 1 from public.team_messages m
    where m.id = (storage.foldername(name))[1]::uuid
      and m.sender_id = auth.uid()
  )
);

commit;

-- After successful execution, refresh PostgREST's schema cache:
notify pgrst, 'reload schema';
