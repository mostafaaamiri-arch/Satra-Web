-- Satra: team messages, replies, recipients and private attachments
-- Run once in Supabase SQL Editor before using the new Messages section.

create extension if not exists pgcrypto;

create or replace function public.satra_is_admin()
returns boolean
language sql stable security definer
set search_path = public
as $$
  select exists (
    select 1 from public.profiles p
    where p.id = auth.uid() and lower(coalesce(p.role,'')) = 'admin'
  );
$$;

-- Return only the directory fields required by the recipient picker.
create or replace function public.satra_list_team_members()
returns table(id uuid, display_name text, role text)
language sql stable security definer
set search_path = public
as $
  select p.id, p.display_name, p.role
  from public.profiles p
  order by p.display_name;
$;
revoke all on function public.satra_list_team_members() from public;\ngrant execute on function public.satra_list_team_members() to authenticated;

create table if not exists public.team_messages (
  id uuid primary key default gen_random_uuid(),
  sender_id uuid not null references public.profiles(id) on delete cascade,
  title text not null check (char_length(trim(title)) between 1 and 180),
  body text not null check (char_length(trim(body)) between 1 and 12000),
  category text not null default 'نکته کاری',
  status text not null default 'new' check (status in ('new','reviewing','decided','archived')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists public.team_message_recipients (
  message_id uuid not null references public.team_messages(id) on delete cascade,
  user_id uuid not null references public.profiles(id) on delete cascade,
  primary key (message_id,user_id)
);

create table if not exists public.team_message_replies (
  id uuid primary key default gen_random_uuid(),
  message_id uuid not null references public.team_messages(id) on delete cascade,
  sender_id uuid not null references public.profiles(id) on delete cascade,
  body text not null check (char_length(trim(body)) between 1 and 8000),
  created_at timestamptz not null default now()
);

create table if not exists public.team_message_attachments (
  id uuid primary key default gen_random_uuid(),
  message_id uuid not null references public.team_messages(id) on delete cascade,
  uploaded_by uuid not null references public.profiles(id) on delete cascade,
  file_name text not null,
  storage_path text not null unique,
  mime_type text,
  file_size bigint not null check (file_size > 0 and file_size <= 15728640),
  created_at timestamptz not null default now()
);

create index if not exists team_messages_created_idx on public.team_messages(created_at desc);
create index if not exists team_messages_sender_idx on public.team_messages(sender_id);
create index if not exists team_recipients_user_idx on public.team_message_recipients(user_id);
create index if not exists team_replies_message_idx on public.team_message_replies(message_id,created_at);
create index if not exists team_attachments_message_idx on public.team_message_attachments(message_id);

create or replace function public.satra_can_access_message(p_message_id uuid)
returns boolean
language sql stable security definer
set search_path = public
as $$
  select exists (
    select 1 from public.team_messages m
    where m.id = p_message_id
      and (
        m.sender_id = auth.uid()
        or public.satra_is_admin()
        or exists (
          select 1 from public.team_message_recipients r
          where r.message_id = m.id and r.user_id = auth.uid()
        )
      )
  );
$$;

alter table public.team_messages enable row level security;
alter table public.team_message_recipients enable row level security;
alter table public.team_message_replies enable row level security;
alter table public.team_message_attachments enable row level security;

drop policy if exists "satra messages read" on public.team_messages;
create policy "satra messages read" on public.team_messages
for select to authenticated using (public.satra_can_access_message(id));

drop policy if exists "satra messages create" on public.team_messages;
create policy "satra messages create" on public.team_messages
for insert to authenticated with check (sender_id = auth.uid());

drop policy if exists "satra messages admin update" on public.team_messages;
create policy "satra messages admin update" on public.team_messages
for update to authenticated using (public.satra_is_admin()) with check (public.satra_is_admin());

drop policy if exists "satra recipients read" on public.team_message_recipients;
create policy "satra recipients read" on public.team_message_recipients
for select to authenticated using (public.satra_can_access_message(message_id));

drop policy if exists "satra recipients create by sender" on public.team_message_recipients;
create policy "satra recipients create by sender" on public.team_message_recipients
for insert to authenticated with check (
  exists (select 1 from public.team_messages m
          where m.id = message_id and m.sender_id = auth.uid())
  and user_id <> auth.uid()
);

drop policy if exists "satra replies read" on public.team_message_replies;
create policy "satra replies read" on public.team_message_replies
for select to authenticated using (public.satra_can_access_message(message_id));

drop policy if exists "satra replies create" on public.team_message_replies;
create policy "satra replies create" on public.team_message_replies
for insert to authenticated with check (
  sender_id = auth.uid() and public.satra_can_access_message(message_id)
);

drop policy if exists "satra attachments read" on public.team_message_attachments;
create policy "satra attachments read" on public.team_message_attachments
for select to authenticated using (public.satra_can_access_message(message_id));

drop policy if exists "satra attachments create" on public.team_message_attachments;
create policy "satra attachments create" on public.team_message_attachments
for insert to authenticated with check (
  uploaded_by = auth.uid() and public.satra_can_access_message(message_id)
);

drop policy if exists "satra attachments delete" on public.team_message_attachments;
create policy "satra attachments delete" on public.team_message_attachments
for delete to authenticated using (uploaded_by = auth.uid() or public.satra_is_admin());

-- Private bucket: files are stored outside the database, max 15 MB per file.
insert into storage.buckets (id,name,public,file_size_limit,allowed_mime_types)
values (
  'satra-message-files','satra-message-files',false,15728640,
  array[
    'application/pdf',
    'application/msword',
    'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    'application/vnd.ms-excel',
    'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
    'text/plain','image/jpeg','image/png','image/webp'
  ]
)
on conflict (id) do update set
  public = false,
  file_size_limit = 15728640,
  allowed_mime_types = excluded.allowed_mime_types;

drop policy if exists "satra message files read" on storage.objects;
create policy "satra message files read" on storage.objects
for select to authenticated using (
  bucket_id = 'satra-message-files'
  and public.satra_can_access_message((storage.foldername(name))[1]::uuid)
);

drop policy if exists "satra message files upload" on storage.objects;
create policy "satra message files upload" on storage.objects
for insert to authenticated with check (
  bucket_id = 'satra-message-files'
  and (storage.foldername(name))[2] = auth.uid()::text
  and public.satra_can_access_message((storage.foldername(name))[1]::uuid)
);

drop policy if exists "satra message files delete" on storage.objects;
create policy "satra message files delete" on storage.objects
for delete to authenticated using (
  bucket_id = 'satra-message-files'
  and (
    (storage.foldername(name))[2] = auth.uid()::text
    or public.satra_is_admin()
  )
);
