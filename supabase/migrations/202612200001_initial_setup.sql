-- M&M Secret Santa: secure initial database setup
-- Run once in Supabase SQL Editor. Do not put service-role keys in the website.

create extension if not exists pgcrypto with schema extensions;

create table if not exists public.admin_allowlist (
  user_id uuid primary key references auth.users(id) on delete cascade,
  created_at timestamptz not null default now()
);

create table if not exists public.game_state (
  id boolean primary key default true check (id = true),
  started boolean not null default false,
  locked boolean not null default false,
  created_at timestamptz not null default now()
);
insert into public.game_state(id) values (true) on conflict (id) do nothing;

create table if not exists public.participants (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  access_code_hash text not null,
  recipient_id uuid references public.participants(id) on delete set null,
  drawn_at timestamptz,
  created_at timestamptz not null default now(),
  constraint participants_name_not_blank check (length(trim(name)) > 0),
  constraint participants_name_unique unique (name),
  constraint participants_not_self check (recipient_id is null or recipient_id <> id)
);

create table if not exists public.audit_log (
  id bigint generated always as identity primary key,
  actor text not null,
  action text not null,
  giver_name text,
  recipient_name text,
  created_at timestamptz not null default now()
);

alter table public.admin_allowlist enable row level security;
alter table public.game_state enable row level security;
alter table public.participants enable row level security;
alter table public.audit_log enable row level security;

revoke all on public.admin_allowlist, public.game_state, public.participants, public.audit_log from anon, authenticated;

create or replace function public._is_mm_admin()
returns boolean language sql stable security definer
set search_path = pg_catalog, public
as $$
  select exists (select 1 from public.admin_allowlist a where a.user_id = auth.uid());
$$;
revoke all on function public._is_mm_admin() from public, anon, authenticated;

create or replace function public.public_game_state()
returns jsonb language sql stable security definer
set search_path = pg_catalog, public
as $$
  select jsonb_build_object(
    'started', g.started,
    'locked', g.locked,
    'participants', coalesce((
      select jsonb_agg(jsonb_build_object('id', p.id, 'name', p.name, 'assigned', (p.drawn_at is not null)) order by p.created_at, p.name)
      from public.participants p
    ), '[]'::jsonb)
  )
  from public.game_state g where g.id = true;
$$;

create or replace function public.admin_add_participant(p_name text)
returns jsonb language plpgsql security definer
set search_path = pg_catalog, public, extensions
as $$
declare v_code text; v_id uuid;
begin
  if not public._is_mm_admin() then raise exception 'Administrator access required.'; end if;
  if p_name is null or length(trim(p_name)) = 0 then raise exception 'Enter a participant name.'; end if;
  if exists (select 1 from public.game_state where id=true and started) then raise exception 'Participants cannot be changed after the game starts.'; end if;
  v_code := encode(extensions.gen_random_bytes(12), 'hex');
  insert into public.participants(name, access_code_hash) values (trim(p_name), encode(extensions.digest(v_code, 'sha256'), 'hex')) returning id into v_id;
  insert into public.audit_log(actor,action,giver_name) values ('M&M','participant_added',trim(p_name));
  return jsonb_build_object('id',v_id,'name',trim(p_name),'access_code',v_code);
exception when unique_violation then raise exception 'That exact participant name is already registered.';
end;
$$;

create or replace function public.admin_remove_participant(p_id uuid)
returns jsonb language plpgsql security definer
set search_path = pg_catalog, public
as $$
declare v_name text;
begin
  if not public._is_mm_admin() then raise exception 'Administrator access required.'; end if;
  perform 1 from public.game_state where id=true and started=false for update;
  if not found then raise exception 'Participants can only be removed before the game starts.'; end if;
  select name into v_name from public.participants where id=p_id;
  if v_name is null then raise exception 'Participant not found.'; end if;
  delete from public.participants where id=p_id;
  insert into public.audit_log(actor,action,giver_name) values ('M&M','participant_removed',v_name);
  return jsonb_build_object('message','Participant removed.');
end;
$$;

create or replace function public.admin_set_game(p_started boolean, p_locked boolean)
returns jsonb language plpgsql security definer
set search_path = pg_catalog, public
as $$
begin
  if not public._is_mm_admin() then raise exception 'Administrator access required.'; end if;
  perform 1 from public.game_state where id=true for update;
  if p_started and (select count(*) from public.participants) < 2 then raise exception 'Add at least two participants before starting.'; end if;
  update public.game_state set started=p_started, locked=p_locked where id=true;
  insert into public.audit_log(actor,action) values ('M&M',case when p_started then 'game_started' else 'game_paused_or_stopped' end);
  return jsonb_build_object('message','Game settings updated.');
end;
$$;

create or replace function public.draw_for_participant(p_name text, p_code text)
returns jsonb language plpgsql security definer
set search_path = pg_catalog, public, extensions
as $$
declare v_game public.game_state%rowtype; v_giver public.participants%rowtype; v_recipient text; v_ids uuid[]; i integer;
begin
  select * into v_game from public.game_state where id=true for update;
  if not v_game.started then raise exception 'The game has not started yet.'; end if;
  if v_game.locked then raise exception 'The game is currently locked.'; end if;
  select * into v_giver from public.participants where name=p_name and access_code_hash=encode(extensions.digest(coalesce(p_code,''), 'sha256'),'hex') for update;
  if v_giver.id is null then raise exception 'Name or private access code is incorrect.'; end if;
  if v_giver.drawn_at is not null then raise exception 'You have already completed your draw. Use Retrieve my result.'; end if;
  if (select count(*) from public.participants) < 2 then raise exception 'At least two participants are required.'; end if;

  -- Create one randomized cycle, which guarantees every recipient is unique and nobody gets themselves.
  if exists (select 1 from public.participants where recipient_id is null) then
    select array_agg(id order by random()) into v_ids from public.participants;
    for i in 1..array_length(v_ids,1) loop
      update public.participants
      set recipient_id = v_ids[case when i=array_length(v_ids,1) then 1 else i+1 end]
      where id=v_ids[i];
    end loop;
  end if;

  select r.name into v_recipient
  from public.participants g join public.participants r on r.id=g.recipient_id
  where g.id=v_giver.id;

  update public.participants set drawn_at=now() where id=v_giver.id;
  insert into public.audit_log(actor,action,giver_name,recipient_name) values (v_giver.name,'draw_completed',v_giver.name,v_recipient);
  return jsonb_build_object('recipient',v_recipient);
end;
$$;

create or replace function public.get_my_assignment(p_name text, p_code text)
returns jsonb language plpgsql security definer
set search_path = pg_catalog, public, extensions
as $$
declare v_recipient text;
begin
  select r.name into v_recipient
  from public.participants g
  join public.participants r on r.id=g.recipient_id
  where g.name=p_name
    and g.access_code_hash=encode(extensions.digest(coalesce(p_code,''),'sha256'),'hex')
    and g.drawn_at is not null;
  if v_recipient is null then raise exception 'No completed draw was found for that name and access code.'; end if;
  return jsonb_build_object('recipient',v_recipient);
end;
$$;

create or replace function public.admin_undo_last_spin()
returns jsonb language plpgsql security definer
set search_path = pg_catalog, public
as $$
declare v_id uuid; v_name text;
begin
  if not public._is_mm_admin() then raise exception 'Administrator access required.'; end if;
  perform 1 from public.game_state where id=true for update;
  select id,name into v_id,v_name from public.participants where drawn_at is not null order by drawn_at desc limit 1 for update;
  if v_id is null then raise exception 'There are no completed draws to undo.'; end if;
  update public.participants set drawn_at=null where id=v_id;
  insert into public.audit_log(actor,action,giver_name) values ('M&M','draw_undone',v_name);
  return jsonb_build_object('message','The latest draw was undone. The original assignment is preserved.');
end;
$$;

create or replace function public.admin_reset_game()
returns jsonb language plpgsql security definer
set search_path = pg_catalog, public
as $$
begin
  if not public._is_mm_admin() then raise exception 'Administrator access required.'; end if;
  perform 1 from public.game_state where id=true for update;
  update public.participants set recipient_id=null, drawn_at=null;
  update public.game_state set started=false, locked=false where id=true;
  delete from public.audit_log where action in ('draw_completed','draw_undone');
  insert into public.audit_log(actor,action) values ('M&M','game_reset');
  return jsonb_build_object('message','Game reset. Participants were retained.');
end;
$$;

create or replace function public.admin_results()
returns jsonb language plpgsql stable security definer
set search_path = pg_catalog, public
as $$
begin
  if not public._is_mm_admin() then raise exception 'Administrator access required.'; end if;
  return jsonb_build_object(
    'assignments', coalesce((select jsonb_agg(jsonb_build_object('giver_name',g.name,'recipient_name',r.name,'drawn',(g.drawn_at is not null),'drawn_at',g.drawn_at) order by g.name) from public.participants g left join public.participants r on r.id=g.recipient_id), '[]'::jsonb),
    'history', coalesce((select jsonb_agg(to_jsonb(a) order by a.created_at desc) from public.audit_log a), '[]'::jsonb)
  );
end;
$$;

revoke all on function public.public_game_state() from public;
revoke all on function public.admin_add_participant(text) from public;
revoke all on function public.admin_remove_participant(uuid) from public;
revoke all on function public.admin_set_game(boolean,boolean) from public;
revoke all on function public.draw_for_participant(text,text) from public;
revoke all on function public.get_my_assignment(text,text) from public;
revoke all on function public.admin_undo_last_spin() from public;
revoke all on function public.admin_reset_game() from public;
revoke all on function public.admin_results() from public;

grant execute on function public.public_game_state() to anon, authenticated;
grant execute on function public.draw_for_participant(text,text) to anon, authenticated;
grant execute on function public.get_my_assignment(text,text) to anon, authenticated;
grant execute on function public.admin_add_participant(text) to authenticated;
grant execute on function public.admin_remove_participant(uuid) to authenticated;
grant execute on function public.admin_set_game(boolean,boolean) to authenticated;
grant execute on function public.admin_undo_last_spin() to authenticated;
grant execute on function public.admin_reset_game() to authenticated;
grant execute on function public.admin_results() to authenticated;
