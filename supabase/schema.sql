-- Clearing Turn database
-- Paste this whole file into Supabase: SQL Editor -> New query -> Run.
-- It is safe to run again; it only creates what is missing and refreshes the rules.
--
-- Privacy rules (enforced by the database itself, not by the app):
--   * Every instructor belongs to a school. Nobody can see anything from a school they don't belong to.
--   * A student is private to the instructor who added them.
--   * The instructor who added a student can share them with the whole school or with chosen instructors.
--   * School admins (chief instructors) can see and manage every student in their school.

-- ---------- tables ----------
create table if not exists public.schools (
  id           uuid primary key default gen_random_uuid(),
  name         text not null check (char_length(name) between 1 and 80),
  join_code    text not null unique default upper(substr(md5(random()::text || clock_timestamp()::text), 1, 8)),
  home_airport text,
  radius_nm    integer not null default 150 check (radius_nm between 25 and 600),
  created_by   uuid references auth.users(id) on delete set null default auth.uid(),
  created_at   timestamptz not null default now()
);

create table if not exists public.members (
  school_id    uuid not null references public.schools(id) on delete cascade,
  user_id      uuid not null references auth.users(id) on delete cascade,
  role         text not null default 'instructor' check (role in ('admin', 'instructor')),
  display_name text not null default '' check (char_length(display_name) <= 80),
  joined_at    timestamptz not null default now(),
  primary key (school_id, user_id)
);

create table if not exists public.students (
  id          uuid primary key default gen_random_uuid(),
  school_id   uuid not null references public.schools(id) on delete cascade,
  created_by  uuid references auth.users(id) on delete set null default auth.uid(),
  name        text not null check (char_length(name) between 1 and 80),
  goal        text not null default '' check (char_length(goal) <= 80),
  shared_all  boolean not null default false,
  shared_with uuid[] not null default '{}',
  last_route  text not null default 'r1',
  last_at     timestamptz,
  last_by     uuid,
  routes      jsonb not null default '{}'::jsonb,
  archived    boolean not null default false,
  created_at  timestamptz not null default now()
);
create index if not exists students_school_idx on public.students (school_id);

create table if not exists public.progress (
  student_id uuid not null references public.students(id) on delete cascade,
  route      text not null check (route in ('r1','r2','r3','r4','r5','r6','flight')),
  data       jsonb not null default '{}'::jsonb,
  updated_at timestamptz not null default now(),
  updated_by uuid default auth.uid(),
  primary key (student_id, route)
);

-- ---------- helper checks (run with owner rights so they don't trip over the rules they serve) ----------
create or replace function public.is_member(p_school uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from members where school_id = p_school and user_id = auth.uid());
$$;

create or replace function public.is_admin(p_school uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from members where school_id = p_school and user_id = auth.uid() and role = 'admin');
$$;

create or replace function public.can_see_student(p_student uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select exists (
    select 1 from students s
    join members m on m.school_id = s.school_id and m.user_id = auth.uid()
    where s.id = p_student
      and (s.created_by = auth.uid() or s.shared_all or auth.uid() = any(s.shared_with) or m.role = 'admin')
  );
$$;

-- ---------- row level security ----------
alter table public.schools  enable row level security;
alter table public.members  enable row level security;
alter table public.students enable row level security;
alter table public.progress enable row level security;

drop policy if exists schools_select on public.schools;
drop policy if exists schools_update on public.schools;
create policy schools_select on public.schools for select to authenticated using (public.is_member(id));
create policy schools_update on public.schools for update to authenticated using (public.is_admin(id)) with check (public.is_admin(id));

drop policy if exists members_select on public.members;
drop policy if exists members_update on public.members;
drop policy if exists members_delete on public.members;
create policy members_select on public.members for select to authenticated using (public.is_member(school_id));
create policy members_update on public.members for update to authenticated
  using (user_id = auth.uid() or public.is_admin(school_id)) with check (user_id = auth.uid() or public.is_admin(school_id));
create policy members_delete on public.members for delete to authenticated
  using (user_id = auth.uid() or public.is_admin(school_id));

drop policy if exists students_select on public.students;
drop policy if exists students_insert on public.students;
drop policy if exists students_update on public.students;
drop policy if exists students_delete on public.students;
-- (checked on the row itself, so a freshly added student is visible to the instructor who added it)
create policy students_select on public.students for select to authenticated using (
  public.is_admin(school_id)
  or (public.is_member(school_id) and (created_by = auth.uid() or shared_all or auth.uid() = any(shared_with))));
create policy students_insert on public.students for insert to authenticated
  with check (public.is_member(school_id) and created_by = auth.uid());
create policy students_update on public.students for update to authenticated
  using (public.is_admin(school_id)
         or (public.is_member(school_id) and (created_by = auth.uid() or shared_all or auth.uid() = any(shared_with))))
  with check (public.is_member(school_id));
create policy students_delete on public.students for delete to authenticated
  using (created_by = auth.uid() or public.is_admin(school_id));

drop policy if exists progress_select on public.progress;
drop policy if exists progress_insert on public.progress;
drop policy if exists progress_update on public.progress;
drop policy if exists progress_delete on public.progress;
create policy progress_select on public.progress for select to authenticated using (public.can_see_student(student_id));
create policy progress_insert on public.progress for insert to authenticated with check (public.can_see_student(student_id));
create policy progress_update on public.progress for update to authenticated
  using (public.can_see_student(student_id)) with check (public.can_see_student(student_id));
create policy progress_delete on public.progress for delete to authenticated using (public.can_see_student(student_id));

-- ---------- guards the rules above can't express ----------
-- Only the instructor who added a student (or an admin) may change who it is shared with; nobody may move it to another school.
create or replace function public.students_guard() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if new.school_id <> old.school_id or new.created_by is distinct from old.created_by then
    raise exception 'A student cannot be moved to another school or owner';
  end if;
  if (new.shared_all <> old.shared_all or new.shared_with <> old.shared_with or new.archived <> old.archived)
     and not (old.created_by = auth.uid() or public.is_admin(old.school_id)) then
    raise exception 'Only the instructor who added this student, or a school admin, can change sharing';
  end if;
  return new;
end $$;
drop trigger if exists students_guard on public.students;
create trigger students_guard before update on public.students for each row execute function public.students_guard();

-- Only admins change roles; a member may only edit their own display name; the last admin can't be demoted or removed.
create or replace function public.members_guard() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if tg_op = 'UPDATE' then
    if new.school_id <> old.school_id or new.user_id <> old.user_id then raise exception 'Not allowed'; end if;
    if new.role <> old.role and not public.is_admin(old.school_id) then raise exception 'Only an admin can change roles'; end if;
    if old.role = 'admin' and new.role <> 'admin'
       and (select count(*) from members where school_id = old.school_id and role = 'admin') <= 1 then
      raise exception 'A school needs at least one admin';
    end if;
    return new;
  end if;
  if pg_trigger_depth() > 1 then return old; end if;  -- school or account being deleted
  if old.role = 'admin' and (select count(*) from members where school_id = old.school_id and role = 'admin') <= 1
     and exists (select 1 from members where school_id = old.school_id and user_id <> old.user_id) then
    raise exception 'A school needs at least one admin. Make someone else an admin first.';
  end if;
  return old;
end $$;
drop trigger if exists members_guard on public.members;
create trigger members_guard before update or delete on public.members for each row execute function public.members_guard();

-- ---------- actions the app calls ----------
create or replace function public.create_school(p_name text, p_display text) returns public.schools
language plpgsql security definer set search_path = public as $$
declare s schools;
begin
  if auth.uid() is null then raise exception 'Sign in first'; end if;
  insert into schools (name, created_by) values (trim(p_name), auth.uid()) returning * into s;
  insert into members (school_id, user_id, role, display_name) values (s.id, auth.uid(), 'admin', coalesce(trim(p_display), ''));
  return s;
end $$;

create or replace function public.join_school(p_code text, p_display text) returns public.schools
language plpgsql security definer set search_path = public as $$
declare s schools;
begin
  if auth.uid() is null then raise exception 'Sign in first'; end if;
  select * into s from schools where join_code = upper(regexp_replace(coalesce(p_code, ''), '[^A-Za-z0-9]', '', 'g'));
  if not found then raise exception 'No school matches that code. Check it with your chief instructor.'; end if;
  insert into members (school_id, user_id, role, display_name)
  values (s.id, auth.uid(), 'instructor', coalesce(trim(p_display), ''))
  on conflict (school_id, user_id) do nothing;
  return s;
end $$;

create or replace function public.new_join_code(p_school uuid) returns text
language plpgsql security definer set search_path = public as $$
declare c text;
begin
  if not public.is_admin(p_school) then raise exception 'Only an admin can change the join code'; end if;
  c := upper(substr(md5(random()::text || clock_timestamp()::text), 1, 8));
  update schools set join_code = c where id = p_school;
  return c;
end $$;

revoke all on function public.create_school(text, text), public.join_school(text, text), public.new_join_code(uuid) from public, anon;
grant execute on function public.create_school(text, text), public.join_school(text, text), public.new_join_code(uuid) to authenticated;
revoke all on function public.is_member(uuid), public.is_admin(uuid), public.can_see_student(uuid) from public, anon;
grant execute on function public.is_member(uuid), public.is_admin(uuid), public.can_see_student(uuid) to authenticated;

grant select, update on public.schools to authenticated;
grant select, update, delete on public.members to authenticated;
grant select, insert, update, delete on public.students, public.progress to authenticated;
revoke all on public.schools, public.members, public.students, public.progress from anon;


-- ===== Syllabi, training plans, checkrides, quick notes, sharing and the question bank =====

-- Who may build and edit the school's syllabi (admins always can).
alter table public.members add column if not exists can_edit_syllabus boolean not null default false;

create table if not exists public.syllabi (
  id         uuid primary key default gen_random_uuid(),
  school_id  uuid not null references public.schools(id) on delete cascade,
  name       text not null check (char_length(name) between 1 and 80),
  course     text not null default '' check (char_length(course) <= 80),
  data       jsonb not null default '{"stages": []}'::jsonb,
  archived   boolean not null default false,
  created_by uuid default auth.uid(),
  created_at timestamptz not null default now(),
  updated_by uuid default auth.uid(),
  updated_at timestamptz not null default now()
);
create index if not exists syllabi_school_idx on public.syllabi (school_id);

-- One training plan per student per syllabus: lesson status, hours, grades, extra topics, unscheduled lessons.
create table if not exists public.student_plans (
  student_id  uuid not null references public.students(id) on delete cascade,
  syllabus_id uuid not null references public.syllabi(id) on delete cascade,
  data        jsonb not null default '{}'::jsonb,
  updated_at  timestamptz not null default now(),
  updated_by  uuid default auth.uid(),
  primary key (student_id, syllabus_id)
);

create or replace function public.can_edit_syllabus(p_school uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from members where school_id = p_school and user_id = auth.uid() and (role = 'admin' or can_edit_syllabus));
$$;
revoke all on function public.can_edit_syllabus(uuid) from public, anon;
grant execute on function public.can_edit_syllabus(uuid) to authenticated;

alter table public.syllabi enable row level security;
alter table public.student_plans enable row level security;

drop policy if exists syllabi_select on public.syllabi;
drop policy if exists syllabi_insert on public.syllabi;
drop policy if exists syllabi_update on public.syllabi;
drop policy if exists syllabi_delete on public.syllabi;
create policy syllabi_select on public.syllabi for select to authenticated using (public.is_member(school_id));
create policy syllabi_insert on public.syllabi for insert to authenticated with check (public.can_edit_syllabus(school_id));
create policy syllabi_update on public.syllabi for update to authenticated
  using (public.can_edit_syllabus(school_id)) with check (public.can_edit_syllabus(school_id));
create policy syllabi_delete on public.syllabi for delete to authenticated using (public.is_admin(school_id));

drop policy if exists plans_select on public.student_plans;
drop policy if exists plans_insert on public.student_plans;
drop policy if exists plans_update on public.student_plans;
drop policy if exists plans_delete on public.student_plans;
create policy plans_select on public.student_plans for select to authenticated using (public.can_see_student(student_id));
create policy plans_insert on public.student_plans for insert to authenticated with check (public.can_see_student(student_id));
create policy plans_update on public.student_plans for update to authenticated
  using (public.can_see_student(student_id)) with check (public.can_see_student(student_id));
create policy plans_delete on public.student_plans for delete to authenticated using (public.can_see_student(student_id));

-- A plan must use a syllabus from the student's own school.
create or replace function public.plans_guard() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if not exists (select 1 from students s join syllabi y on y.school_id = s.school_id
                 where s.id = new.student_id and y.id = new.syllabus_id) then
    raise exception 'That syllabus belongs to a different school';
  end if;
  return new;
end $$;
drop trigger if exists plans_guard on public.student_plans;
create trigger plans_guard before insert or update on public.student_plans for each row execute function public.plans_guard();

-- Only admins may grant syllabus-editing rights; nobody can move a syllabus to another school.
create or replace function public.members_guard() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if tg_op = 'UPDATE' then
    if new.school_id <> old.school_id or new.user_id <> old.user_id then raise exception 'Not allowed'; end if;
    if (new.role <> old.role or new.can_edit_syllabus <> old.can_edit_syllabus) and not public.is_admin(old.school_id) then
      raise exception 'Only an admin can change roles or syllabus permissions';
    end if;
    if new.display_name is distinct from old.display_name then
      new.display_name := btrim(regexp_replace(regexp_replace(coalesce(new.display_name, ''), '[[:cntrl:]<>]', '', 'g'), '\s+', ' ', 'g'));
      if char_length(new.display_name) < 2 then raise exception 'A name needs at least 2 characters'; end if;
      if new.user_id <> auth.uid() and not public.is_admin(old.school_id) then raise exception 'Only an admin can rename another instructor'; end if;
    end if;
    if old.role = 'admin' and new.role <> 'admin'
       and (select count(*) from members where school_id = old.school_id and role = 'admin') <= 1 then
      raise exception 'A school needs at least one admin';
    end if;
    return new;
  end if;
  if pg_trigger_depth() > 1 then return old; end if;
  if old.role = 'admin' and (select count(*) from members where school_id = old.school_id and role = 'admin') <= 1
     and exists (select 1 from members where school_id = old.school_id and user_id <> old.user_id) then
    raise exception 'A school needs at least one admin. Make someone else an admin first.';
  end if;
  return old;
end $$;

create or replace function public.syllabi_guard() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if new.school_id <> old.school_id then raise exception 'A syllabus cannot be moved to another school'; end if;
  new.updated_at := now(); new.updated_by := auth.uid();
  return new;
end $$;
drop trigger if exists syllabi_guard on public.syllabi;
create trigger syllabi_guard before update on public.syllabi for each row execute function public.syllabi_guard();


-- Student status: holds (why a student isn't flying + back-by date) and instructor remarks.
alter table public.students add column if not exists notes jsonb not null default '{}'::jsonb;

grant select, insert, update, delete on public.syllabi, public.student_plans to authenticated;
revoke all on public.syllabi, public.student_plans from anon;

-- Questions instructors add to a topic. Shared with everyone in the school; only the author or an admin can change them.
create table if not exists public.topic_questions (
  id          uuid primary key default gen_random_uuid(),
  school_id   uuid not null references public.schools(id) on delete cascade,
  topic       text not null check (char_length(topic) between 1 and 200),
  data        jsonb not null check (
                jsonb_typeof(data->'q') = 'string' and char_length(data->>'q') between 5 and 600
                and jsonb_typeof(data->'look') = 'array' and jsonb_array_length(data->'look') between 1 and 12
                and jsonb_typeof(data->'src') = 'string' and char_length(data->>'src') between 3 and 300
                and jsonb_typeof(data->'acs') = 'array' and jsonb_array_length(data->'acs') between 1 and 12),
  created_by  uuid default auth.uid() references auth.users(id) on delete set null,
  created_at  timestamptz not null default now(),
  updated_at  timestamptz not null default now()
);
create index if not exists topic_questions_school_idx on public.topic_questions (school_id, topic);
alter table public.topic_questions enable row level security;
drop policy if exists tq_select on public.topic_questions;
drop policy if exists tq_insert on public.topic_questions;
drop policy if exists tq_update on public.topic_questions;
drop policy if exists tq_delete on public.topic_questions;
create policy tq_select on public.topic_questions for select to authenticated using (public.is_member(school_id));
create policy tq_insert on public.topic_questions for insert to authenticated with check (public.is_member(school_id) and created_by = auth.uid());
create policy tq_update on public.topic_questions for update to authenticated
  using (created_by = auth.uid() or public.is_admin(school_id)) with check (public.is_member(school_id));
create policy tq_delete on public.topic_questions for delete to authenticated using (created_by = auth.uid() or public.is_admin(school_id));
create or replace function public.tq_guard() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if new.school_id <> old.school_id or new.created_by is distinct from old.created_by then raise exception 'Not allowed'; end if;
  new.updated_at := now(); return new;
end $$;
drop trigger if exists tq_guard on public.topic_questions;
create trigger tq_guard before update on public.topic_questions for each row execute function public.tq_guard();
grant select, insert, update, delete on public.topic_questions to authenticated;
revoke all on public.topic_questions from anon;

-- Aircraft set up by a school (data card, weight and balance, performance). Everyone in the school can read; only admins can change.
create table if not exists public.aircraft (
  id          uuid primary key default gen_random_uuid(),
  school_id   uuid not null references public.schools(id) on delete cascade,
  data        jsonb not null check (jsonb_typeof(data) = 'object'),
  archived    boolean not null default false,
  created_by  uuid default auth.uid() references auth.users(id) on delete set null,
  updated_by  uuid default auth.uid(),
  created_at  timestamptz not null default now(),
  updated_at  timestamptz not null default now()
);
create index if not exists aircraft_school_idx on public.aircraft (school_id);
alter table public.aircraft enable row level security;
drop policy if exists ac_select on public.aircraft;
drop policy if exists ac_insert on public.aircraft;
drop policy if exists ac_update on public.aircraft;
drop policy if exists ac_delete on public.aircraft;
create policy ac_select on public.aircraft for select to authenticated using (public.is_member(school_id));
create policy ac_insert on public.aircraft for insert to authenticated with check (public.is_admin(school_id));
create policy ac_update on public.aircraft for update to authenticated using (public.is_admin(school_id)) with check (public.is_admin(school_id));
create policy ac_delete on public.aircraft for delete to authenticated using (public.is_admin(school_id));
create or replace function public.ac_guard() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if new.school_id <> old.school_id then raise exception 'An aircraft cannot be moved to another school'; end if;
  new.updated_at := now(); new.updated_by := auth.uid(); return new;
end $$;
drop trigger if exists ac_guard on public.aircraft;
create trigger ac_guard before update on public.aircraft for each row execute function public.ac_guard();
grant select, insert, update, delete on public.aircraft to authenticated;
revoke all on public.aircraft from anon;

-- Checkrides a school makes itself (extra mock orals or checkride flights). Everyone in the school can use them;
-- the person who made one, or an admin, can change or remove it. Progress rows can now point at them.
create table if not exists public.checkrides (
  id          uuid primary key default gen_random_uuid(),
  school_id   uuid not null references public.schools(id) on delete cascade,
  data        jsonb not null check (
                jsonb_typeof(data->'title') = 'string' and char_length(data->>'title') between 3 and 120
                and data->>'kind' in ('ground', 'flight')),
  archived    boolean not null default false,
  created_by  uuid default auth.uid() references auth.users(id) on delete set null,
  created_at  timestamptz not null default now(),
  updated_at  timestamptz not null default now()
);
create index if not exists checkrides_school_idx on public.checkrides (school_id);
alter table public.checkrides enable row level security;
drop policy if exists ck_select on public.checkrides;
drop policy if exists ck_insert on public.checkrides;
drop policy if exists ck_update on public.checkrides;
drop policy if exists ck_delete on public.checkrides;
create policy ck_select on public.checkrides for select to authenticated using (public.is_member(school_id));
create policy ck_insert on public.checkrides for insert to authenticated with check (public.is_member(school_id) and created_by = auth.uid());
create policy ck_update on public.checkrides for update to authenticated
  using (created_by = auth.uid() or public.is_admin(school_id)) with check (public.is_member(school_id));
create policy ck_delete on public.checkrides for delete to authenticated using (created_by = auth.uid() or public.is_admin(school_id));
create or replace function public.ck_guard() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if new.school_id <> old.school_id or new.created_by is distinct from old.created_by then raise exception 'Not allowed'; end if;
  new.updated_at := now(); return new;
end $$;
drop trigger if exists ck_guard on public.checkrides;
create trigger ck_guard before update on public.checkrides for each row execute function public.ck_guard();
grant select, insert, update, delete on public.checkrides to authenticated;
revoke all on public.checkrides from anon;
alter table public.progress drop constraint if exists progress_route_check;
alter table public.progress add constraint progress_route_check
  check (route ~ '^(r[1-6]f?|flight|c:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$');

-- Each instructor's own settings (for now: their custom quick-note chips). Readable by instructors at the same school, changeable only by the owner.
create table if not exists public.instructor_prefs (
  user_id     uuid primary key default auth.uid() references auth.users(id) on delete cascade,
  data        jsonb not null default '{}'::jsonb check (jsonb_typeof(data) = 'object' and pg_column_size(data) < 200000),
  updated_at  timestamptz not null default now()
);
alter table public.instructor_prefs enable row level security;
drop policy if exists ip_select on public.instructor_prefs;
drop policy if exists ip_insert on public.instructor_prefs;
drop policy if exists ip_update on public.instructor_prefs;
drop policy if exists ip_delete on public.instructor_prefs;
create or replace function public.shares_school(other uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from members a join members b on a.school_id = b.school_id where a.user_id = auth.uid() and b.user_id = other)
$$;
revoke all on function public.shares_school(uuid) from public, anon;
grant execute on function public.shares_school(uuid) to authenticated;
-- instructors at the same school can see each other's quick notes; only the owner can change them
create policy ip_select on public.instructor_prefs for select to authenticated using (user_id = auth.uid() or public.shares_school(user_id));
create policy ip_insert on public.instructor_prefs for insert to authenticated with check (user_id = auth.uid());
create policy ip_update on public.instructor_prefs for update to authenticated using (user_id = auth.uid()) with check (user_id = auth.uid());
create policy ip_delete on public.instructor_prefs for delete to authenticated using (user_id = auth.uid());
grant select, insert, update, delete on public.instructor_prefs to authenticated;
revoke all on public.instructor_prefs from anon;

-- Sharing with an end: share_until = { "<instructor id>": { "end": timestamptz or null, "lid": lesson id or null, "label": text } }.
-- A limited share stops on its own (checked by the database) once the end time passes or that lesson is marked done or credited.
alter table public.students add column if not exists share_until jsonb not null default '{}'::jsonb;
create or replace function public.share_ok(p_student uuid, p_until jsonb, p_uid uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select case when p_until is null or not (p_until ? p_uid::text) then true else
    coalesce((p_until->p_uid::text->>'end')::timestamptz > now(), true)
    and not coalesce((p_until->p_uid::text->>'lid') is not null and exists (
      select 1 from student_plans p where p.student_id = p_student
        and p.data->'L'->(p_until->p_uid::text->>'lid')->>'st' in ('done', 'credit')), false)
  end
$$;
revoke all on function public.share_ok(uuid, jsonb, uuid) from public, anon;
grant execute on function public.share_ok(uuid, jsonb, uuid) to authenticated;
create or replace function public.can_see_student(p_student uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select exists (
    select 1 from students s
    join members m on m.school_id = s.school_id and m.user_id = auth.uid()
    where s.id = p_student
      and (s.created_by = auth.uid() or s.shared_all or m.role = 'admin'
           or (auth.uid() = any(s.shared_with) and public.share_ok(s.id, s.share_until, auth.uid())))
  );
$$;
drop policy if exists students_select on public.students;
drop policy if exists students_update on public.students;
create policy students_select on public.students for select to authenticated using (
  public.is_admin(school_id)
  or (public.is_member(school_id) and (created_by = auth.uid() or shared_all
      or (auth.uid() = any(shared_with) and public.share_ok(id, share_until, auth.uid())))));
create policy students_update on public.students for update to authenticated
  using (public.is_admin(school_id)
         or (public.is_member(school_id) and (created_by = auth.uid() or shared_all
             or (auth.uid() = any(shared_with) and public.share_ok(id, share_until, auth.uid())))))
  with check (public.is_member(school_id));
-- only the primary instructor (or an admin) changes sharing; the primary changes only through hand_off_student
create or replace function public.students_guard() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if new.school_id <> old.school_id then raise exception 'A student cannot be moved to another school'; end if;
  if new.created_by is distinct from old.created_by and coalesce(current_setting('ckr.handoff', true), '') <> old.id::text then
    raise exception 'Use "Hand off" to change a student''s primary instructor';
  end if;
  if (new.shared_all <> old.shared_all or new.shared_with <> old.shared_with or new.archived <> old.archived
      or new.share_until is distinct from old.share_until)
     and not (old.created_by = auth.uid() or public.is_admin(old.school_id)) then
    raise exception 'Only the instructor who added this student, or a school admin, can change sharing';
  end if;
  return new;
end $$;
-- hand a student to another instructor at the same school (they become the primary instructor)
create or replace function public.hand_off_student(p_student uuid, p_to uuid, p_keep boolean) returns void
language plpgsql security definer set search_path = public as $$
declare s students;
begin
  select * into s from students where id = p_student;
  if s.id is null then raise exception 'Student not found'; end if;
  if not (s.created_by = auth.uid() or public.is_admin(s.school_id)) then raise exception 'Only the primary instructor or an admin can hand off a student'; end if;
  if not exists (select 1 from members where school_id = s.school_id and user_id = p_to) then raise exception 'That instructor isn''t at this school'; end if;
  if p_to = s.created_by then return; end if;
  perform set_config('ckr.handoff', s.id::text, true);
  update students set created_by = p_to,
    shared_with = (select coalesce(array_agg(distinct u), '{}') from unnest(array_remove(s.shared_with, p_to) || case when p_keep and s.created_by is not null then array[s.created_by] else '{}'::uuid[] end) u),
    share_until = (s.share_until - p_to::text) - coalesce(s.created_by::text, '')
  where id = s.id;
  perform set_config('ckr.handoff', '', true);
end $$;
revoke all on function public.hand_off_student(uuid, uuid, boolean) from public, anon;
grant execute on function public.hand_off_student(uuid, uuid, boolean) to authenticated;

-- Milestone board: every active student at the school with only what's needed to see upcoming milestones
-- (name, primary instructor, hold/availability/checkride date, and each lesson's status and date). No grades or notes.
create or replace function public.school_milestones(p_school uuid)
returns table (student_id uuid, name text, created_by uuid, info jsonb, syllabus_id uuid, lessons jsonb, plan_order jsonb, next jsonb, custom jsonb)
language sql stable security definer set search_path = public as $$
  select s.id, s.name, s.created_by,
    jsonb_build_object('hold', s.notes->'hold', 'holds', s.notes->'holds', 'avail', s.notes->'avail', 'ckrDate', s.notes->'ckrDate', 'mode', s.notes->'mode'),
    p.syllabus_id,
    coalesce((select jsonb_object_agg(e.k, jsonb_build_object('st', e.v->'st', 'date', e.v->'date', 'prior', e.v->'prior')) from jsonb_each(coalesce(p.data->'L', '{}'::jsonb)) e(k, v) where jsonb_typeof(e.v) = 'object'), '{}'::jsonb),
    p.data->'order', p.data->'next',
    coalesce((select jsonb_agg(c - 'items' - 'hours' - 'objective' - 'notes')
              from jsonb_array_elements(case when jsonb_typeof(p.data->'C') = 'array' then p.data->'C' else '[]'::jsonb end) c), '[]'::jsonb)
  from students s
  left join lateral (select sp.syllabus_id, sp.data from student_plans sp where sp.student_id = s.id order by sp.updated_at desc limit 1) p on true
  where s.school_id = p_school and not s.archived and public.is_member(p_school);
$$;
revoke all on function public.school_milestones(uuid) from public, anon;
grant execute on function public.school_milestones(uuid) to authenticated;

-- =====================================================================================
-- Clearing Turn 2.0
-- =====================================================================================

-- Part 1: an instructor's own version of a syllabus. owner = the instructor; the school's syllabi have no owner.
alter table public.syllabi add column if not exists owner uuid;
alter table public.syllabi add column if not exists based_on uuid;
drop policy if exists syllabi_insert on public.syllabi;
drop policy if exists syllabi_update on public.syllabi;
drop policy if exists syllabi_delete on public.syllabi;
create policy syllabi_insert on public.syllabi for insert to authenticated with check (
  (owner is null and public.can_edit_syllabus(school_id)) or (owner = auth.uid() and public.is_member(school_id)));
create policy syllabi_update on public.syllabi for update to authenticated
  using ((owner is null and public.can_edit_syllabus(school_id)) or owner = auth.uid())
  with check ((owner is null and public.can_edit_syllabus(school_id)) or (owner = auth.uid() and public.is_member(school_id)));
create policy syllabi_delete on public.syllabi for delete to authenticated using ((owner is null and public.is_admin(school_id)) or owner = auth.uid());
create or replace function public.syllabi_guard() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if new.school_id <> old.school_id then raise exception 'A syllabus cannot be moved to another school'; end if;
  if new.owner is distinct from old.owner then raise exception 'A syllabus cannot change owner'; end if;
  new.updated_at := now(); new.updated_by := auth.uid();
  return new;
end $$;

-- anyone who belongs to the school in any role (instructors, admins, and from 2.0 office and maintenance staff)
create or replace function public.is_staff(p_school uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from members where school_id = p_school and user_id = auth.uid());
$$;
revoke all on function public.is_staff(uuid) from public, anon;
grant execute on function public.is_staff(uuid) to authenticated;

-- Part 2: aircraft maintenance (tach, next 100-hour, annual) kept in its own column so editing the aircraft card never overwrites it.
alter table public.aircraft add column if not exists mx jsonb not null default '{}'::jsonb;
create or replace function public.set_aircraft_mx(p_id uuid, p_mx jsonb) returns jsonb
language plpgsql security definer set search_path = public as $$
declare v_school uuid; v_old jsonb; v_tach numeric; v_h100 numeric; v_ann date;
begin
  select school_id, mx into v_school, v_old from aircraft where id = p_id;
  if v_school is null or not public.is_staff(v_school) then raise exception 'Not allowed'; end if;
  if jsonb_typeof(p_mx) <> 'object' or length(p_mx::text) > 20000 then raise exception 'Bad maintenance data'; end if;
  v_tach := nullif(p_mx->>'tach', '')::numeric; v_h100 := nullif(p_mx->>'h100', '')::numeric; v_ann := nullif(p_mx->>'annual', '')::date;
  if v_tach is not null and (v_tach < 0 or v_tach > 99999) then raise exception 'Tach time must be between 0 and 99,999'; end if;
  if v_h100 is not null and (v_h100 < 0 or v_h100 > 99999) then raise exception 'The 100-hour tach must be between 0 and 99,999'; end if;
  if v_ann is not null and (v_ann < date '2000-01-01' or v_ann > current_date + 400) then raise exception 'Check the annual inspection date'; end if;
  update aircraft set mx = p_mx where id = p_id;
  return p_mx;
end $$;
revoke all on function public.set_aircraft_mx(uuid, jsonb) from public, anon;
grant execute on function public.set_aircraft_mx(uuid, jsonb) to authenticated;


-- students_guard again: also lets an instructor who is deleting their account take themselves off students shared with them
create or replace function public.students_guard() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if new.school_id <> old.school_id then raise exception 'A student cannot be moved to another school'; end if;
  if new.created_by is distinct from old.created_by and coalesce(current_setting('ckr.handoff', true), '') <> old.id::text then
    raise exception 'Use "Hand off" to change a student''s primary instructor';
  end if;
  if (new.shared_all <> old.shared_all or new.shared_with <> old.shared_with or new.archived <> old.archived
      or new.share_until is distinct from old.share_until)
     and not (old.created_by = auth.uid() or public.is_admin(old.school_id))
     and not (coalesce(current_setting('ckr.leaving', true), '') = auth.uid()::text and new.shared_with = array_remove(old.shared_with, auth.uid())
              and new.shared_all = old.shared_all and new.archived = old.archived and new.share_until is not distinct from old.share_until) then
    raise exception 'Only the instructor who added this student, or a school admin, can change sharing';
  end if;
  return new;
end $$;


-- when an account is deleted its questions and checkrides stay with the school (created_by becomes empty)
create or replace function public.tq_guard() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if new.school_id <> old.school_id or (new.created_by is distinct from old.created_by and new.created_by is not null) then raise exception 'Not allowed'; end if;
  new.updated_at := now(); return new;
end $$;
create or replace function public.ck_guard() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if new.school_id <> old.school_id or (new.created_by is distinct from old.created_by and new.created_by is not null) then raise exception 'Not allowed'; end if;
  new.updated_at := now(); return new;
end $$;

-- Part 2: delete my account. The instructor's students move to another admin (or instructor) at each school;
-- a school where they're the only member is deleted with them. The last admin of a school with other members must make someone else admin first.
create or replace function public.delete_my_account() returns void
language plpgsql security definer set search_path = public as $$
declare m record; st record; v_to uuid;
begin
  if auth.uid() is null then raise exception 'Not signed in'; end if;
  perform set_config('ckr.leaving', auth.uid()::text, true);
  for m in select * from members where user_id = auth.uid() loop
    if not exists (select 1 from members where school_id = m.school_id and user_id <> auth.uid()) then
      delete from schools where id = m.school_id;
      continue;
    end if;
    if m.role = 'admin' and not exists (select 1 from members where school_id = m.school_id and user_id <> auth.uid() and role = 'admin') then
      raise exception 'You are the only admin of a school with other instructors. Make someone else an admin first (School tab).';
    end if;
    select user_id into v_to from members where school_id = m.school_id and user_id <> auth.uid() order by (role = 'admin') desc, user_id limit 1;
    for st in select id from students where school_id = m.school_id and created_by = auth.uid() loop
      perform set_config('ckr.handoff', st.id::text, true);
      update students set created_by = v_to, shared_with = array_remove(shared_with, auth.uid()) where id = st.id;
    end loop;
    update students set shared_with = array_remove(shared_with, auth.uid()) where school_id = m.school_id and auth.uid() = any(shared_with);
  end loop;
  delete from instructor_prefs where user_id = auth.uid();
  delete from members where user_id = auth.uid();
  delete from auth.users where id = auth.uid();
end $$;
revoke all on function public.delete_my_account() from public, anon;
grant execute on function public.delete_my_account() to authenticated;

-- =====================================================================================
-- Part 3: student accounts. A student signs in with an invite link and only ever reads a separate, student-safe copy
-- of their own record (student_views). They never receive the students row, plans, progress, remarks or notes.
-- =====================================================================================
create table if not exists public.student_accounts (
  user_id    uuid primary key references auth.users(id) on delete cascade,
  student_id uuid not null unique references public.students(id) on delete cascade,
  school_id  uuid not null references public.schools(id) on delete cascade,
  created_at timestamptz not null default now()
);
create table if not exists public.student_invites (
  code       text primary key check (code ~ '^[A-Z0-9]{10,16}$'),
  student_id uuid not null references public.students(id) on delete cascade,
  school_id  uuid not null references public.schools(id) on delete cascade,
  created_by uuid default auth.uid(),
  created_at timestamptz not null default now(),
  expires_at timestamptz not null default now() + interval '7 days',
  used_by    uuid,
  used_at    timestamptz
);
create table if not exists public.student_views (
  student_id uuid primary key references public.students(id) on delete cascade,
  school_id  uuid not null references public.schools(id) on delete cascade,
  data       jsonb not null default '{}'::jsonb check (jsonb_typeof(data) = 'object' and length(data::text) < 400000),
  updated_at timestamptz not null default now(),
  updated_by uuid default auth.uid()
);
alter table public.student_accounts enable row level security;
alter table public.student_invites enable row level security;
alter table public.student_views enable row level security;

-- the student record this signed-in student account belongs to (null for instructors)
create or replace function public.my_student() returns uuid
language sql stable security definer set search_path = public as $$
  select student_id from student_accounts where user_id = auth.uid();
$$;
revoke all on function public.my_student() from public, anon;
grant execute on function public.my_student() to authenticated;
create or replace function public.student_school() returns uuid
language sql stable security definer set search_path = public as $$
  select school_id from student_accounts where user_id = auth.uid();
$$;
revoke all on function public.student_school() from public, anon;
grant execute on function public.student_school() to authenticated;

drop policy if exists sa_select on public.student_accounts;
drop policy if exists sa_delete on public.student_accounts;
create policy sa_select on public.student_accounts for select to authenticated using (user_id = auth.uid() or public.can_see_student(student_id));
create policy sa_delete on public.student_accounts for delete to authenticated using (public.can_see_student(student_id));
-- inserts only through redeem_student_invite

drop policy if exists si_select on public.student_invites;
drop policy if exists si_delete on public.student_invites;
create policy si_select on public.student_invites for select to authenticated using (public.can_see_student(student_id));
create policy si_delete on public.student_invites for delete to authenticated using (public.can_see_student(student_id));
-- inserts only through create_student_invite; redeemed only through redeem_student_invite

drop policy if exists sv_select on public.student_views;
drop policy if exists sv_insert on public.student_views;
drop policy if exists sv_update on public.student_views;
drop policy if exists sv_delete on public.student_views;
create policy sv_select on public.student_views for select to authenticated using (student_id = public.my_student() or public.can_see_student(student_id));
create policy sv_insert on public.student_views for insert to authenticated with check (public.can_see_student(student_id)
  and school_id = (select school_id from students where id = student_id));
create policy sv_update on public.student_views for update to authenticated using (public.can_see_student(student_id)) with check (public.can_see_student(student_id));
create policy sv_delete on public.student_views for delete to authenticated using (public.can_see_student(student_id));
grant select, insert, update, delete on public.student_views to authenticated;
grant select, delete on public.student_accounts, public.student_invites to authenticated;
revoke all on public.student_views, public.student_accounts, public.student_invites from anon;

-- an instructor who can see the student makes a one-time invite link, good for 7 days (older unused links for that student stop working)
create or replace function public.create_student_invite(p_student uuid) returns text
language plpgsql security definer set search_path = public as $$
declare v_code text; v_school uuid;
begin
  if not public.can_see_student(p_student) then raise exception 'Not allowed'; end if;
  select school_id into v_school from students where id = p_student;
  delete from student_invites where student_id = p_student and used_by is null;
  v_code := upper(substr(replace(gen_random_uuid()::text, '-', ''), 1, 12));
  insert into student_invites(code, student_id, school_id, created_by) values (v_code, p_student, v_school, auth.uid());
  return v_code;
end $$;
revoke all on function public.create_student_invite(uuid) from public, anon;
grant execute on function public.create_student_invite(uuid) to authenticated;

-- the student signs up and redeems the link: it works once, within 7 days, for an account that isn't an instructor's
create or replace function public.redeem_student_invite(p_code text) returns uuid
language plpgsql security definer set search_path = public as $$
declare i student_invites; v_code text := upper(regexp_replace(coalesce(p_code, ''), '[^A-Za-z0-9]', '', 'g'));
begin
  if auth.uid() is null then raise exception 'Sign in first'; end if;
  select * into i from student_invites where code = v_code for update;
  if i.code is null then raise exception 'That invite link isn''t valid. Ask your instructor for a new one.'; end if;
  if i.used_by is not null and i.used_by <> auth.uid() then raise exception 'That invite link has already been used. Ask your instructor for a new one.'; end if;
  if i.expires_at < now() then raise exception 'That invite link has expired (they last 7 days). Ask your instructor for a new one.'; end if;
  if exists (select 1 from members where user_id = auth.uid()) then raise exception 'This is an instructor account. Sign up with a different email for the student app.'; end if;
  if exists (select 1 from student_accounts where student_id = i.student_id and user_id <> auth.uid()) then raise exception 'This student already has an account. Ask your instructor if you need it reset.'; end if;
  if exists (select 1 from student_accounts where user_id = auth.uid() and student_id <> i.student_id) then raise exception 'This account is already linked to another student record.'; end if;
  insert into student_accounts(user_id, student_id, school_id) values (auth.uid(), i.student_id, i.school_id) on conflict (user_id) do nothing;
  update student_invites set used_by = auth.uid(), used_at = now() where code = v_code;
  return i.student_id;
end $$;
revoke all on function public.redeem_student_invite(text) from public, anon;
grant execute on function public.redeem_student_invite(text) to authenticated;

-- an instructor account can never also be a student account
create or replace function public.members_no_student() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if exists (select 1 from student_accounts where user_id = new.user_id) then raise exception 'This is a student account. Instructors need their own account.'; end if;
  return new;
end $$;
drop trigger if exists members_no_student on public.members;
create trigger members_no_student before insert on public.members for each row execute function public.members_no_student();

-- =====================================================================================
-- Part 4: instructor resources per topic, and the document library (files in Supabase Storage bucket "docs")
-- =====================================================================================
create table if not exists public.resources (
  id         uuid primary key default gen_random_uuid(),
  school_id  uuid not null references public.schools(id) on delete cascade,
  owner      uuid default auth.uid() references auth.users(id) on delete set null,
  topic      text not null check (char_length(topic) between 1 and 60),
  scope      text not null default 'mine' check (scope in ('mine', 'school', 'student')),
  student_id uuid references public.students(id) on delete cascade,
  url        text check (url is null or (url ~* '^https?://' and char_length(url) <= 500)),
  doc_id     uuid,
  title      text not null default '' check (char_length(title) <= 120),
  created_at timestamptz not null default now(),
  check (url is not null or doc_id is not null),
  check ((scope = 'student') = (student_id is not null))
);
create index if not exists resources_school_idx on public.resources (school_id, topic);
create table if not exists public.documents (
  id         uuid primary key default gen_random_uuid(),
  school_id  uuid not null references public.schools(id) on delete cascade,
  owner      uuid default auth.uid() references auth.users(id) on delete set null,
  name       text not null check (char_length(name) between 1 and 120),
  folder     text not null default '' check (char_length(folder) <= 80),
  rating     text not null default 'private' check (rating in ('private', 'instrument', 'commercial', 'cfi', 'any')),
  aircraft   text not null default '' check (char_length(aircraft) <= 80),
  shared     boolean not null default false,
  path       text not null unique check (char_length(path) <= 300),
  size_bytes bigint not null default 0 check (size_bytes between 0 and 52428800),
  created_at timestamptz not null default now()
);
create index if not exists documents_school_idx on public.documents (school_id);
alter table public.resources enable row level security;
alter table public.documents enable row level security;

-- students read their school's resources that are their instructor's, school-wide, or just for them; links only, never notes
drop policy if exists res_select on public.resources;
drop policy if exists res_insert on public.resources;
drop policy if exists res_update on public.resources;
drop policy if exists res_delete on public.resources;
create policy res_select on public.resources for select to authenticated using (
  public.is_member(school_id)
  or (school_id = public.student_school() and (scope in ('mine', 'school') or student_id = public.my_student())));
create policy res_insert on public.resources for insert to authenticated with check (
  public.is_member(school_id) and owner = auth.uid() and (scope <> 'school' or public.can_edit_syllabus(school_id))
  and (student_id is null or public.can_see_student(student_id)));
create policy res_update on public.resources for update to authenticated using (owner = auth.uid() or public.is_admin(school_id)) with check (public.is_member(school_id));
create policy res_delete on public.resources for delete to authenticated using (owner = auth.uid() or public.is_admin(school_id));
grant select, insert, update, delete on public.resources to authenticated;

-- documents: staff see all of the school's; students only shared ones (rating and aircraft are filtered in the app)
drop policy if exists doc_select on public.documents;
drop policy if exists doc_insert on public.documents;
drop policy if exists doc_update on public.documents;
drop policy if exists doc_delete on public.documents;
create policy doc_select on public.documents for select to authenticated using (public.is_member(school_id) or (shared and school_id = public.student_school()));
create policy doc_insert on public.documents for insert to authenticated with check (public.is_member(school_id) and owner = auth.uid());
create policy doc_update on public.documents for update to authenticated using (owner = auth.uid() or public.is_admin(school_id)) with check (public.is_member(school_id));
create policy doc_delete on public.documents for delete to authenticated using (owner = auth.uid() or public.is_admin(school_id));
grant select, insert, update, delete on public.documents to authenticated;
revoke all on public.resources, public.documents from anon;

-- Storage: a private bucket; the database decides who may read each file. Files live at <school id>/<uuid>-<name>.pdf
do $$ begin
  if exists (select 1 from information_schema.schemata where schema_name = 'storage') then
    insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
      values ('docs', 'docs', false, 52428800, array['application/pdf']) on conflict (id) do nothing;
    execute 'drop policy if exists docs_read on storage.objects';
    execute 'drop policy if exists docs_write on storage.objects';
    execute 'drop policy if exists docs_delete on storage.objects';
    execute $p$create policy docs_read on storage.objects for select to authenticated using (bucket_id = 'docs' and exists (
      select 1 from public.documents d where d.path = objects.name and (public.is_member(d.school_id) or (d.shared and d.school_id = public.student_school()))))$p$;
    execute $p$create policy docs_write on storage.objects for insert to authenticated with check (bucket_id = 'docs' and public.is_member((split_part(objects.name, '/', 1))::uuid))$p$;
    execute $p$create policy docs_delete on storage.objects for delete to authenticated using (bucket_id = 'docs' and exists (
      select 1 from public.documents d where d.path = objects.name and (d.owner = auth.uid() or public.is_admin(d.school_id))))$p$;
  end if;
exception when others then
  raise warning 'Clearing Turn: could not set up the docs storage bucket automatically (%). Create a private bucket named docs in Storage, then run this file again.', sqlerrm;
end $$;
-- how much of the free 1 GB the school's documents use
create or replace function public.docs_usage(p_school uuid) returns bigint
language sql stable security definer set search_path = public as $$
  select case when public.is_member(p_school) then coalesce(sum(size_bytes), 0) else 0 end from documents where school_id = p_school;
$$;
revoke all on function public.docs_usage(uuid) from public, anon;
grant execute on function public.docs_usage(uuid) to authenticated;

-- =====================================================================================
-- Part 5: at-home practice. Students save their own practice results; instructors who can see the student read them.
-- Practice never feeds any grade or score.
-- =====================================================================================
create table if not exists public.practice_results (
  id         uuid primary key default gen_random_uuid(),
  student_id uuid not null references public.students(id) on delete cascade,
  school_id  uuid not null references public.schools(id) on delete cascade,
  user_id    uuid default auth.uid(),
  topics     text[] not null default '{}',
  right_n    int not null check (right_n between 0 and 50),
  total_n    int not null check (total_n between 1 and 50),
  at         timestamptz not null default now()
);
create index if not exists practice_student_idx on public.practice_results (student_id, at desc);
alter table public.practice_results enable row level security;
drop policy if exists pr_select on public.practice_results;
drop policy if exists pr_insert on public.practice_results;
create policy pr_select on public.practice_results for select to authenticated using (student_id = public.my_student() or public.can_see_student(student_id));
create policy pr_insert on public.practice_results for insert to authenticated with check (student_id = public.my_student() and school_id = public.student_school() and user_id = auth.uid() and right_n <= total_n);
grant select, insert on public.practice_results to authenticated;
revoke all on public.practice_results from anon;

-- =====================================================================================
-- Part 6: office and maintenance staff.
-- Office: roster, dates, hours, documents checklist, prospects, open flights. Never grades, remarks, notes, the
-- syllabus or lesson details (they read only the safe summary instructors' devices publish to office_views).
-- Maintenance: the Aircraft tab only. No billing anywhere.
-- =====================================================================================
alter table public.members drop constraint if exists members_role_check;
alter table public.members add constraint members_role_check check (role in ('admin', 'instructor', 'office', 'maintenance'));

-- "member" now means someone who teaches (admin or instructor). Every instructor-data rule uses it, so office and
-- maintenance accounts are locked out of students, plans, grades, remarks, syllabi, question banks and documents.
create or replace function public.is_member(p_school uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from members where school_id = p_school and user_id = auth.uid() and role in ('admin', 'instructor'));
$$;
create or replace function public.is_office(p_school uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from members where school_id = p_school and user_id = auth.uid() and role in ('admin', 'office'));
$$;
revoke all on function public.is_office(uuid) from public, anon;
grant execute on function public.is_office(uuid) to authenticated;
create or replace function public.can_see_student(p_student uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select exists (
    select 1 from students s
    join members m on m.school_id = s.school_id and m.user_id = auth.uid() and m.role in ('admin', 'instructor')
    where s.id = p_student
      and (s.created_by = auth.uid() or s.shared_all or m.role = 'admin'
           or (auth.uid() = any(s.shared_with) and public.share_ok(s.id, s.share_until, auth.uid())))
  );
$$;
-- everyone at the school sees the school, the staff list and the fleet
drop policy if exists schools_select on public.schools;
create policy schools_select on public.schools for select to authenticated using (public.is_staff(id));
drop policy if exists members_select on public.members;
create policy members_select on public.members for select to authenticated using (public.is_staff(school_id));
drop policy if exists ac_select on public.aircraft;
create policy ac_select on public.aircraft for select to authenticated using (public.is_staff(school_id));
-- tach and inspections: instructors, admins and maintenance (office reads only)
create or replace function public.set_aircraft_mx(p_id uuid, p_mx jsonb) returns jsonb
language plpgsql security definer set search_path = public as $$
declare a aircraft; t numeric;
begin
  select * into a from aircraft where id = p_id;
  if not found or not exists (select 1 from members where school_id = a.school_id and user_id = auth.uid() and role in ('admin', 'instructor', 'maintenance')) then raise exception 'Not allowed'; end if;
  if jsonb_typeof(p_mx) <> 'object' or length(p_mx::text) > 20000 then raise exception 'Maintenance data is too large'; end if;
  t := nullif(p_mx->>'tach', '')::numeric;
  if t is not null and (t < 0 or t > 99999) then raise exception 'Tach time must be between 0 and 99,999'; end if;
  update aircraft set mx = p_mx where id = p_id;
  return p_mx;
end $$;
revoke all on function public.set_aircraft_mx(uuid, jsonb) from public, anon;
grant execute on function public.set_aircraft_mx(uuid, jsonb) to authenticated;
-- a student account can't also hold a staff role
create or replace function public.share_targets_ok() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if new.shared_with is not null and exists (select 1 from unnest(new.shared_with) u where not exists (
      select 1 from members m where m.school_id = new.school_id and m.user_id = u and m.role in ('admin', 'instructor'))) then
    raise exception 'Students can only be shared with instructors';
  end if;
  if not exists (select 1 from members m where m.school_id = new.school_id and m.user_id = new.created_by and m.role in ('admin', 'instructor')) and new.created_by is not null then
    raise exception 'A student''s instructor must be an instructor at the school';
  end if;
  return new;
end $$;
drop trigger if exists students_share_targets on public.students;
create trigger students_share_targets before insert or update of shared_with, created_by on public.students for each row execute function public.share_targets_ok();

-- the office summary instructors' devices publish (status, % complete, next milestone, a green/yellow/red line from
-- grades only, dates, hours). Never grades, remarks or notes.
create table if not exists public.office_views (
  student_id uuid primary key references public.students(id) on delete cascade,
  school_id  uuid not null references public.schools(id) on delete cascade,
  data       jsonb not null default '{}' check (length(data::text) <= 20000),
  updated_at timestamptz not null default now(),
  updated_by uuid default auth.uid()
);
alter table public.office_views enable row level security;
drop policy if exists ov_select on public.office_views;
drop policy if exists ov_write on public.office_views;
drop policy if exists ov_update on public.office_views;
drop policy if exists ov_delete on public.office_views;
create policy ov_select on public.office_views for select to authenticated using (public.is_office(school_id) or public.can_see_student(student_id));
create policy ov_write on public.office_views for insert to authenticated with check (public.can_see_student(student_id) and school_id = (select school_id from students where id = student_id));
create policy ov_update on public.office_views for update to authenticated using (public.can_see_student(student_id)) with check (public.can_see_student(student_id) and school_id = (select school_id from students where id = student_id));
create policy ov_delete on public.office_views for delete to authenticated using (public.can_see_student(student_id));
grant select, insert, update, delete on public.office_views to authenticated;
revoke all on public.office_views from anon;

-- the office's roster: only the safe columns of every active student, plus the published summary
drop function if exists public.office_roster(uuid);
create or replace function public.office_roster(p_school uuid) returns table (student_id uuid, name text, instructor uuid, shared_with uuid[], created_at timestamptz,
  last_at timestamptz, docs jsonb, hold jsonb, ckr_date jsonb, summary jsonb, summary_at timestamptz, independent boolean)
language sql stable security definer set search_path = public as $$
  select s.id, s.name, s.created_by, s.shared_with, s.created_at, s.last_at, coalesce(s.notes->'docs', '{}'::jsonb),
         case when s.notes->'hold'->>'on' = 'true' then jsonb_build_object('on', true, 'back', s.notes->'hold'->'back') else null end,
         s.notes->'ckrDate', v.data, v.updated_at, coalesce((s.notes->>'indep')::boolean, false)
  from students s left join office_views v on v.student_id = s.id
  where s.school_id = p_school and not s.archived and public.is_office(p_school);
$$;
revoke all on function public.office_roster(uuid) from public, anon;
grant execute on function public.office_roster(uuid) to authenticated;

-- documents checklist (student certificate, medical, ID, TSA proof of citizenship...): office and instructors tick it.
-- Stored in the student's notes under docs, changed only through this function so the office never touches anything else.
create or replace function public.set_student_docs(p_student uuid, p_docs jsonb) returns jsonb
language plpgsql security definer set search_path = public as $$
declare sc uuid;
begin
  select school_id into sc from students where id = p_student;
  if sc is null or not (public.is_office(sc) or public.can_see_student(p_student)) then raise exception 'Not allowed'; end if;
  if jsonb_typeof(p_docs) <> 'object' or jsonb_typeof(coalesce(p_docs->'items', '[]'::jsonb)) <> 'array' or length(p_docs::text) > 8000 then raise exception 'That checklist is too large'; end if;
  update students set notes = jsonb_set(coalesce(notes, '{}'::jsonb), '{docs}', p_docs) where id = p_student;
  return p_docs;
end $$;
revoke all on function public.set_student_docs(uuid, jsonb) from public, anon;
grant execute on function public.set_student_docs(uuid, jsonb) to authenticated;

-- instructor availability: capacity, day/time blocks (preferred / only if needed / not available), shortest flight
-- worth coming in for, and what they want (more students, checkrides, discovery flights...)
create table if not exists public.availability (
  user_id    uuid not null references auth.users(id) on delete cascade,
  school_id  uuid not null references public.schools(id) on delete cascade,
  data       jsonb not null default '{}' check (length(data::text) <= 8000),
  updated_at timestamptz not null default now(),
  primary key (user_id, school_id)
);
alter table public.availability enable row level security;
drop policy if exists av_select on public.availability;
drop policy if exists av_write on public.availability;
drop policy if exists av_update on public.availability;
drop policy if exists av_delete on public.availability;
create policy av_select on public.availability for select to authenticated using (public.is_staff(school_id));
create policy av_write on public.availability for insert to authenticated with check (user_id = auth.uid() and public.is_member(school_id));
create policy av_update on public.availability for update to authenticated using (user_id = auth.uid()) with check (user_id = auth.uid() and public.is_member(school_id));
create policy av_delete on public.availability for delete to authenticated using (user_id = auth.uid() or public.is_admin(school_id));
grant select, insert, update, delete on public.availability to authenticated;

-- prospects (discovery flight intake). Office and admins manage them; instructors see the ones handed to them.
create table if not exists public.prospects (
  id         uuid primary key default gen_random_uuid(),
  school_id  uuid not null references public.schools(id) on delete cascade,
  name       text not null check (char_length(name) between 1 and 60),
  phone      text not null default '' check (char_length(phone) <= 30),
  email      text not null default '' check (char_length(email) <= 120),
  goal       text not null default '' check (char_length(goal) <= 200),
  times      text not null default '' check (char_length(times) <= 200),
  source     text not null default '' check (char_length(source) <= 60),
  status     text not null default 'new' check (status in ('new', 'contacted', 'booked', 'flown', 'converted', 'closed')),
  next_at    date,
  notes      text not null default '' check (char_length(notes) <= 1000),
  instructor uuid references auth.users(id) on delete set null,
  student_id uuid references public.students(id) on delete set null,
  created_by uuid default auth.uid(),
  created_at timestamptz not null default now()
);
alter table public.prospects enable row level security;
drop policy if exists pp_select on public.prospects;
drop policy if exists pp_insert on public.prospects;
drop policy if exists pp_update on public.prospects;
drop policy if exists pp_delete on public.prospects;
create policy pp_select on public.prospects for select to authenticated using (public.is_office(school_id) or (instructor = auth.uid() and public.is_member(school_id)));
create policy pp_insert on public.prospects for insert to authenticated with check (public.is_office(school_id) and student_id is null);
create policy pp_update on public.prospects for update to authenticated using (public.is_office(school_id)) with check (public.is_office(school_id));
create policy pp_delete on public.prospects for delete to authenticated using (public.is_office(school_id));
grant select, insert, update, delete on public.prospects to authenticated;

-- one-tap convert: makes the student under the chosen instructor (office can't create students directly)
create or replace function public.convert_prospect(p_id uuid, p_instructor uuid) returns uuid
language plpgsql security definer set search_path = public as $$
declare p prospects; sid uuid;
begin
  select * into p from prospects where id = p_id;
  if not found or not public.is_office(p.school_id) then raise exception 'Not allowed'; end if;
  if p.student_id is not null then return p.student_id; end if;
  if not exists (select 1 from members where school_id = p.school_id and user_id = p_instructor and role in ('admin', 'instructor')) then raise exception 'Pick an instructor at this school'; end if;
  insert into students (school_id, created_by, name, goal) values (p.school_id, p_instructor, p.name, '') returning id into sid;
  update prospects set student_id = sid, status = 'converted', instructor = p_instructor where id = p_id;
  return sid;
end $$;
revoke all on function public.convert_prospect(uuid, uuid) from public, anon;
grant execute on function public.convert_prospect(uuid, uuid) to authenticated;

-- open flights board: the office posts a flight; the first instructor to Accept gets it
create table if not exists public.flight_requests (
  id          uuid primary key default gen_random_uuid(),
  school_id   uuid not null references public.schools(id) on delete cascade,
  kind        text not null default 'lesson' check (kind in ('discovery', 'lesson', 'checkride', 'stage', 'other')),
  who         text not null check (char_length(who) between 1 and 60),
  student_id  uuid references public.students(id) on delete set null,
  prospect_id uuid references public.prospects(id) on delete set null,
  day         date not null,
  start_time  text not null default '' check (start_time ~ '^([01][0-9]|2[0-3]):[0-5][0-9]$' or start_time = ''),
  hours       numeric not null default 1.5 check (hours > 0 and hours <= 12),
  aircraft    text not null default '' check (char_length(aircraft) <= 20),
  notes       text not null default '' check (char_length(notes) <= 300),
  status      text not null default 'open' check (status in ('open', 'taken', 'cancelled')),
  taken_by    uuid references auth.users(id) on delete set null,
  taken_at    timestamptz,
  created_by  uuid default auth.uid(),
  created_at  timestamptz not null default now()
);
alter table public.flight_requests enable row level security;
drop policy if exists fr_select on public.flight_requests;
drop policy if exists fr_insert on public.flight_requests;
drop policy if exists fr_update on public.flight_requests;
drop policy if exists fr_delete on public.flight_requests;
create policy fr_select on public.flight_requests for select to authenticated using (public.is_office(school_id) or public.is_member(school_id));
create policy fr_insert on public.flight_requests for insert to authenticated with check (public.is_office(school_id) and status = 'open' and taken_by is null);
create policy fr_update on public.flight_requests for update to authenticated using (public.is_office(school_id)) with check (public.is_office(school_id));
create policy fr_delete on public.flight_requests for delete to authenticated using (public.is_office(school_id));
grant select, insert, update, delete on public.flight_requests to authenticated;
revoke all on public.availability, public.prospects, public.flight_requests from anon;

create or replace function public.accept_flight(p_id uuid) returns public.flight_requests
language plpgsql security definer set search_path = public as $$
declare f flight_requests;
begin
  select * into f from flight_requests where id = p_id for update;
  if not found or not public.is_member(f.school_id) then raise exception 'Not allowed'; end if;
  if f.status <> 'open' then raise exception 'Someone already took that flight.'; end if;
  update flight_requests set status = 'taken', taken_by = auth.uid(), taken_at = now() where id = p_id returning * into f;
  return f;
end $$;
revoke all on function public.accept_flight(uuid) from public, anon;
grant execute on function public.accept_flight(uuid) to authenticated;
-- instructors' saved preferences (certificate, signature) are for instructors only
create or replace function public.shares_school(other uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from members a join members b on a.school_id = b.school_id where a.user_id = auth.uid() and a.role in ('admin', 'instructor') and b.user_id = other)
$$;
-- instructors keep their own prospects too (Students tab); office hands discovery callers to an instructor
drop policy if exists pp_insert on public.prospects;
drop policy if exists pp_update on public.prospects;
create policy pp_insert on public.prospects for insert to authenticated with check (student_id is null and (public.is_office(school_id) or (public.is_member(school_id) and instructor = auth.uid())));
create policy pp_update on public.prospects for update to authenticated using (public.is_office(school_id) or (instructor = auth.uid() and public.is_member(school_id)))
  with check (public.is_office(school_id) or (instructor = auth.uid() and public.is_member(school_id)));
create or replace function public.convert_prospect(p_id uuid, p_instructor uuid) returns uuid
language plpgsql security definer set search_path = public as $$
declare p prospects; sid uuid;
begin
  select * into p from prospects where id = p_id;
  if not found or not (public.is_office(p.school_id) or (p.instructor = auth.uid() and p_instructor = auth.uid() and public.is_member(p.school_id))) then raise exception 'Not allowed'; end if;
  if p.student_id is not null then return p.student_id; end if;
  if not exists (select 1 from members where school_id = p.school_id and user_id = p_instructor and role in ('admin', 'instructor')) then raise exception 'Pick an instructor at this school'; end if;
  insert into students (school_id, created_by, name, goal) values (p.school_id, p_instructor, p.name, '') returning id into sid;
  update prospects set student_id = sid, status = 'converted', instructor = p_instructor where id = p_id;
  return sid;
end $$;
revoke all on function public.convert_prospect(uuid, uuid) from public, anon;
grant execute on function public.convert_prospect(uuid, uuid) to authenticated;
-- office staff can log tach and inspections too
create or replace function public.set_aircraft_mx(p_id uuid, p_mx jsonb) returns jsonb
language plpgsql security definer set search_path = public as $$
declare a aircraft; t numeric;
begin
  select * into a from aircraft where id = p_id;
  if not found or not public.is_staff(a.school_id) then raise exception 'Not allowed'; end if;
  if jsonb_typeof(p_mx) <> 'object' or length(p_mx::text) > 20000 then raise exception 'Maintenance data is too large'; end if;
  t := nullif(p_mx->>'tach', '')::numeric;
  if t is not null and (t < 0 or t > 99999) then raise exception 'Tach time must be between 0 and 99,999'; end if;
  update aircraft set mx = p_mx where id = p_id;
  return p_mx;
end $$;
revoke all on function public.set_aircraft_mx(uuid, jsonb) from public, anon;
grant execute on function public.set_aircraft_mx(uuid, jsonb) to authenticated;

-- =====================================================================================
-- Part 7: holds, combined roles, removing/reinstating staff, squawks, school settings.
-- Nothing is ever put on hold automatically. Instructors request holds; office/owners (and maintenance for
-- maintenance holds) place and lift them. Every hold keeps who placed and lifted it, and when.
-- =====================================================================================
alter table public.members add column if not exists also text[] not null default '{}';
alter table public.members add column if not exists active boolean not null default true;
alter table public.members drop constraint if exists members_also_check;
alter table public.members add constraint members_also_check check (also <@ array['instructor', 'office', 'maintenance']::text[]);
alter table public.schools add column if not exists settings jsonb not null default '{}'::jsonb;
alter table public.schools drop constraint if exists schools_settings_size;
alter table public.schools add constraint schools_settings_size check (length(settings::text) <= 20000);

create or replace function public.has_role(p_school uuid, p_role text) returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from members where school_id = p_school and user_id = auth.uid() and active
    and (role = 'admin' or role = p_role or p_role = any(also)));
$$;
create or replace function public.is_admin(p_school uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from members where school_id = p_school and user_id = auth.uid() and role = 'admin' and active);
$$;
create or replace function public.is_member(p_school uuid) returns boolean
language sql stable security definer set search_path = public as $$ select public.has_role(p_school, 'instructor'); $$;
create or replace function public.is_office(p_school uuid) returns boolean
language sql stable security definer set search_path = public as $$ select public.has_role(p_school, 'office'); $$;
create or replace function public.is_maint(p_school uuid) returns boolean
language sql stable security definer set search_path = public as $$ select public.has_role(p_school, 'maintenance'); $$;
create or replace function public.is_staff(p_school uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from members where school_id = p_school and user_id = auth.uid() and active);
$$;
revoke all on function public.has_role(uuid, text), public.is_maint(uuid) from public, anon;
grant execute on function public.has_role(uuid, text), public.is_maint(uuid) to authenticated;
create or replace function public.can_see_student(p_student uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select exists (
    select 1 from students s
    join members m on m.school_id = s.school_id and m.user_id = auth.uid() and m.active and (m.role in ('admin', 'instructor') or 'instructor' = any(m.also))
    where s.id = p_student
      and (s.created_by = auth.uid() or s.shared_all or m.role = 'admin'
           or (auth.uid() = any(s.shared_with) and public.share_ok(s.id, s.share_until, auth.uid())))
  );
$$;
create or replace function public.shares_school(other uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from members a join members b on a.school_id = b.school_id where a.user_id = auth.uid() and a.active
    and (a.role in ('admin', 'instructor') or 'instructor' = any(a.also)) and b.user_id = other)
$$;
create or replace function public.share_targets_ok() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if new.shared_with is not null and exists (select 1 from unnest(new.shared_with) u where not exists (
      select 1 from members m where m.school_id = new.school_id and m.user_id = u and (m.role in ('admin', 'instructor') or 'instructor' = any(m.also)))) then
    raise exception 'Students can only be shared with instructors';
  end if;
  if new.created_by is not null and not exists (select 1 from members m where m.school_id = new.school_id and m.user_id = new.created_by and (m.role in ('admin', 'instructor') or 'instructor' = any(m.also))) then
    raise exception 'A student''s instructor must be an instructor at the school';
  end if;
  return new;
end $$;
-- you can always see your own membership (so a removed instructor gets a clear message)
drop policy if exists members_select on public.members;
create policy members_select on public.members for select to authenticated using (public.is_staff(school_id) or user_id = auth.uid());
-- only an admin changes roles, extra roles or whether someone is active; nobody removes the last active admin
create or replace function public.members_guard() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if tg_op = 'UPDATE' then
    if new.school_id <> old.school_id or new.user_id <> old.user_id then raise exception 'Not allowed'; end if;
    -- (auth.uid() is null only when the database owner runs schema.sql in the SQL editor: app users always have one)
    if (new.role <> old.role or new.can_edit_syllabus <> old.can_edit_syllabus or new.also is distinct from old.also or new.active <> old.active) and auth.uid() is not null and not public.is_admin(old.school_id) then
      raise exception 'Only an admin can change roles, access or syllabus permissions';
    end if;
    if new.user_id = auth.uid() and new.active = false and old.active then raise exception 'You can''t remove yourself. Use Leave school instead.'; end if;
    if new.display_name is distinct from old.display_name then
      new.display_name := btrim(regexp_replace(regexp_replace(coalesce(new.display_name, ''), '[[:cntrl:]<>]', '', 'g'), '\s+', ' ', 'g'));
      if char_length(new.display_name) < 2 then raise exception 'A name needs at least 2 characters'; end if;
      if new.user_id <> auth.uid() and not public.is_admin(old.school_id) then raise exception 'Only an admin can rename another instructor'; end if;
    end if;
    if old.role = 'admin' and old.active and (new.role <> 'admin' or not new.active)
       and (select count(*) from members where school_id = old.school_id and role = 'admin' and active) <= 1 then
      raise exception 'A school needs at least one admin';
    end if;
    return new;
  end if;
  if old.role = 'admin' and old.active and (select count(*) from members where school_id = old.school_id and role = 'admin' and active) <= 1
     and exists (select 1 from members where school_id = old.school_id and user_id <> old.user_id) then
    raise exception 'A school needs at least one admin';
  end if;
  return old;
end $$;
-- a school starts with the creator as admin who also teaches; the kind of operation picks the features
create or replace function public.create_school(p_name text, p_display text) returns public.schools
language plpgsql security definer set search_path = public as $$
declare s schools;
begin
  if auth.uid() is null then raise exception 'Sign in first'; end if;
  if exists (select 1 from student_accounts where user_id = auth.uid()) then raise exception 'This is a student account. Instructors need their own account.'; end if;
  insert into schools (name, created_by) values (trim(p_name), auth.uid()) returning * into s;
  insert into members (school_id, user_id, role, display_name, also) values (s.id, auth.uid(), 'admin', coalesce(trim(p_display), ''), array['instructor']);
  return s;
end $$;
revoke all on function public.create_school(text, text) from public, anon;
grant execute on function public.create_school(text, text) to authenticated;
-- existing admins keep teaching as before
update public.members set also = array_append(also, 'instructor') where role = 'admin' and not ('instructor' = any(also)) and not exists (select 1 from schools s where s.id = school_id and s.settings ? 'kind');

-- tach anyone at the school can log; inspections, due dates and holds only maintenance, office or admins
create or replace function public.set_aircraft_mx(p_id uuid, p_mx jsonb) returns jsonb
language plpgsql security definer set search_path = public as $$
declare a aircraft; t numeric; free text[] := array['tach', 'log', 'lastFlight'];
begin
  select * into a from aircraft where id = p_id;
  if not found or not public.is_staff(a.school_id) then raise exception 'Not allowed'; end if;
  if jsonb_typeof(p_mx) <> 'object' or length(p_mx::text) > 30000 then raise exception 'Maintenance data is too large'; end if;
  if not public.is_maint(a.school_id) and (p_mx - free) is distinct from (coalesce(a.mx, '{}'::jsonb) - free) then
    raise exception 'Only maintenance can change inspections. You can still log tach.';
  end if;
  t := nullif(p_mx->>'tach', '')::numeric;
  if t is not null and (t < 0 or t > 99999) then raise exception 'Tach time must be between 0 and 99,999'; end if;
  update aircraft set mx = p_mx where id = p_id;
  return p_mx;
end $$;
revoke all on function public.set_aircraft_mx(uuid, jsonb) from public, anon;
grant execute on function public.set_aircraft_mx(uuid, jsonb) to authenticated;

-- aircraft holds (their rows are the history)
create table if not exists public.aircraft_holds (
  id          uuid primary key default gen_random_uuid(),
  school_id   uuid not null references public.schools(id) on delete cascade,
  aircraft_id uuid not null references public.aircraft(id) on delete cascade,
  kind        text not null default 'other' check (kind in ('checkride', 'maintenance', 'other')),
  reason      text not null default '' check (char_length(reason) <= 200),
  student_id  uuid references public.students(id) on delete set null,
  starts      date not null default current_date,
  ends        date,
  lifted      boolean not null default false,
  placed_by   uuid default auth.uid(),
  placed_at   timestamptz not null default now(),
  lifted_by   uuid,
  lifted_at   timestamptz,
  request_id  uuid,
  check (ends is null or ends >= starts)
);
alter table public.aircraft_holds enable row level security;
drop policy if exists ah_select on public.aircraft_holds;
drop policy if exists ah_insert on public.aircraft_holds;
drop policy if exists ah_update on public.aircraft_holds;
create policy ah_select on public.aircraft_holds for select to authenticated using (public.is_staff(school_id));
create policy ah_insert on public.aircraft_holds for insert to authenticated with check ((public.is_office(school_id) or (public.is_maint(school_id) and kind = 'maintenance'))
  and placed_by = auth.uid() and not lifted and aircraft_id in (select id from aircraft where school_id = aircraft_holds.school_id));
create policy ah_update on public.aircraft_holds for update to authenticated using (public.is_office(school_id) or (public.is_maint(school_id) and kind = 'maintenance'))
  with check (public.is_office(school_id) or (public.is_maint(school_id) and kind = 'maintenance'));
grant select, insert, update on public.aircraft_holds to authenticated;
revoke all on public.aircraft_holds from anon;

-- hold requests: an instructor asks; the office/owner (or maintenance for maintenance holds) decides; the instructor is told either way
create table if not exists public.hold_requests (
  id          uuid primary key default gen_random_uuid(),
  school_id   uuid not null references public.schools(id) on delete cascade,
  target      text not null check (target in ('aircraft', 'student')),
  aircraft_id uuid references public.aircraft(id) on delete cascade,
  student_id  uuid references public.students(id) on delete cascade,
  kind        text not null default 'other' check (kind in ('checkride', 'maintenance', 'financial', 'other')),
  reason      text not null default '' check (char_length(reason) <= 300),
  starts      date not null default current_date,
  ends        date,
  requested_by uuid not null default auth.uid(),
  requested_at timestamptz not null default now(),
  status      text not null default 'pending' check (status in ('pending', 'approved', 'declined', 'withdrawn')),
  decided_by  uuid,
  decided_at  timestamptz,
  note        text not null default '' check (char_length(note) <= 300),
  seen        boolean not null default false,
  check ((target = 'aircraft') = (aircraft_id is not null)),
  check (ends is null or ends >= starts)
);
alter table public.hold_requests enable row level security;
drop policy if exists hr_select on public.hold_requests;
drop policy if exists hr_insert on public.hold_requests;
create policy hr_select on public.hold_requests for select to authenticated using (requested_by = auth.uid() or public.is_office(school_id) or (public.is_maint(school_id) and kind = 'maintenance'));
create policy hr_insert on public.hold_requests for insert to authenticated with check (public.is_member(school_id) and requested_by = auth.uid() and status = 'pending' and decided_by is null and not seen
  and (aircraft_id is null or aircraft_id in (select id from aircraft where school_id = hold_requests.school_id))
  and (student_id is null or public.can_see_student(student_id)));
grant select, insert on public.hold_requests to authenticated;
revoke all on public.hold_requests from anon;

create or replace function public.decide_hold_request(p_id uuid, p_ok boolean, p_note text) returns public.hold_requests
language plpgsql security definer set search_path = public as $$
declare r hold_requests; hid uuid;
begin
  select * into r from hold_requests where id = p_id for update;
  if not found or not (public.is_office(r.school_id) or (public.is_maint(r.school_id) and r.kind = 'maintenance')) then raise exception 'Not allowed'; end if;
  if r.status <> 'pending' then raise exception 'Someone already answered that request.'; end if;
  if p_ok and r.target = 'aircraft' then
    insert into aircraft_holds (school_id, aircraft_id, kind, reason, student_id, starts, ends, placed_by, request_id)
    values (r.school_id, r.aircraft_id, case when r.kind = 'financial' then 'other' else r.kind end, r.reason, r.student_id, greatest(r.starts, current_date), r.ends, auth.uid(), r.id) returning id into hid;
  elsif p_ok and r.target = 'student' then
    perform public.set_student_hold(r.student_id, jsonb_build_object('on', true, 'reason', case r.kind when 'financial' then 'Financial' else 'Other' end, 'note', r.reason, 'from', greatest(r.starts, current_date), 'back', r.ends));
  end if;
  update hold_requests set status = case when p_ok then 'approved' else 'declined' end, decided_by = auth.uid(), decided_at = now(),
    note = left(btrim(regexp_replace(coalesce(p_note, ''), '[[:cntrl:]<>]', '', 'g')), 300), seen = false where id = p_id returning * into r;
  return r;
end $$;
create or replace function public.withdraw_hold_request(p_id uuid) returns void
language plpgsql security definer set search_path = public as $$
begin
  update hold_requests set status = 'withdrawn' where id = p_id and requested_by = auth.uid() and status = 'pending';
end $$;
create or replace function public.hold_request_seen(p_id uuid) returns void
language plpgsql security definer set search_path = public as $$
begin
  update hold_requests set seen = true where id = p_id and requested_by = auth.uid() and status <> 'pending';
end $$;

-- student holds: instructors may pause training for personal reasons; a financial hold only the office or an admin sets or lifts
create or replace function public.set_student_hold(p_student uuid, p_hold jsonb) returns void
language plpgsql security definer set search_path = public as $$
declare sc uuid; n jsonb; old jsonb;
begin
  select school_id, notes into sc, n from students where id = p_student;
  if sc is null or not public.is_office(sc) then raise exception 'Not allowed'; end if;
  old := coalesce(n->'hold', '{}'::jsonb);
  if coalesce((old->>'on')::boolean, false) then n := jsonb_set(coalesce(n, '{}'::jsonb), '{holds}', coalesce(n->'holds', '[]'::jsonb) || jsonb_build_array(old || jsonb_build_object('on', false, 'to', current_date, 'endedBy', auth.uid()))); end if;
  n := jsonb_set(coalesce(n, '{}'::jsonb), '{hold}', p_hold || jsonb_build_object('at', (extract(epoch from now()) * 1000)::bigint, 'by', auth.uid(), 'id', coalesce(p_hold->>'id', md5(random()::text))));
  perform set_config('ckr.office_hold', 'on', true);
  update students set notes = n where id = p_student;
end $$;
create or replace function public.financial_hold_guard() returns trigger
language plpgsql security definer set search_path = public as $$
declare o jsonb; nw jsonb;
begin
  o := coalesce(old.notes->'hold', '{}'::jsonb); nw := coalesce(new.notes->'hold', '{}'::jsonb);
  if coalesce(current_setting('ckr.office_hold', true), '') = 'on' or public.is_office(new.school_id) then return new; end if;
  if (nw->>'reason' = 'Financial' and coalesce((nw->>'on')::boolean, false) and (o->>'reason' is distinct from 'Financial' or not coalesce((o->>'on')::boolean, false)))
     or (o->>'reason' = 'Financial' and coalesce((o->>'on')::boolean, false) and (nw->>'reason' is distinct from 'Financial' or not coalesce((nw->>'on')::boolean, false))) then
    raise exception 'Only the office or an admin can place or lift a financial hold. Ask them from the student page.';
  end if;
  return new;
end $$;
drop trigger if exists students_financial_hold on public.students;
create trigger students_financial_hold before update of notes on public.students for each row execute function public.financial_hold_guard();
revoke all on function public.decide_hold_request(uuid, boolean, text), public.withdraw_hold_request(uuid), public.hold_request_seen(uuid), public.set_student_hold(uuid, jsonb) from public, anon;
grant execute on function public.decide_hold_request(uuid, boolean, text), public.withdraw_hold_request(uuid), public.hold_request_seen(uuid), public.set_student_hold(uuid, jsonb) to authenticated;

-- squawks: anyone at the school reports a problem; maintenance (or office/admin) decides what happens. A squawk never grounds an airplane by itself.
create table if not exists public.squawks (
  id          uuid primary key default gen_random_uuid(),
  school_id   uuid not null references public.schools(id) on delete cascade,
  aircraft_id uuid not null references public.aircraft(id) on delete cascade,
  text        text not null check (char_length(text) between 3 and 500),
  reported_by uuid not null default auth.uid(),
  reported_at timestamptz not null default now(),
  status      text not null default 'open' check (status in ('open', 'deferred', 'fixed')),
  note        text not null default '' check (char_length(note) <= 500),
  closed_by   uuid,
  closed_at   timestamptz
);
alter table public.squawks enable row level security;
drop policy if exists sq_select on public.squawks;
drop policy if exists sq_insert on public.squawks;
drop policy if exists sq_update on public.squawks;
create policy sq_select on public.squawks for select to authenticated using (public.is_staff(school_id));
create policy sq_insert on public.squawks for insert to authenticated with check (public.is_staff(school_id) and reported_by = auth.uid() and status = 'open' and closed_by is null
  and aircraft_id in (select id from aircraft where school_id = squawks.school_id));
create policy sq_update on public.squawks for update to authenticated using (public.is_maint(school_id) or public.is_office(school_id)) with check (public.is_maint(school_id) or public.is_office(school_id));
grant select, insert, update on public.squawks to authenticated;
revoke all on public.squawks from anon;

-- notes an instructor chooses to send to the office about a student (the office never sees grades or lesson notes)
create table if not exists public.office_notes (
  id          uuid primary key default gen_random_uuid(),
  school_id   uuid not null references public.schools(id) on delete cascade,
  student_id  uuid not null references public.students(id) on delete cascade,
  text        text not null check (char_length(text) between 2 and 500),
  by_user     uuid not null default auth.uid(),
  at          timestamptz not null default now(),
  done        boolean not null default false
);
alter table public.office_notes enable row level security;
drop policy if exists on_select on public.office_notes;
drop policy if exists on_insert on public.office_notes;
drop policy if exists on_update on public.office_notes;
drop policy if exists on_delete on public.office_notes;
create policy on_select on public.office_notes for select to authenticated using (public.is_office(school_id) or by_user = auth.uid());
create policy on_insert on public.office_notes for insert to authenticated with check (by_user = auth.uid() and public.can_see_student(student_id) and school_id = (select school_id from students where id = student_id));
create policy on_update on public.office_notes for update to authenticated using (public.is_office(school_id)) with check (public.is_office(school_id));
create policy on_delete on public.office_notes for delete to authenticated using (by_user = auth.uid());
grant select, insert, update, delete on public.office_notes to authenticated;
revoke all on public.office_notes from anon;

-- Instructor records (14 CFR 61.189: endorsements and the training given). The instructor always keeps them, even after
-- leaving or being removed from a school, or if a student is deleted. The school keeps its own history too. Nothing here is
-- ever deleted automatically; after 3 years the app only suggests exporting a copy.
create table if not exists public.instructor_records (
  id          uuid primary key default gen_random_uuid(),
  user_id     uuid not null default auth.uid() references auth.users(id) on delete cascade,
  school_id   uuid references public.schools(id) on delete set null,
  school_name text not null default '' check (char_length(school_name) <= 120),
  student_id  uuid,
  student_name text not null default '' check (char_length(student_name) <= 80),
  kind        text not null check (kind in ('lesson', 'endorsement', 'checkride')),
  ref         text not null default '' check (char_length(ref) <= 120),
  day         date,
  data        jsonb not null default '{}' check (length(data::text) <= 20000),
  created_at  timestamptz not null default now(),
  unique (user_id, kind, student_id, ref)
);
alter table public.instructor_records enable row level security;
drop policy if exists ir_select on public.instructor_records;
drop policy if exists ir_insert on public.instructor_records;
drop policy if exists ir_update on public.instructor_records;
create policy ir_select on public.instructor_records for select to authenticated using (user_id = auth.uid() or public.is_admin(school_id));
create policy ir_insert on public.instructor_records for insert to authenticated with check (user_id = auth.uid() and (school_id is null or public.is_member(school_id)));
create policy ir_update on public.instructor_records for update to authenticated using (user_id = auth.uid()) with check (user_id = auth.uid());
grant select, insert, update on public.instructor_records to authenticated;
revoke all on public.instructor_records from anon;

-- everything this instructor signed or endorsed that still lives in student records, at any school they belong or belonged to
create or replace function public.my_signed_records() returns table (school_id uuid, school_name text, student_id uuid, student_name text, endorsements jsonb, lessons jsonb)
language sql stable security definer set search_path = public as $$
  select s.school_id, sc.name, s.id, s.name,
    (select coalesce(jsonb_agg(e), '[]'::jsonb) from jsonb_array_elements(case when jsonb_typeof(s.notes->'end') = 'array' then s.notes->'end' else '[]'::jsonb end) e
       where e->>'by' = auth.uid()::text and not coalesce((e->>'del')::boolean, false)),
    (select coalesce(jsonb_agg(jsonb_build_object('id', kv.key, 'date', kv.value->>'date', 'hrs', kv.value->'hrs', 'text', kv.value->'log'->>'text', 'signed', kv.value->'log'->'signed')), '[]'::jsonb)
       from student_plans p, jsonb_each(case when jsonb_typeof(p.data->'L') = 'object' then p.data->'L' else '{}'::jsonb end) kv
       where p.student_id = s.id and kv.value->'log'->'signed'->>'by' = auth.uid()::text)
  from students s join schools sc on sc.id = s.school_id
  where exists (select 1 from members m where m.school_id = s.school_id and m.user_id = auth.uid());
$$;
revoke all on function public.my_signed_records() from public, anon;
grant execute on function public.my_signed_records() to authenticated;

-- =====================================================================================
-- 2.1: Schedule and billing (together, so every flight can become a charge).
-- Rates, charges and payments are only ever visible to admins/owners and office staff (and each student sees their own
-- charges, payments and balance). Instructors can't open rates or billing at all. No card processing yet: payments
-- are recorded by the office (cash, check, Zelle, bank transfer), so there are no fees.
-- =====================================================================================
create extension if not exists btree_gist;
create or replace function public.is_billing(p_school uuid) returns boolean
language sql stable security definer set search_path = public as $$ select public.is_office(p_school); $$;
revoke all on function public.is_billing(uuid) from public, anon;
grant execute on function public.is_billing(uuid) to authenticated;

create table if not exists public.bookings (
  id            uuid primary key default gen_random_uuid(),
  school_id     uuid not null references public.schools(id) on delete cascade,
  kind          text not null default 'lesson' check (kind in ('lesson', 'solo', 'discovery', 'checkride', 'rental', 'ground', 'maintenance', 'other')),
  aircraft_id   uuid references public.aircraft(id) on delete set null,
  instructor_id uuid references auth.users(id) on delete set null,
  student_id    uuid references public.students(id) on delete set null,
  who           text not null default '' check (char_length(who) <= 60),
  starts        timestamptz not null,
  ends          timestamptz not null,
  status        text not null default 'booked' check (status in ('booked', 'done', 'cancelled', 'noshow')),
  notes         text not null default '' check (char_length(notes) <= 300),
  hobbs_out     numeric check (hobbs_out is null or (hobbs_out >= 0 and hobbs_out < 100000)),
  hobbs_in      numeric check (hobbs_in is null or (hobbs_in >= 0 and hobbs_in < 100000)),
  tach_out      numeric check (tach_out is null or (tach_out >= 0 and tach_out < 100000)),
  tach_in       numeric check (tach_in is null or (tach_in >= 0 and tach_in < 100000)),
  instr_hours   numeric check (instr_hours is null or (instr_hours >= 0 and instr_hours <= 24)),
  completed_by  uuid,
  completed_at  timestamptz,
  created_by    uuid default auth.uid(),
  created_at    timestamptz not null default now(),
  check (ends > starts and ends <= starts + interval '24 hours'),
  check (aircraft_id is not null or instructor_id is not null)
);
alter table public.bookings drop constraint if exists bookings_no_double_ac;
alter table public.bookings drop constraint if exists bookings_no_double_cfi;
alter table public.bookings add constraint bookings_no_double_ac exclude using gist (aircraft_id with =, tstzrange(starts, ends) with &&) where (aircraft_id is not null and status in ('booked', 'done'));
alter table public.bookings add constraint bookings_no_double_cfi exclude using gist (instructor_id with =, tstzrange(starts, ends) with &&) where (instructor_id is not null and status in ('booked', 'done'));
alter table public.bookings enable row level security;
drop policy if exists bk_select on public.bookings;
drop policy if exists bk_insert on public.bookings;
drop policy if exists bk_update on public.bookings;
create policy bk_select on public.bookings for select to authenticated using (public.is_staff(school_id) or (student_id is not null and student_id = public.my_student()));
create policy bk_insert on public.bookings for insert to authenticated with check (status = 'booked' and completed_by is null and (
  public.is_office(school_id)
  or (public.is_member(school_id) and instructor_id = auth.uid() and (student_id is null or public.can_see_student(student_id)))
  or (public.is_maint(school_id) and kind = 'maintenance' and instructor_id is null and student_id is null)));
create policy bk_update on public.bookings for update to authenticated using (public.is_office(school_id) or (instructor_id = auth.uid() and public.is_member(school_id)) or (public.is_maint(school_id) and kind = 'maintenance'))
  with check (public.is_office(school_id) or (instructor_id = auth.uid() and public.is_member(school_id)) or (public.is_maint(school_id) and kind = 'maintenance'));
grant select, insert, update on public.bookings to authenticated;
revoke all on public.bookings from anon;
-- a booking can't use an airplane that's on hold (maintenance bookings excepted), and only billing staff or the instructor complete it
create or replace function public.bookings_guard() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if new.aircraft_id is not null and new.status = 'booked' and new.kind <> 'maintenance' and exists (select 1 from aircraft_holds h where h.aircraft_id = new.aircraft_id and not h.lifted
       and h.starts <= (new.ends at time zone 'UTC')::date and (h.ends is null or h.ends >= (new.starts at time zone 'UTC')::date)
       and not (h.kind = 'checkride' and new.kind = 'checkride' and (h.student_id is null or h.student_id = new.student_id))) then
    raise exception 'That airplane is on hold then. Ask the office.';
  end if;
  if new.aircraft_id is not null and not exists (select 1 from aircraft where id = new.aircraft_id and school_id = new.school_id) then raise exception 'Not allowed'; end if;
  if new.student_id is not null and not exists (select 1 from students where id = new.student_id and school_id = new.school_id) then raise exception 'Not allowed'; end if;
  if new.instructor_id is not null and not exists (select 1 from members where school_id = new.school_id and user_id = new.instructor_id and active and (role in ('admin', 'instructor') or 'instructor' = any(also))) then raise exception 'Pick an instructor at this school'; end if;
  if tg_op = 'UPDATE' and (new.hobbs_in is distinct from old.hobbs_in or new.hobbs_out is distinct from old.hobbs_out) and old.status = 'done' and not public.is_office(new.school_id) then
    raise exception 'Only the office can change a finished flight''s times.';
  end if;
  return new;
end $$;
drop trigger if exists bookings_guard on public.bookings;
create trigger bookings_guard before insert or update on public.bookings for each row execute function public.bookings_guard();

-- rates, charges, payments
create table if not exists public.rates (
  id         uuid primary key default gen_random_uuid(),
  school_id  uuid not null references public.schools(id) on delete cascade,
  kind       text not null check (kind in ('aircraft', 'instructor', 'ground', 'other')),
  ref_id     uuid,
  name       text not null check (char_length(name) between 1 and 60),
  per_hour   numeric not null check (per_hour >= 0 and per_hour <= 10000),
  basis      text not null default 'hobbs' check (basis in ('hobbs', 'tach', 'flat')),
  updated_at timestamptz not null default now(),
  unique (school_id, kind, ref_id)
);
create table if not exists public.charges (
  id          uuid primary key default gen_random_uuid(),
  school_id   uuid not null references public.schools(id) on delete cascade,
  student_id  uuid not null references public.students(id) on delete cascade,
  booking_id  uuid references public.bookings(id) on delete set null,
  day         date not null default current_date,
  description text not null check (char_length(description) between 1 and 120),
  qty         numeric not null default 1 check (qty >= 0 and qty <= 1000),
  rate        numeric not null default 0 check (rate >= -100000 and rate <= 100000),
  amount      numeric not null check (amount >= -100000 and amount <= 100000),
  voided      boolean not null default false,
  created_by  uuid default auth.uid(),
  created_at  timestamptz not null default now()
);
create table if not exists public.payments (
  id          uuid primary key default gen_random_uuid(),
  school_id   uuid not null references public.schools(id) on delete cascade,
  student_id  uuid not null references public.students(id) on delete cascade,
  day         date not null default current_date,
  amount      numeric not null check (amount > 0 and amount <= 100000),
  method      text not null default 'cash' check (method in ('cash', 'check', 'zelle', 'bank', 'card', 'other')),
  ref         text not null default '' check (char_length(ref) <= 60),
  receipt_no  bigint generated always as identity,
  voided      boolean not null default false,
  recorded_by uuid default auth.uid(),
  created_at  timestamptz not null default now()
);
create or replace function public.student_in_school(p_student uuid, p_school uuid) returns boolean
language sql stable security definer set search_path = public as $$ select exists (select 1 from students where id = p_student and school_id = p_school); $$;
revoke all on function public.student_in_school(uuid, uuid) from public, anon;
grant execute on function public.student_in_school(uuid, uuid) to authenticated;
alter table public.rates enable row level security;
alter table public.charges enable row level security;
alter table public.payments enable row level security;
drop policy if exists rt_all on public.rates;
drop policy if exists ch_select on public.charges;
drop policy if exists ch_write on public.charges;
drop policy if exists ch_update on public.charges;
drop policy if exists pm_select on public.payments;
drop policy if exists pm_write on public.payments;
drop policy if exists pm_update on public.payments;
create policy rt_all on public.rates for all to authenticated using (public.is_billing(school_id)) with check (public.is_billing(school_id));
create policy ch_select on public.charges for select to authenticated using (public.is_billing(school_id) or student_id = public.my_student());
create policy ch_write on public.charges for insert to authenticated with check (public.is_billing(school_id) and public.student_in_school(student_id, school_id));
create policy ch_update on public.charges for update to authenticated using (public.is_billing(school_id)) with check (public.is_billing(school_id));
create policy pm_select on public.payments for select to authenticated using (public.is_billing(school_id) or student_id = public.my_student());
create policy pm_write on public.payments for insert to authenticated with check (public.is_billing(school_id) and not voided and public.student_in_school(student_id, school_id));
create policy pm_update on public.payments for update to authenticated using (public.is_billing(school_id)) with check (public.is_billing(school_id));
grant select, insert, update, delete on public.rates to authenticated;
grant select, insert, update on public.charges, public.payments to authenticated;
revoke all on public.rates, public.charges, public.payments from anon;
-- money is never deleted: mistakes are voided (and stay in the history)
create or replace function public.money_guard() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if new.amount is distinct from old.amount or new.student_id is distinct from old.student_id or new.school_id is distinct from old.school_id then raise exception 'Void it and add a new one instead.'; end if;
  if old.voided and not new.voided then raise exception 'A voided entry stays voided.'; end if;
  return new;
end $$;
drop trigger if exists charges_guard on public.charges;
drop trigger if exists payments_guard on public.payments;
create trigger charges_guard before update on public.charges for each row execute function public.money_guard();
create trigger payments_guard before update on public.payments for each row execute function public.money_guard();

-- finishing a flight: Hobbs/tach in and out. The office or the booking's instructor can do it; charges are worked out from the
-- school's rates here in the database, so instructors never see a rate. Also logs the tach on the airplane.
create or replace function public.complete_booking(p_id uuid, p_hobbs_out numeric, p_hobbs_in numeric, p_tach_out numeric, p_tach_in numeric, p_instr numeric) returns void
language plpgsql security definer set search_path = public as $$
declare b bookings; hrs numeric; ihrs numeric; r rates; ac aircraft; v_mx jsonb; billing boolean;
begin
  select * into b from bookings where id = p_id for update;
  if not found or not (public.is_office(b.school_id) or (b.instructor_id = auth.uid() and public.is_member(b.school_id))) then raise exception 'Not allowed'; end if;
  if b.status = 'done' then raise exception 'That flight is already finished.'; end if;
  if b.status = 'cancelled' then raise exception 'That booking was cancelled.'; end if;
  if (p_hobbs_out is null) <> (p_hobbs_in is null) or (p_tach_out is null) <> (p_tach_in is null) then raise exception 'Enter both the out and in numbers.'; end if;
  if p_hobbs_in < p_hobbs_out or p_tach_in < p_tach_out then raise exception 'The "in" number can''t be lower than the "out" number.'; end if;
  if p_hobbs_in - p_hobbs_out > 24 or p_tach_in - p_tach_out > 24 then raise exception 'That''s more than 24 hours. Check the numbers.'; end if;
  if p_instr is not null and (p_instr < 0 or p_instr > 24) then raise exception 'Instruction time is 0 to 24 hours.'; end if;
  hrs := coalesce(p_hobbs_in - p_hobbs_out, p_tach_in - p_tach_out);
  -- a solo where the instructor also gave some dual: the instructor who logs it goes on the flight
  if b.instructor_id is null and coalesce(p_instr, 0) > 0 then
    if not public.is_member(b.school_id) then raise exception 'Only an instructor can add dual time.'; end if;
    begin update bookings set instructor_id = auth.uid() where id = p_id; exception when exclusion_violation then raise exception 'You''re booked on another flight then.'; end;
    b.instructor_id := auth.uid();
  end if;
  ihrs := coalesce(p_instr, case when b.instructor_id is not null and b.kind not in ('solo', 'rental', 'maintenance') then coalesce(hrs, extract(epoch from (b.ends - b.starts)) / 3600.0) else 0 end);
  update bookings set status = 'done', hobbs_out = p_hobbs_out, hobbs_in = p_hobbs_in, tach_out = p_tach_out, tach_in = p_tach_in, instr_hours = ihrs, completed_by = auth.uid(), completed_at = now() where id = p_id;
  if b.aircraft_id is not null and p_tach_in is not null then
    select * into ac from aircraft where id = b.aircraft_id;
    v_mx := coalesce(ac.mx, '{}'::jsonb);
    if coalesce(nullif(v_mx->>'tach', '')::numeric, 0) <= p_tach_in then
      v_mx := jsonb_set(v_mx, '{tach}', to_jsonb(p_tach_in));
      v_mx := jsonb_set(v_mx, '{log}', coalesce(v_mx->'log', '[]'::jsonb) || jsonb_build_array(jsonb_build_object('tach', p_tach_in, 'day', (b.starts at time zone 'UTC')::date, 'at', (extract(epoch from now()) * 1000)::bigint, 'by', auth.uid(), 'src', 'booking')));
      update aircraft set mx = v_mx where id = b.aircraft_id;
    end if;
  end if;
  billing := coalesce((select (settings->'features'->>'billing')::boolean from schools where id = b.school_id), coalesce((select settings->>'kind' from schools where id = b.school_id), 'full') in ('school', 'full'));
  if billing and b.student_id is not null then
    if b.aircraft_id is not null and hrs is not null then
      select * into r from rates where school_id = b.school_id and kind = 'aircraft' and ref_id = b.aircraft_id;
      if found then
        insert into charges (school_id, student_id, booking_id, day, description, qty, rate, amount, created_by)
        values (b.school_id, b.student_id, b.id, (b.starts at time zone 'UTC')::date, left(r.name || ' (' || case r.basis when 'tach' then 'tach' else 'Hobbs' end || ')', 120),
          case when r.basis = 'tach' and p_tach_in is not null then p_tach_in - p_tach_out else hrs end, r.per_hour,
          round(r.per_hour * case when r.basis = 'tach' and p_tach_in is not null then p_tach_in - p_tach_out else hrs end, 2), auth.uid());
      end if;
    end if;
    if b.instructor_id is not null and ihrs > 0 then
      select * into r from rates where school_id = b.school_id and kind = 'instructor' and ref_id = b.instructor_id;
      if not found then select * into r from rates where school_id = b.school_id and kind = 'instructor' and ref_id is null; end if;
      if found then
        insert into charges (school_id, student_id, booking_id, day, description, qty, rate, amount, created_by)
        values (b.school_id, b.student_id, b.id, (b.starts at time zone 'UTC')::date, left('Instruction: ' || r.name, 120), ihrs, r.per_hour, round(r.per_hour * ihrs, 2), auth.uid());
      end if;
    end if;
  end if;
end $$;
revoke all on function public.complete_booking(uuid, numeric, numeric, numeric, numeric, numeric) from public, anon;
grant execute on function public.complete_booking(uuid, numeric, numeric, numeric, numeric, numeric) to authenticated;
-- balances for the office (one row per student)
create or replace function public.balances(p_school uuid) returns table (student_id uuid, name text, charged numeric, paid numeric, balance numeric, last_payment date)
language sql stable security definer set search_path = public as $$
  select s.id, s.name,
    coalesce((select sum(amount) from charges c where c.student_id = s.id and not c.voided), 0),
    coalesce((select sum(amount) from payments p where p.student_id = s.id and not p.voided), 0),
    coalesce((select sum(amount) from charges c where c.student_id = s.id and not c.voided), 0) - coalesce((select sum(amount) from payments p where p.student_id = s.id and not p.voided), 0),
    (select max(day) from payments p where p.student_id = s.id and not p.voided)
  from students s where s.school_id = p_school and public.is_billing(p_school);
$$;
revoke all on function public.balances(uuid) from public, anon;
grant execute on function public.balances(uuid) to authenticated;

-- =====================================================================================
-- Part 8 (2.2): audit log, two-step sign-in for admins, school branding, moving a student to another
-- workspace (records go with the student; the old school keeps its own bookings, bills and notes).
-- =====================================================================================

-- ---------- audit log: role changes, removals, reinstates, setting changes, moves. Admins read it; nobody edits it.
create table if not exists public.audit_log (
  id        bigint generated always as identity primary key,
  school_id uuid not null references public.schools(id) on delete cascade,
  at        timestamptz not null default now(),
  actor     uuid default auth.uid(),
  action    text not null check (char_length(action) <= 40),
  target    uuid,
  detail    jsonb not null default '{}'::jsonb check (length(detail::text) <= 4000)
);
create index if not exists audit_log_school_idx on public.audit_log (school_id, at desc);
alter table public.audit_log enable row level security;
revoke insert, update, delete on public.audit_log from anon, authenticated;
grant select on public.audit_log to authenticated;
drop policy if exists audit_select on public.audit_log;
create policy audit_select on public.audit_log for select to authenticated using (public.is_admin(school_id));

create or replace function public.audit_members() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if tg_op = 'INSERT' then
    insert into audit_log (school_id, action, target, detail) values (new.school_id, 'joined', new.user_id, jsonb_build_object('name', new.display_name, 'role', new.role));
    return new;
  elsif tg_op = 'DELETE' then
    insert into audit_log (school_id, action, target, detail) values (old.school_id, case when old.user_id = auth.uid() then 'left' else 'deleted' end, old.user_id, jsonb_build_object('name', old.display_name, 'role', old.role));
    return old;
  end if;
  if new.active <> old.active then
    insert into audit_log (school_id, action, target, detail) values (new.school_id, case when new.active then 'reinstated' else 'removed' end, new.user_id, jsonb_build_object('name', new.display_name));
  end if;
  if new.role <> old.role or new.also is distinct from old.also then
    insert into audit_log (school_id, action, target, detail) values (new.school_id, 'role', new.user_id,
      jsonb_build_object('name', new.display_name, 'from', old.role, 'to', new.role, 'also_from', to_jsonb(old.also), 'also_to', to_jsonb(new.also)));
  end if;
  if new.can_edit_syllabus <> old.can_edit_syllabus then
    insert into audit_log (school_id, action, target, detail) values (new.school_id, 'syllabus_access', new.user_id, jsonb_build_object('name', new.display_name, 'to', new.can_edit_syllabus));
  end if;
  return new;
end $$;
drop trigger if exists audit_members on public.members;
create trigger audit_members after insert or update or delete on public.members for each row execute function public.audit_members();

create or replace function public.audit_schools() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if new.name <> old.name then insert into audit_log (school_id, action, detail) values (new.id, 'renamed', jsonb_build_object('from', old.name, 'to', new.name)); end if;
  if new.settings is distinct from old.settings then
    insert into audit_log (school_id, action, detail) values (new.id, 'settings', jsonb_build_object('kind_from', old.settings->>'kind', 'kind_to', new.settings->>'kind',
      'changed', (select coalesce(jsonb_agg(k), '[]'::jsonb) from (select k from jsonb_object_keys(new.settings || old.settings) k where (new.settings->k) is distinct from (old.settings->k)) z)));
  end if;
  if new.logo is distinct from old.logo then insert into audit_log (school_id, action, detail) values (new.id, 'logo', '{}'::jsonb); end if;
  return new;
end $$;

-- ---------- two-step sign-in: an admin who has turned it on has admin powers only in a session that passed the second step
create or replace function public.aal_ok() returns boolean
language plpgsql stable security definer set search_path = public as $$
declare has_factor boolean := false;
begin
  if coalesce(nullif(current_setting('request.jwt.claims', true), '')::jsonb->>'aal', 'aal1') = 'aal2' then return true; end if;
  begin
    execute 'select exists (select 1 from auth.mfa_factors where user_id = $1 and status = ''verified'')' into has_factor using auth.uid();
  exception when others then has_factor := false;
  end;
  return not has_factor;
end $$;
create or replace function public.is_admin(p_school uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from members where school_id = p_school and user_id = auth.uid() and role = 'admin' and active) and public.aal_ok();
$$;
create or replace function public.has_role(p_school uuid, p_role text) returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from members where school_id = p_school and user_id = auth.uid() and active
    and (role = p_role or p_role = any(also) or (role = 'admin' and public.aal_ok())));
$$;
revoke all on function public.aal_ok() from public, anon;
grant execute on function public.aal_ok() to authenticated;

-- ---------- branding: a small logo (a resized image, stored as a data URL) and the school name on the student app
alter table public.schools add column if not exists logo text;
alter table public.schools drop constraint if exists schools_logo_check;
alter table public.schools add constraint schools_logo_check check (logo is null or (char_length(logo) <= 60000 and logo ~ '^data:image/(png|jpeg|webp);base64,[A-Za-z0-9+/=]+$'));
create or replace function public.schools_logo_guard() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if new.logo is distinct from old.logo and not public.is_admin(old.id) then raise exception 'Only an admin can change the logo'; end if;
  return new;
end $$;
drop trigger if exists schools_logo_guard on public.schools;
create trigger schools_logo_guard before update on public.schools for each row execute function public.schools_logo_guard();
drop trigger if exists audit_schools on public.schools;
create trigger audit_schools after update on public.schools for each row execute function public.audit_schools();
create or replace function public.my_school_brand() returns jsonb
language sql stable security definer set search_path = public as $$
  select jsonb_build_object('name', s.name, 'logo', s.logo) from schools s
  where s.id = (select school_id from student_accounts where user_id = auth.uid());
$$;
revoke all on function public.my_school_brand() from public, anon;
grant execute on function public.my_school_brand() to authenticated;


-- students_guard: a student changes workspace only through move_student
create or replace function public.students_guard() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if new.school_id <> old.school_id and coalesce(current_setting('ckr.move', true), '') <> old.id::text then raise exception 'A student cannot be moved to another school'; end if;
  if new.created_by is distinct from old.created_by and coalesce(current_setting('ckr.handoff', true), '') <> old.id::text then
    raise exception 'Use "Hand off" to change a student''s primary instructor';
  end if;
  if (new.shared_all <> old.shared_all or new.shared_with <> old.shared_with or new.archived <> old.archived
      or new.share_until is distinct from old.share_until)
     and not (old.created_by = auth.uid() or public.is_admin(old.school_id))
     and not (coalesce(current_setting('ckr.leaving', true), '') = auth.uid()::text and new.shared_with = array_remove(old.shared_with, auth.uid())
              and new.shared_all = old.shared_all and new.archived = old.archived and new.share_until is not distinct from old.share_until) then
    raise exception 'Only the instructor who added this student, or a school admin, can change sharing';
  end if;
  return new;
end $$;

-- ---------- moving a student to another workspace (an independent CFI's students joining a school, or back)
-- The student's training record goes along: plans (with a copy of the syllabus), grades, practice, the student app
-- account. The old school keeps its own history: bookings, bills, payments, holds, office notes.
create or replace function public.move_student(p_student uuid, p_to uuid) returns void
language plpgsql security definer set search_path = public as $$
declare st students; y record; ny uuid; nfut int;
begin
  select * into st from students where id = p_student for update;
  if not found then raise exception 'Student not found'; end if;
  if p_to = st.school_id then raise exception 'The student is already there'; end if;
  if not (st.created_by = auth.uid() and public.is_member(st.school_id)) and not public.is_admin(st.school_id) then
    raise exception 'Only the student''s primary instructor or an admin can move a student';
  end if;
  if not public.is_member(p_to) then raise exception 'You need to be an instructor at the workspace you are moving the student to'; end if;
  select count(*) into nfut from bookings where student_id = p_student and starts > now() and status not in ('cancelled', 'done', 'noshow');
  if nfut > 0 then raise exception 'Cancel % upcoming booking(s) for this student first', nfut; end if;
  perform set_config('ckr.move', st.id::text, true); perform set_config('ckr.handoff', st.id::text, true);
  update students set school_id = p_to, created_by = auth.uid(), shared_all = false, shared_with = '{}', share_until = '{}'::jsonb where id = p_student;
  perform set_config('ckr.move', '', true); perform set_config('ckr.handoff', '', true);
  -- syllabi the plans use are copied into the new workspace so nothing breaks
  for y in select distinct sy.id, sy.name, sy.course, sy.data from student_plans p join syllabi sy on sy.id = p.syllabus_id where p.student_id = p_student and sy.school_id = st.school_id loop
    insert into syllabi (school_id, name, course, data) values (p_to, left(y.name, 70) || ' (moved)', y.course, y.data) returning id into ny;
    update student_plans set syllabus_id = ny where student_id = p_student and syllabus_id = y.id;
  end loop;
  update student_accounts set school_id = p_to where student_id = p_student;
  update student_views set school_id = p_to where student_id = p_student;
  update practice_results set school_id = p_to where student_id = p_student;
  update resources set school_id = p_to where student_id = p_student;
  perform set_config('ckr.move', st.id::text, true); update student_log set school_id = p_to where student_id = p_student; perform set_config('ckr.move', '', true);
  delete from student_invites where student_id = p_student and used_by is null;
  delete from office_views where student_id = p_student;
  insert into audit_log (school_id, action, target, detail) values (st.school_id, 'student_moved_out', p_student, jsonb_build_object('name', st.name, 'to', (select name from schools where id = p_to)));
  insert into audit_log (school_id, action, target, detail) values (p_to, 'student_moved_in', p_student, jsonb_build_object('name', st.name, 'from', (select name from schools where id = st.school_id)));
end $$;
revoke all on function public.move_student(uuid, uuid) from public, anon;
grant execute on function public.move_student(uuid, uuid) to authenticated;

-- ---------- full school export: everything the admin can see, in one call (the app saves it as a file)
create or replace function public.export_school(p_school uuid) returns jsonb
language plpgsql stable security definer set search_path = public as $$
declare out jsonb;
begin
  if not public.is_admin(p_school) then raise exception 'Only an admin can export the whole school'; end if;
  select jsonb_build_object(
    'exported_at', now(), 'school', (select to_jsonb(s) - 'logo' from schools s where id = p_school),
    'members', (select coalesce(jsonb_agg(to_jsonb(m)), '[]') from members m where school_id = p_school),
    'students', (select coalesce(jsonb_agg(to_jsonb(x)), '[]') from students x where school_id = p_school),
    'student_plans', (select coalesce(jsonb_agg(to_jsonb(p)), '[]') from student_plans p join students x on x.id = p.student_id where x.school_id = p_school),
    'progress', (select coalesce(jsonb_agg(to_jsonb(p)), '[]') from progress p join students x on x.id = p.student_id where x.school_id = p_school),
    'syllabi', (select coalesce(jsonb_agg(to_jsonb(y)), '[]') from syllabi y where school_id = p_school),
    'aircraft', (select coalesce(jsonb_agg(to_jsonb(a)), '[]') from aircraft a where school_id = p_school),
    'aircraft_holds', (select coalesce(jsonb_agg(to_jsonb(h)), '[]') from aircraft_holds h where school_id = p_school),
    'hold_requests', (select coalesce(jsonb_agg(to_jsonb(h)), '[]') from hold_requests h where school_id = p_school),
    'squawks', (select coalesce(jsonb_agg(to_jsonb(q)), '[]') from squawks q where school_id = p_school),
    'bookings', (select coalesce(jsonb_agg(to_jsonb(b)), '[]') from bookings b where school_id = p_school),
    'rates', (select coalesce(jsonb_agg(to_jsonb(r)), '[]') from rates r where school_id = p_school),
    'charges', (select coalesce(jsonb_agg(to_jsonb(c)), '[]') from charges c where school_id = p_school),
    'payments', (select coalesce(jsonb_agg(to_jsonb(p)), '[]') from payments p where school_id = p_school),
    'prospects', (select coalesce(jsonb_agg(to_jsonb(p)), '[]') from prospects p where school_id = p_school),
    'flight_requests', (select coalesce(jsonb_agg(to_jsonb(f)), '[]') from flight_requests f where school_id = p_school),
    'office_notes', (select coalesce(jsonb_agg(to_jsonb(n)), '[]') from office_notes n where school_id = p_school),
    'documents', (select coalesce(jsonb_agg(to_jsonb(d)), '[]') from documents d where school_id = p_school),
    'student_log', (select coalesce(jsonb_agg(to_jsonb(g)), '[]') from student_log g where school_id = p_school),
    'audit_log', (select coalesce(jsonb_agg(to_jsonb(l) order by l.at), '[]') from audit_log l where school_id = p_school)
  ) into out;
  return out;
end $$;
revoke all on function public.export_school(uuid) from public, anon;
grant execute on function public.export_school(uuid) to authenticated;

-- =====================================================================================
-- Part 9 (2.2): the student's own logbook entries. A student types in flights from their paper or app logbook;
-- they count toward requirements only after an instructor who can see the student accepts them.
-- =====================================================================================
create table if not exists public.student_log (
  id          uuid primary key default gen_random_uuid(),
  student_id  uuid not null references public.students(id) on delete cascade,
  school_id   uuid not null references public.schools(id) on delete cascade,
  entered_by  uuid not null default auth.uid(),
  day         date not null check (day >= date '1950-01-01'),
  aircraft    text not null default '' check (char_length(aircraft) <= 40),
  hrs         jsonb not null default '{}'::jsonb check (length(hrs::text) <= 600),
  remarks     text not null default '' check (char_length(remarks) <= 300),
  status      text not null default 'pending' check (status in ('pending', 'accepted', 'declined')),
  reviewed_by uuid,
  reviewed_at timestamptz,
  review_note text not null default '' check (char_length(review_note) <= 300),
  created_at  timestamptz not null default now()
);
create index if not exists student_log_student_idx on public.student_log (student_id, day desc);
alter table public.student_log enable row level security;
revoke all on public.student_log from anon;
grant select, insert, update, delete on public.student_log to authenticated;

-- every hour field a number from 0 to 24 (landings 0 to 99), and the parts no bigger than the flight
create or replace function public.student_log_hrs_ok(h jsonb) returns boolean
language plpgsql immutable as $$
declare k text; v numeric; tot numeric;
begin
  if jsonb_typeof(h) <> 'object' then return false; end if;
  for k in select jsonb_object_keys(h) loop
    if k not in ('total', 'dual', 'solo', 'xc', 'soloxc', 'night', 'inst', 'ldg', 'nldg') then return false; end if;
    if jsonb_typeof(h->k) <> 'number' then return false; end if;
    v := (h->>k)::numeric;
    if v < 0 or (k in ('ldg', 'nldg') and (v > 99 or v <> trunc(v))) or (k not in ('ldg', 'nldg') and v > 24) then return false; end if;
  end loop;
  tot := coalesce((h->>'total')::numeric, 0);
  if tot <= 0 then return false; end if;
  if coalesce((h->>'dual')::numeric, 0) + coalesce((h->>'solo')::numeric, 0) > tot + 0.05 then return false; end if;
  foreach k in array array['xc', 'soloxc', 'night', 'inst'] loop
    if coalesce((h->>k)::numeric, 0) > tot + 0.05 then return false; end if;
  end loop;
  return true;
end $$;
alter table public.student_log drop constraint if exists student_log_hrs_check;
alter table public.student_log add constraint student_log_hrs_check check (public.student_log_hrs_ok(hrs));

drop policy if exists slog_select on public.student_log;
drop policy if exists slog_insert on public.student_log;
drop policy if exists slog_update on public.student_log;
drop policy if exists slog_delete on public.student_log;
-- the student and the instructors who can see that student; nobody else (not the office)
create policy slog_select on public.student_log for select to authenticated using (student_id = public.my_student() or public.can_see_student(student_id));
create policy slog_insert on public.student_log for insert to authenticated
  with check (student_id = public.my_student() and school_id = public.student_school() and entered_by = auth.uid() and status = 'pending' and day <= current_date + 1);
-- the student edits or removes an entry only while it's waiting; an instructor only reviews it
create policy slog_update on public.student_log for update to authenticated
  using ((student_id = public.my_student() and status = 'pending') or public.can_see_student(student_id))
  with check ((student_id = public.my_student() and status = 'pending') or public.can_see_student(student_id));
create policy slog_delete on public.student_log for delete to authenticated using (student_id = public.my_student() and status = 'pending');

create or replace function public.student_log_guard() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if new.student_id <> old.student_id or (new.school_id <> old.school_id and coalesce(current_setting('ckr.move', true), '') <> old.student_id::text) or new.entered_by <> old.entered_by or new.created_at <> old.created_at then
    raise exception 'That can''t be changed';
  end if;
  if coalesce(current_setting('ckr.move', true), '') = old.student_id::text then return new; end if;
  if old.student_id = public.my_student() and not public.can_see_student(old.student_id) then
    -- the student: their own words and numbers, never the review
    if new.status <> 'pending' or new.reviewed_by is distinct from old.reviewed_by or new.reviewed_at is distinct from old.reviewed_at or new.review_note <> old.review_note then
      raise exception 'Only an instructor can accept or decline a logbook entry';
    end if;
    if new.day > current_date + 1 then raise exception 'That date is in the future'; end if;
  else
    -- an instructor: the review only; what the student wrote stays as they wrote it
    if new.day <> old.day or new.aircraft <> old.aircraft or new.hrs <> old.hrs or new.remarks <> old.remarks then
      raise exception 'Only the student can change what they entered';
    end if;
    if new.status = 'pending' then raise exception 'Accept or decline the entry'; end if;
    new.reviewed_by := auth.uid(); new.reviewed_at := now();
  end if;
  return new;
end $$;
drop trigger if exists student_log_guard on public.student_log;
create trigger student_log_guard before update on public.student_log for each row execute function public.student_log_guard();

-- =====================================================================================
-- Part 10 (2.2): the office's people directory. One profile per person (students, discovery flyers, renters...)
-- with contact, address, billing contact, birthday, tags, files and a full change history. Nothing here is ever
-- deleted: people go inactive or former, files are hidden (never erased), and every edit keeps the old version.
-- Students fill in their own details; the office checks them against the scans and locks them.
-- Passport and driver's license numbers sit in their own table that no one can query directly: they are shown
-- masked, and a full number only through a checked function that writes to the audit log.
-- Renters get a login that only shows when airplanes are free and lets them book a rental.
-- Charges keep which part (airplane or instructor) they are for, so a merged lesson charge still splits for reports.
-- =====================================================================================
create table if not exists public.people (
  id          uuid primary key default gen_random_uuid(),
  school_id   uuid not null references public.schools(id) on delete cascade,
  student_id  uuid unique references public.students(id) on delete set null,
  user_id     uuid references auth.users(id) on delete set null,
  name        text not null check (char_length(name) between 1 and 80),
  nickname    text not null default '' check (char_length(nickname) <= 40),
  birthday    date check (birthday is null or birthday between date '1900-01-01' and date '2100-01-01'),
  email       text not null default '' check (char_length(email) <= 120),
  phone       text not null default '' check (char_length(phone) <= 30),
  phone2      text not null default '' check (char_length(phone2) <= 30),
  address     jsonb not null default '{}'::jsonb check (jsonb_typeof(address) = 'object' and length(address::text) <= 1000),
  emergency   jsonb not null default '{}'::jsonb check (jsonb_typeof(emergency) = 'object' and length(emergency::text) <= 600),
  billing     jsonb not null default '{}'::jsonb check (jsonb_typeof(billing) = 'object' and length(billing::text) <= 1500),
  other       text not null default '' check (char_length(other) <= 2000),
  tags        text[] not null default '{}' check (cardinality(tags) <= 12),
  status      text not null default 'active' check (status in ('active', 'inactive', 'former')),
  needs_check text[] not null default '{}',
  locked      text[] not null default '{}',
  created_by  uuid default auth.uid(),
  created_at  timestamptz not null default now(),
  updated_by  uuid default auth.uid(),
  updated_at  timestamptz not null default now()
);
create index if not exists people_school_idx on public.people (school_id, status);
create table if not exists public.people_history (
  id         bigint generated always as identity primary key,
  person_id  uuid not null references public.people(id) on delete cascade,
  school_id  uuid not null references public.schools(id) on delete cascade,
  at         timestamptz not null default now(),
  by_user    uuid default auth.uid(),
  changed    text[] not null default '{}',
  before     jsonb not null default '{}'::jsonb
);
create index if not exists people_history_idx on public.people_history (person_id, at desc);
create table if not exists public.person_files (
  id          uuid primary key default gen_random_uuid(),
  school_id   uuid not null references public.schools(id) on delete cascade,
  person_id   uuid not null references public.people(id) on delete cascade,
  name        text not null check (char_length(name) between 1 and 120),
  category    text not null default 'other' check (category in ('id', 'medical', 'certificate', 'billing', 'agreement', 'other')),
  path        text not null unique check (char_length(path) <= 300),
  backup_path text check (backup_path is null or char_length(backup_path) <= 300),
  size_bytes  bigint not null default 0 check (size_bytes between 0 and 26214400),
  mime        text not null default '' check (char_length(mime) <= 80),
  note        text not null default '' check (char_length(note) <= 300),
  uploaded_by uuid default auth.uid(),
  uploaded_at timestamptz not null default now(),
  hidden      boolean not null default false,
  hidden_by   uuid,
  hidden_at   timestamptz
);
create index if not exists person_files_idx on public.person_files (person_id, uploaded_at desc);
create table if not exists public.person_ids (
  person_id   uuid not null references public.people(id) on delete cascade,
  kind        text not null check (kind in ('passport', 'license')),
  number      text not null check (char_length(number) between 3 and 40),
  issuer      text not null default '' check (char_length(issuer) <= 60),
  expires     date,
  verified    boolean not null default false,
  verified_by uuid,
  verified_at timestamptz,
  entered_by  uuid default auth.uid(),
  updated_at  timestamptz not null default now(),
  primary key (person_id, kind)
);
create table if not exists public.renter_accounts (
  user_id    uuid primary key references auth.users(id) on delete cascade,
  person_id  uuid not null unique references public.people(id) on delete cascade,
  school_id  uuid not null references public.schools(id) on delete cascade,
  created_at timestamptz not null default now()
);
create table if not exists public.renter_invites (
  code       text primary key check (code ~ '^[A-Z0-9]{10,16}$'),
  person_id  uuid not null references public.people(id) on delete cascade,
  school_id  uuid not null references public.schools(id) on delete cascade,
  created_by uuid default auth.uid(),
  created_at timestamptz not null default now(),
  expires_at timestamptz not null default now() + interval '7 days',
  used_by    uuid,
  used_at    timestamptz
);
alter table public.bookings add column if not exists person_id uuid references public.people(id) on delete set null;
alter table public.charges add column if not exists part text check (part is null or part in ('aircraft', 'instructor', 'other'));
update public.charges set part = case when description like 'Instruction: %' then 'instructor' when booking_id is not null then 'aircraft' else 'other' end where part is null;

alter table public.people enable row level security;
alter table public.people_history enable row level security;
alter table public.person_files enable row level security;
alter table public.person_ids enable row level security;
alter table public.renter_accounts enable row level security;
alter table public.renter_invites enable row level security;
revoke all on public.people, public.people_history, public.person_files, public.person_ids, public.renter_accounts, public.renter_invites from anon;
revoke all on public.person_ids from authenticated;
revoke insert, update, delete on public.people_history, public.renter_accounts, public.renter_invites from authenticated;
grant select on public.people_history, public.renter_accounts, public.renter_invites to authenticated;
grant select, insert, update on public.people, public.person_files to authenticated;
revoke delete on public.people, public.person_files from authenticated;

-- the profile that belongs to whoever is signed in (a student's or a renter's), or null
create or replace function public.my_person() returns uuid
language sql stable security definer set search_path = public as $$
  select coalesce((select p.id from people p join student_accounts a on a.student_id = p.student_id where a.user_id = auth.uid() limit 1),
                  (select person_id from renter_accounts where user_id = auth.uid()));
$$;
revoke all on function public.my_person() from public, anon;
grant execute on function public.my_person() to authenticated;
-- a uuid from text, or null (so a bad file path is simply refused)
create or replace function public.try_uuid(t text) returns uuid
language plpgsql immutable as $$ begin return t::uuid; exception when others then return null; end $$;
-- who may see full passport/license numbers: admins always; office staff too unless the school set it to admins only
create or replace function public.can_view_ids(p_school uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select public.is_admin(p_school) or (public.is_office(p_school) and coalesce((select settings->>'idView' from schools where id = p_school), 'office') <> 'admins');
$$;
revoke all on function public.can_view_ids(uuid) from public, anon;
grant execute on function public.can_view_ids(uuid) to authenticated;

drop policy if exists people_select on public.people;
drop policy if exists people_insert on public.people;
drop policy if exists people_update on public.people;
create policy people_select on public.people for select to authenticated using (public.is_office(school_id) or id = public.my_person());
create policy people_insert on public.people for insert to authenticated with check (public.is_office(school_id) and student_id is null and user_id is null);
create policy people_update on public.people for update to authenticated using (public.is_office(school_id) or id = public.my_person())
  with check (public.is_office(school_id) or id = public.my_person());
drop policy if exists ph_select on public.people_history;
create policy ph_select on public.people_history for select to authenticated using (public.is_office(school_id));
drop policy if exists pf_select on public.person_files;
drop policy if exists pf_insert on public.person_files;
drop policy if exists pf_update on public.person_files;
create policy pf_select on public.person_files for select to authenticated using (public.is_office(school_id) or (person_id = public.my_person() and uploaded_by = auth.uid()));
create policy pf_insert on public.person_files for insert to authenticated with check (uploaded_by = auth.uid() and not hidden
  and exists (select 1 from people p where p.id = person_id and p.school_id = person_files.school_id)
  and split_part(path, '/', 1) = school_id::text and split_part(path, '/', 2) = person_id::text
  and (public.is_office(school_id) or (person_id = public.my_person() and category in ('id', 'medical', 'certificate', 'other'))));
create policy pf_update on public.person_files for update to authenticated using (public.is_office(school_id)) with check (public.is_office(school_id));
drop policy if exists ra_select on public.renter_accounts;
drop policy if exists ri_select on public.renter_invites;
create policy ra_select on public.renter_accounts for select to authenticated using (user_id = auth.uid() or public.is_office(school_id));
create policy ri_select on public.renter_invites for select to authenticated using (public.is_office(school_id));

-- what a person may fill in themselves; the office can change anything
create or replace function public.people_guard() returns trigger
language plpgsql security definer set search_path = public as $$
declare office boolean := public.is_office(old.school_id); f text; ch text[] := '{}'; t text;
begin
  -- the student record was erased: the profile stays, as a former student
  if old.student_id is not null and new.student_id is null and not exists (select 1 from students where id = old.student_id) then
    new.status := 'former'; new.updated_at := now();
    insert into people_history (person_id, school_id, changed, before) values (old.id, old.school_id, array['student record erased'], to_jsonb(old) - 'needs_check');
    return new;
  end if;
  if new.school_id <> old.school_id or new.student_id is distinct from old.student_id and coalesce(current_setting('ckr.people', true), '') <> 'on'
     or new.created_by is distinct from old.created_by or new.created_at <> old.created_at then
    raise exception 'That can''t be changed';
  end if;
  if coalesce(current_setting('ckr.people', true), '') = 'on' then return new; end if;
  if new.name is distinct from old.name then ch := array_append(ch, 'name'); end if;
  if new.nickname is distinct from old.nickname then ch := array_append(ch, 'nickname'); end if;
  if new.birthday is distinct from old.birthday then ch := array_append(ch, 'birthday'); end if;
  if new.email is distinct from old.email then ch := array_append(ch, 'email'); end if;
  if new.phone is distinct from old.phone then ch := array_append(ch, 'phone'); end if;
  if new.phone2 is distinct from old.phone2 then ch := array_append(ch, 'phone2'); end if;
  if new.address is distinct from old.address then ch := array_append(ch, 'address'); end if;
  if new.emergency is distinct from old.emergency then ch := array_append(ch, 'emergency'); end if;
  if new.billing is distinct from old.billing then ch := array_append(ch, 'billing'); end if;
  if new.other is distinct from old.other then ch := array_append(ch, 'other'); end if;
  if new.tags is distinct from old.tags then ch := array_append(ch, 'tags'); end if;
  if new.status is distinct from old.status then ch := array_append(ch, 'status'); end if;
  if new.user_id is distinct from old.user_id then ch := array_append(ch, 'login'); end if;
  if not office then
    -- the person themselves
    if new.other <> old.other or new.tags is distinct from old.tags or new.status <> old.status or new.user_id is distinct from old.user_id
       or new.locked is distinct from old.locked or new.needs_check is distinct from old.needs_check then
      raise exception 'Only the office can change that';
    end if;
    foreach f in array ch loop
      if f = any(old.locked) then raise exception 'The office has checked your % and locked it. Ask the office if it needs to change.', replace(f, 'phone2', 'second phone'); end if;
    end loop;
    new.needs_check := (select coalesce(array_agg(distinct z), '{}') from unnest(old.needs_check || ch) z);
  else
    if new.locked is distinct from old.locked then ch := array_append(ch, 'locks'); end if;
    -- what the office typed in itself counts as checked
    if new.needs_check is not distinct from old.needs_check then
      new.needs_check := (select coalesce(array_agg(z), '{}') from unnest(old.needs_check) z where not (z = any(ch)));
    end if;
  end if;
  if new.birthday is not null and (new.birthday > current_date or new.birthday < current_date - interval '120 years') then raise exception 'Check the birthday'; end if;
  foreach t in array new.tags loop
    if char_length(btrim(t)) not between 1 and 30 then raise exception 'Tags are 1 to 30 characters'; end if;
  end loop;
  -- never keep card numbers in notes
  if (new.billing::text || ' ' || new.other) ~ '(\d[ -]?){13,19}' then raise exception 'Don''t store card or bank account numbers here. Keep them in your payment system.'; end if;
  if cardinality(ch) > 0 or new.locked is distinct from old.locked or new.needs_check is distinct from old.needs_check then
    insert into people_history (person_id, school_id, changed, before)
      values (old.id, old.school_id, ch, to_jsonb(old) - 'needs_check' - 'updated_at' - 'updated_by' - 'created_at' - 'created_by');
  end if;
  new.updated_at := now(); new.updated_by := auth.uid();
  return new;
end $$;
drop trigger if exists people_guard on public.people;
create trigger people_guard before update on public.people for each row execute function public.people_guard();
create or replace function public.people_insert_guard() returns trigger
language plpgsql security definer set search_path = public as $$
declare t text;
begin
  foreach t in array new.tags loop
    if char_length(btrim(t)) not between 1 and 30 then raise exception 'Tags are 1 to 30 characters'; end if;
  end loop;
  if (new.billing::text || ' ' || new.other) ~ '(\d[ -]?){13,19}' then raise exception 'Don''t store card or bank account numbers here. Keep them in your payment system.'; end if;
  if new.birthday is not null and (new.birthday > current_date or new.birthday < current_date - interval '120 years') then raise exception 'Check the birthday'; end if;
  new.needs_check := '{}'; new.locked := coalesce(new.locked, '{}');
  return new;
end $$;
drop trigger if exists people_insert_guard on public.people;
create trigger people_insert_guard before insert on public.people for each row execute function public.people_insert_guard();

-- files: the office renames, recategorizes or hides them; nothing else changes and nothing is deleted
create or replace function public.person_files_guard() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if new.path <> old.path or new.backup_path is distinct from old.backup_path and old.backup_path is not null or new.person_id <> old.person_id or new.school_id <> old.school_id
     or new.uploaded_by is distinct from old.uploaded_by or new.uploaded_at <> old.uploaded_at or new.size_bytes <> old.size_bytes then
    raise exception 'A saved file can''t be replaced. Upload a new one instead.';
  end if;
  if new.hidden <> old.hidden then new.hidden_by := auth.uid(); new.hidden_at := now(); end if;
  return new;
end $$;
drop trigger if exists person_files_guard on public.person_files;
create trigger person_files_guard before update on public.person_files for each row execute function public.person_files_guard();

-- every student has a profile; it stays when the student is archived, moved or even deleted
alter table public.students add column if not exists account_only boolean not null default false;
create or replace function public.students_people() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  perform set_config('ckr.people', 'on', true);
  if tg_op = 'INSERT' then
    -- a renter's billing account (Part 51) belongs to the renter's own profile, so it gets no profile of its own
    if not coalesce(new.account_only, false) then
      insert into people (school_id, student_id, name, tags, created_by, updated_by) values (new.school_id, new.id, new.name, array['Student'], new.created_by, new.created_by)
        on conflict (student_id) do nothing;
    end if;
  elsif new.school_id <> old.school_id then
    -- moved to another workspace: the old school keeps its profile (marked former); the new school starts a fresh one
    update people set student_id = null, status = 'former', updated_at = now() where student_id = new.id;
    insert into people (school_id, student_id, name, tags, created_by, updated_by) values (new.school_id, new.id, new.name, array['Student'], auth.uid(), auth.uid());
  elsif new.archived <> old.archived then
    update people set status = case when new.archived then 'former' else 'active' end, updated_at = now() where student_id = new.id;
  end if;
  perform set_config('ckr.people', '', true);
  return new;
end $$;
drop trigger if exists students_people on public.students;
create trigger students_people after insert or update of school_id, archived on public.students for each row execute function public.students_people();
-- profiles for students added before this update
insert into public.people (school_id, student_id, name, tags, status, created_by, updated_by)
  select s.school_id, s.id, s.name, array['Student'], case when s.archived then 'former' else 'active' end, s.created_by, s.created_by
  from public.students s where not exists (select 1 from public.people p where p.student_id = s.id)
  on conflict do nothing;
-- a discovery flyer who becomes a student keeps the phone and email the office took down
create or replace function public.prospects_people() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if new.student_id is not null and old.student_id is null then
    perform set_config('ckr.people', 'on', true);
    update people set phone = case when phone = '' then left(coalesce(new.phone, ''), 30) else phone end,
                      email = case when email = '' then left(coalesce(new.email, ''), 120) else email end,
                      tags = case when 'Discovery' = any(tags) then tags else array_append(tags, 'Discovery') end
      where student_id = new.student_id;
    perform set_config('ckr.people', '', true);
  end if;
  return new;
end $$;
drop trigger if exists prospects_people on public.prospects;
create trigger prospects_people after update of student_id on public.prospects for each row execute function public.prospects_people();

-- a student with bills, payments or files is archived, never erased
create or replace function public.students_keep() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if exists (select 1 from charges where student_id = old.id) or exists (select 1 from payments where student_id = old.id)
     or exists (select 1 from person_files f join people p on p.id = f.person_id where p.student_id = old.id) then
    raise exception 'This student has billing records or files, so they can''t be erased. Archive them instead: everything is kept.';
  end if;
  return old;
end $$;
drop trigger if exists students_keep on public.students;
create trigger students_keep before delete on public.students for each row execute function public.students_keep();

-- instructors see the contact details of students they teach (never billing, birthday or IDs)
create or replace function public.person_contact(p_student uuid) returns jsonb
language sql stable security definer set search_path = public as $$
  select case when public.can_see_student(p_student) then (select jsonb_build_object('name', name, 'nickname', nickname, 'phone', phone, 'phone2', phone2, 'email', email, 'emergency', emergency) from people where student_id = p_student) end;
$$;
revoke all on function public.person_contact(uuid) from public, anon;
grant execute on function public.person_contact(uuid) to authenticated;

-- ---------- passport and driver's license numbers
create or replace function public.person_ids_list(p_person uuid) returns table (kind text, masked text, issuer text, expires date, verified boolean, updated_at timestamptz)
language plpgsql stable security definer set search_path = public as $$
declare sc uuid;
begin
  select school_id into sc from people where id = p_person;
  if sc is null or not (public.is_office(sc) or coalesce(p_person = public.my_person(), false)) then raise exception 'Not allowed'; end if;
  return query select i.kind, repeat('•', 4) || ' ' || right(i.number, 4), i.issuer, i.expires, i.verified, i.updated_at from person_ids i where i.person_id = p_person order by i.kind;
end $$;
create or replace function public.reveal_person_id(p_person uuid, p_kind text) returns text
language plpgsql security definer set search_path = public as $$
declare sc uuid; v text;
begin
  select school_id into sc from people where id = p_person;
  if sc is null or not public.can_view_ids(sc) then raise exception 'Only people the school allows can see full ID numbers'; end if;
  select number into v from person_ids where person_id = p_person and kind = p_kind;
  if v is null then return null; end if;
  insert into audit_log (school_id, action, target, detail) values (sc, 'id_viewed', p_person, jsonb_build_object('kind', p_kind, 'name', (select name from people where id = p_person)));
  return v;
end $$;
create or replace function public.set_person_id(p_person uuid, p_kind text, p_number text, p_issuer text, p_expires date) returns void
language plpgsql security definer set search_path = public as $$
declare sc uuid; office boolean; old person_ids; v text := upper(regexp_replace(coalesce(p_number, ''), '[^A-Za-z0-9]', '', 'g'));
begin
  select school_id into sc from people where id = p_person;
  if sc is null then raise exception 'Not allowed'; end if;
  office := public.is_office(sc);
  if not office and p_person is distinct from public.my_person() then raise exception 'Not allowed'; end if;
  if p_kind not in ('passport', 'license') then raise exception 'Pick passport or driver''s license'; end if;
  select * into old from person_ids where person_id = p_person and kind = p_kind;
  if not office and old.verified then raise exception 'The office has checked this against your document and locked it. Ask the office if it needs to change.'; end if;
  if v = '' then
    if not office and old.person_id is not null and old.verified then raise exception 'Not allowed'; end if;
    delete from person_ids where person_id = p_person and kind = p_kind;
  else
    if char_length(v) not between 5 and 20 then raise exception 'That number doesn''t look right. Check it against the document.'; end if;
    if p_expires is not null and p_expires < date '2000-01-01' then raise exception 'Check the expiry date'; end if;
    insert into person_ids (person_id, kind, number, issuer, expires, verified, entered_by, updated_at)
      values (p_person, p_kind, v, left(btrim(coalesce(p_issuer, '')), 60), p_expires, false, auth.uid(), now())
      on conflict (person_id, kind) do update set number = excluded.number, issuer = excluded.issuer, expires = excluded.expires, verified = false, verified_by = null, verified_at = null, entered_by = auth.uid(), updated_at = now();
  end if;
  perform set_config('ckr.people', 'on', true);
  update people set needs_check = case when office then array_remove(needs_check, 'id_' || p_kind) when v = '' then array_remove(needs_check, 'id_' || p_kind) when 'id_' || p_kind = any(needs_check) then needs_check else needs_check || ('id_' || p_kind) end, updated_at = now() where id = p_person;
  perform set_config('ckr.people', '', true);
  insert into audit_log (school_id, action, target, detail) values (sc, 'id_changed', p_person, jsonb_build_object('kind', p_kind, 'removed', v = '', 'by_self', not office));
end $$;
create or replace function public.verify_person_id(p_person uuid, p_kind text, p_ok boolean) returns void
language plpgsql security definer set search_path = public as $$
declare sc uuid;
begin
  select school_id into sc from people where id = p_person;
  if sc is null or not public.is_office(sc) then raise exception 'Not allowed'; end if;
  update person_ids set verified = p_ok, verified_by = case when p_ok then auth.uid() end, verified_at = case when p_ok then now() end where person_id = p_person and kind = p_kind;
  if not found then raise exception 'There is no number to check'; end if;
  perform set_config('ckr.people', 'on', true);
  update people set needs_check = array_remove(needs_check, 'id_' || p_kind), updated_at = now() where id = p_person;
  perform set_config('ckr.people', '', true);
  insert into audit_log (school_id, action, target, detail) values (sc, case when p_ok then 'id_verified' else 'id_unlocked' end, p_person, jsonb_build_object('kind', p_kind));
end $$;
revoke all on function public.person_ids_list(uuid), public.reveal_person_id(uuid, text), public.set_person_id(uuid, text, text, text, date), public.verify_person_id(uuid, text, boolean) from public, anon;
grant execute on function public.person_ids_list(uuid), public.reveal_person_id(uuid, text), public.set_person_id(uuid, text, text, text, date), public.verify_person_id(uuid, text, boolean) to authenticated;

-- ---------- renters
create or replace function public.is_renter_tagged(p uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from people where id = p and status = 'active' and exists (select 1 from unnest(tags) t where lower(btrim(t)) = 'renter'));
$$;
-- the renter's school, only while their profile is still tagged Renter and active
create or replace function public.renter_school() returns uuid
language sql stable security definer set search_path = public as $$
  select a.school_id from renter_accounts a where a.user_id = auth.uid() and public.is_renter_tagged(a.person_id);
$$;
create or replace function public.create_renter_invite(p_person uuid) returns text
language plpgsql security definer set search_path = public as $$
declare sc uuid; v_code text;
begin
  select school_id into sc from people where id = p_person;
  if sc is null or not public.is_office(sc) then raise exception 'Not allowed'; end if;
  if not public.is_renter_tagged(p_person) then raise exception 'Tag this person Renter first (and keep them active).'; end if;
  if exists (select 1 from renter_accounts where person_id = p_person) then raise exception 'This renter already has a login.'; end if;
  delete from renter_invites where person_id = p_person and used_by is null;
  v_code := upper(substr(replace(gen_random_uuid()::text, '-', ''), 1, 12));
  insert into renter_invites (code, person_id, school_id, created_by) values (v_code, p_person, sc, auth.uid());
  return v_code;
end $$;
create or replace function public.redeem_renter_invite(p_code text) returns uuid
language plpgsql security definer set search_path = public as $$
declare i renter_invites; v_code text := upper(regexp_replace(coalesce(p_code, ''), '[^A-Za-z0-9]', '', 'g'));
begin
  if auth.uid() is null then raise exception 'Sign in first'; end if;
  select * into i from renter_invites where code = v_code for update;
  if i.code is null then raise exception 'That invite link isn''t valid. Ask the office for a new one.'; end if;
  if i.used_by is not null and i.used_by <> auth.uid() then raise exception 'That invite link has already been used. Ask the office for a new one.'; end if;
  if i.expires_at < now() then raise exception 'That invite link has expired (they last 7 days). Ask the office for a new one.'; end if;
  if exists (select 1 from members where user_id = auth.uid()) then raise exception 'This is a staff account. Sign up with a different email to rent.'; end if;
  if exists (select 1 from student_accounts where user_id = auth.uid()) then raise exception 'This is a student account. Ask the office to book rentals for you, or sign up with a different email.'; end if;
  if exists (select 1 from renter_accounts where user_id = auth.uid() and person_id <> i.person_id) then raise exception 'This account is already linked to another renter.'; end if;
  if not public.is_renter_tagged(i.person_id) then raise exception 'The office hasn''t set you up as a renter yet.'; end if;
  insert into renter_accounts (user_id, person_id, school_id) values (auth.uid(), i.person_id, i.school_id) on conflict (user_id) do nothing;
  update renter_invites set used_by = auth.uid(), used_at = now() where code = v_code;
  perform set_config('ckr.people', 'on', true);
  update people set user_id = auth.uid() where id = i.person_id;
  perform set_config('ckr.people', '', true);
  return i.person_id;
end $$;
-- the airplanes a renter can see: tail and type only
create or replace function public.renter_fleet() returns table (aircraft_id uuid, tail text, model text)
language sql stable security definer set search_path = public as $$
  select a.id, a.data->>'tail', coalesce(a.data->>'model', '') from aircraft a where a.school_id = public.renter_school() and not a.archived and coalesce(a.data->>'tail', '') <> '' and coalesce(a.data->>'hiddenMarker', '') <> 'true' and coalesce(a.data->>'noRent', '') <> 'true' order by 2;
$$;
-- when each airplane is busy (no names, no reasons), plus the renter's own bookings
drop function if exists public.renter_busy(date,date);
create or replace function public.renter_busy(p_from date, p_to date) returns table (aircraft_id uuid, starts timestamptz, ends timestamptz, mine boolean, booking_id uuid, hold boolean)
language plpgsql stable security definer set search_path = public as $$
declare sc uuid := public.renter_school(); me uuid := public.my_person();
begin
  if sc is null then raise exception 'Not allowed'; end if;
  if p_to < p_from or p_to - p_from > 62 then raise exception 'Pick up to two months at a time'; end if;
  return query
    select b.aircraft_id, b.starts, b.ends, b.person_id = me and b.kind = 'rental', case when b.person_id = me and b.kind = 'rental' then b.id end, false
      from bookings b where b.school_id = sc and b.aircraft_id is not null and b.status in ('booked', 'done') and b.starts < (p_to + 1)::timestamptz and b.ends > p_from::timestamptz
    union all
    select h.aircraft_id, greatest(h.starts, p_from)::timestamptz, (least(coalesce(h.ends, p_to), p_to) + 1)::timestamptz, false, null::uuid, true
      from aircraft_holds h where h.school_id = sc and not h.lifted and h.starts <= p_to and (h.ends is null or h.ends >= p_from);
end $$;
create or replace function public.renter_book(p_aircraft uuid, p_starts timestamptz, p_ends timestamptz) returns uuid
language plpgsql security definer set search_path = public as $$
declare sc uuid := public.renter_school(); me uuid := public.my_person(); v_id uuid; maxh numeric; ahead int;
begin
  if sc is null then raise exception 'Your renter access is off. Ask the office.'; end if;
  if not exists (select 1 from public.renter_fleet() f where f.aircraft_id = p_aircraft) then raise exception 'Pick one of the rental airplanes'; end if;
  select coalesce(nullif(settings->'renter'->>'maxH', '')::numeric, 8), coalesce(nullif(settings->'renter'->>'days', '')::int, 60) into maxh, ahead from schools where id = sc;
  if p_starts is null or p_ends is null or p_ends <= p_starts then raise exception 'The end has to be after the start'; end if;
  if p_starts < now() then raise exception 'That time has already passed'; end if;
  if p_ends - p_starts > make_interval(mins => (maxh * 60)::int) then raise exception 'Rentals here are up to % hours. Call the office for longer trips.', maxh; end if;
  if p_starts > now() + make_interval(days => ahead) then raise exception 'You can book up to % days ahead.', ahead; end if;
  begin
    insert into bookings (school_id, kind, aircraft_id, person_id, who, starts, ends, status, created_by)
      values (sc, 'rental', p_aircraft, me, left((select name from people where id = me), 60), p_starts, p_ends, 'booked', auth.uid()) returning id into v_id;
  exception when exclusion_violation then raise exception 'That airplane is already booked then. Pick another time.';
  end;
  return v_id;
end $$;
create or replace function public.renter_cancel(p_booking uuid) returns void
language plpgsql security definer set search_path = public as $$
begin
  update bookings set status = 'cancelled' where id = p_booking and person_id = public.my_person() and kind = 'rental' and status = 'booked' and starts > now() and school_id = public.renter_school();
  if not found then raise exception 'That booking can''t be cancelled here. Call the office.'; end if;
end $$;
revoke all on function public.is_renter_tagged(uuid), public.renter_school(), public.create_renter_invite(uuid), public.redeem_renter_invite(text), public.renter_fleet(), public.renter_busy(date, date), public.renter_book(uuid, timestamptz, timestamptz), public.renter_cancel(uuid) from public, anon;
grant execute on function public.renter_school(), public.create_renter_invite(uuid), public.redeem_renter_invite(text), public.renter_fleet(), public.renter_busy(date, date), public.renter_book(uuid, timestamptz, timestamptz), public.renter_cancel(uuid) to authenticated;
-- a renter login can never also be staff or a student
create or replace function public.members_no_student() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if exists (select 1 from student_accounts where user_id = new.user_id) then raise exception 'This is a student account. Instructors need their own account.'; end if;
  if exists (select 1 from renter_accounts where user_id = new.user_id) then raise exception 'This is a renter account. Staff need their own account.'; end if;
  return new;
end $$;
create or replace function public.redeem_student_invite(p_code text) returns uuid
language plpgsql security definer set search_path = public as $$
declare i student_invites; v_code text := upper(regexp_replace(coalesce(p_code, ''), '[^A-Za-z0-9]', '', 'g'));
begin
  if auth.uid() is null then raise exception 'Sign in first'; end if;
  select * into i from student_invites where code = v_code for update;
  if i.code is null then raise exception 'That invite link isn''t valid. Ask your instructor for a new one.'; end if;
  if i.used_by is not null and i.used_by <> auth.uid() then raise exception 'That invite link has already been used. Ask your instructor for a new one.'; end if;
  if i.expires_at < now() then raise exception 'That invite link has expired (they last 7 days). Ask your instructor for a new one.'; end if;
  if exists (select 1 from members where user_id = auth.uid()) then raise exception 'This is an instructor account. Sign up with a different email for the student app.'; end if;
  if exists (select 1 from renter_accounts where user_id = auth.uid()) then raise exception 'This is a renter account. Sign up with a different email for the student app.'; end if;
  if exists (select 1 from student_accounts where student_id = i.student_id and user_id <> auth.uid()) then raise exception 'This student already has an account. Ask your instructor if you need it reset.'; end if;
  if exists (select 1 from student_accounts where user_id = auth.uid() and student_id <> i.student_id) then raise exception 'This account is already linked to another student record.'; end if;
  insert into student_accounts(user_id, student_id, school_id) values (auth.uid(), i.student_id, i.school_id) on conflict (user_id) do nothing;
  update student_invites set used_by = auth.uid(), used_at = now() where code = v_code;
  return i.student_id;
end $$;

-- ---------- billing: which part each charge is for (airplane or instructor), so a merged lesson line still splits in reports
create or replace function public.charges_part() returns trigger
language plpgsql as $$
begin
  if new.part is null then new.part := case when new.description like 'Instruction: %' then 'instructor' when new.booking_id is not null then 'aircraft' else 'other' end; end if;
  return new;
end $$;
drop trigger if exists charges_part on public.charges;
create trigger charges_part before insert on public.charges for each row execute function public.charges_part();

-- ---------- files: a private bucket for profile files, and a backup bucket the app can add to but never change or delete
do $$ begin
  if exists (select 1 from information_schema.schemata where schema_name = 'storage') then
    insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
      values ('people', 'people', false, 26214400, array['application/pdf', 'image/jpeg', 'image/png', 'image/webp', 'image/heic']) on conflict (id) do nothing;
    insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
      values ('people-backup', 'people-backup', false, 26214400, array['application/pdf', 'image/jpeg', 'image/png', 'image/webp', 'image/heic']) on conflict (id) do nothing;
    execute 'drop policy if exists people_files_read on storage.objects';
    execute 'drop policy if exists people_files_write on storage.objects';
    execute 'drop policy if exists people_backup_read on storage.objects';
    execute 'drop policy if exists people_backup_write on storage.objects';
    execute $p$create policy people_files_read on storage.objects for select to authenticated using (bucket_id = 'people' and exists (
      select 1 from public.person_files f where f.path = objects.name and (public.is_office(f.school_id) or (f.person_id = public.my_person() and f.uploaded_by = auth.uid()))))$p$;
    execute $p$create policy people_files_write on storage.objects for insert to authenticated with check (bucket_id = 'people'
      and (public.is_office(public.try_uuid(split_part(objects.name, '/', 1))) or public.try_uuid(split_part(objects.name, '/', 2)) = public.my_person()))$p$;
    execute $p$create policy people_backup_write on storage.objects for insert to authenticated with check (bucket_id = 'people-backup'
      and (public.is_office(public.try_uuid(split_part(objects.name, '/', 1))) or public.try_uuid(split_part(objects.name, '/', 2)) = public.my_person()))$p$;
    execute $p$create policy people_backup_read on storage.objects for select to authenticated using (bucket_id = 'people-backup' and public.is_admin(public.try_uuid(split_part(objects.name, '/', 1))))$p$;
  end if;
exception when others then
  raise warning 'Clearing Turn: could not set up the people file buckets automatically (%). Create private buckets named people and people-backup in Storage, then run this file again.', sqlerrm;
end $$;

-- the whole-school export now carries the directory, files list and history (ID numbers stay out of exports)
create or replace function public.export_school(p_school uuid) returns jsonb
language plpgsql stable security definer set search_path = public as $$
declare out jsonb;
begin
  if not public.is_admin(p_school) then raise exception 'Only an admin can export the whole school'; end if;
  select jsonb_build_object(
    'exported_at', now(), 'school', (select to_jsonb(s) - 'logo' from schools s where id = p_school),
    'members', (select coalesce(jsonb_agg(to_jsonb(m)), '[]') from members m where school_id = p_school),
    'students', (select coalesce(jsonb_agg(to_jsonb(x)), '[]') from students x where school_id = p_school),
    'student_plans', (select coalesce(jsonb_agg(to_jsonb(p)), '[]') from student_plans p join students x on x.id = p.student_id where x.school_id = p_school),
    'progress', (select coalesce(jsonb_agg(to_jsonb(p)), '[]') from progress p join students x on x.id = p.student_id where x.school_id = p_school),
    'syllabi', (select coalesce(jsonb_agg(to_jsonb(y)), '[]') from syllabi y where school_id = p_school),
    'aircraft', (select coalesce(jsonb_agg(to_jsonb(a)), '[]') from aircraft a where school_id = p_school),
    'aircraft_holds', (select coalesce(jsonb_agg(to_jsonb(h)), '[]') from aircraft_holds h where school_id = p_school),
    'hold_requests', (select coalesce(jsonb_agg(to_jsonb(h)), '[]') from hold_requests h where school_id = p_school),
    'squawks', (select coalesce(jsonb_agg(to_jsonb(q)), '[]') from squawks q where school_id = p_school),
    'bookings', (select coalesce(jsonb_agg(to_jsonb(b)), '[]') from bookings b where school_id = p_school),
    'rates', (select coalesce(jsonb_agg(to_jsonb(r)), '[]') from rates r where school_id = p_school),
    'charges', (select coalesce(jsonb_agg(to_jsonb(c)), '[]') from charges c where school_id = p_school),
    'payments', (select coalesce(jsonb_agg(to_jsonb(p)), '[]') from payments p where school_id = p_school),
    'prospects', (select coalesce(jsonb_agg(to_jsonb(p)), '[]') from prospects p where school_id = p_school),
    'flight_requests', (select coalesce(jsonb_agg(to_jsonb(f)), '[]') from flight_requests f where school_id = p_school),
    'office_notes', (select coalesce(jsonb_agg(to_jsonb(n)), '[]') from office_notes n where school_id = p_school),
    'documents', (select coalesce(jsonb_agg(to_jsonb(d)), '[]') from documents d where school_id = p_school),
    'student_log', (select coalesce(jsonb_agg(to_jsonb(g)), '[]') from student_log g where school_id = p_school),
    'people', (select coalesce(jsonb_agg(to_jsonb(p)), '[]') from people p where school_id = p_school),
    'person_files', (select coalesce(jsonb_agg(to_jsonb(f)), '[]') from person_files f where school_id = p_school),
    'people_history', (select coalesce(jsonb_agg(to_jsonb(h) order by h.at), '[]') from people_history h where school_id = p_school),
    'topic_questions', (select coalesce(jsonb_agg(to_jsonb(q)), '[]') from topic_questions q where school_id = p_school),
    'checkrides', (select coalesce(jsonb_agg(to_jsonb(c)), '[]') from checkrides c where school_id = p_school),
    'instructor_prefs', (select coalesce(jsonb_agg(jsonb_build_object('user_id', i.user_id, 'data', i.data)), '[]') from instructor_prefs i where i.user_id in (select user_id from members where school_id = p_school)),
    'audit_log', (select coalesce(jsonb_agg(to_jsonb(l) order by l.at), '[]') from audit_log l where school_id = p_school)
  ) into out;
  return out;
end $$;
-- the office (not only admins) chooses whether a lesson shows as one charge
create or replace function public.set_billing_merge(p_school uuid, p_on boolean) returns void
language plpgsql security definer set search_path = public as $$
begin
  if not public.is_billing(p_school) then raise exception 'Only the office or an admin can change billing settings'; end if;
  update schools set settings = jsonb_set(coalesce(settings, '{}'::jsonb), '{billing}', coalesce(settings->'billing', '{}'::jsonb) || jsonb_build_object('merge', coalesce(p_on, true))) where id = p_school;
end $$;
revoke all on function public.set_billing_merge(uuid, boolean) from public, anon;
grant execute on function public.set_billing_merge(uuid, boolean) to authenticated;

-- a new version of a file keeps the one it replaced (hidden, never erased)
alter table public.person_files add column if not exists replaces uuid references public.person_files(id) on delete set null;
-- training records are always kept: a student with any lessons, logbook entries, finished flights, bills or files is
-- archived, never erased. Only a record added by mistake (nothing recorded yet) can be deleted.
create or replace function public.students_keep() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if exists (select 1 from charges where student_id = old.id) or exists (select 1 from payments where student_id = old.id)
     or exists (select 1 from person_files f join people p on p.id = f.person_id where p.student_id = old.id) then
    raise exception 'This student has billing records or files, so they can''t be erased. Archive them instead: everything is kept.';
  end if;
  if exists (select 1 from student_plans where student_id = old.id and coalesce(data->'L', '{}'::jsonb) <> '{}'::jsonb)
     or exists (select 1 from progress where student_id = old.id) or exists (select 1 from student_log where student_id = old.id)
     or exists (select 1 from bookings where student_id = old.id and status = 'done') then
    raise exception 'Training records are always kept, so this student can''t be erased. Archive them instead: everything is kept.';
  end if;
  return old;
end $$;

-- =====================================================================================
-- Part 11 (2.2): one office review queue. A person asks to change a detail the office has locked, or to have their
-- personal information removed. Nothing changes until the office approves; training records are never removed.
-- =====================================================================================
create table if not exists public.office_requests (
  id            uuid primary key default gen_random_uuid(),
  school_id     uuid not null references public.schools(id) on delete cascade,
  person_id     uuid not null references public.people(id) on delete cascade,
  kind          text not null check (kind in ('update', 'removal')),
  fields        text[] not null default '{}' check (cardinality(fields) between 1 and 12),
  details       jsonb not null default '{}'::jsonb check (jsonb_typeof(details) = 'object' and length(details::text) <= 3000),
  note          text not null default '' check (char_length(note) <= 500),
  status        text not null default 'pending' check (status in ('pending', 'approved', 'declined', 'withdrawn')),
  created_by    uuid not null default auth.uid(),
  created_at    timestamptz not null default now(),
  decided_by    uuid,
  decided_at    timestamptz,
  decision_note text not null default '' check (char_length(decision_note) <= 500),
  done_fields   text[] not null default '{}'
);
create index if not exists office_requests_idx on public.office_requests (school_id, status);
alter table public.office_requests enable row level security;
revoke all on public.office_requests from anon;
revoke update, delete on public.office_requests from authenticated;
grant select, insert on public.office_requests to authenticated;
drop policy if exists oreq_select on public.office_requests;
drop policy if exists oreq_insert on public.office_requests;
create policy oreq_select on public.office_requests for select to authenticated using (public.is_office(school_id) or person_id = public.my_person());
create policy oreq_insert on public.office_requests for insert to authenticated with check (person_id = public.my_person() and created_by = auth.uid() and status = 'pending'
  and school_id = (select school_id from people where id = person_id)
  and fields <@ array['name', 'nickname', 'birthday', 'email', 'phone', 'phone2', 'address', 'emergency', 'billing', 'id_passport', 'id_license']::text[]
  and (kind = 'removal' or cardinality(fields) = 1)
  and not exists (select 1 from office_requests o where o.person_id = office_requests.person_id and o.status = 'pending' and o.kind = office_requests.kind and o.fields && office_requests.fields));
-- the person can take back a request that's still waiting
create or replace function public.withdraw_office_request(p_id uuid) returns void
language plpgsql security definer set search_path = public as $$
begin
  update office_requests set status = 'withdrawn', decided_at = now() where id = p_id and person_id = public.my_person() and status = 'pending';
  if not found then raise exception 'That request has already been answered.'; end if;
end $$;
-- the office approves (all or some fields) or declines
create or replace function public.decide_office_request(p_id uuid, p_ok boolean, p_note text, p_fields text[]) returns void
language plpgsql security definer set search_path = public as $$
declare r office_requests; f text; v jsonb; done text[] := '{}';
begin
  select * into r from office_requests where id = p_id for update;
  if r.id is null or not public.is_office(r.school_id) then raise exception 'Not allowed'; end if;
  if r.status <> 'pending' then raise exception 'Someone already answered that request.'; end if;
  if p_ok then
    perform set_config('ckr.people', 'on', true);
    foreach f in array (case when p_fields is null then r.fields else (select coalesce(array_agg(x), '{}') from unnest(p_fields) x where x = any(r.fields)) end) loop
      if r.kind = 'update' then
        if f like 'id_%' then
          -- a new license or passport: unlock it so the person types the new number; the office checks it again
          update person_ids set verified = false, verified_by = null, verified_at = null where person_id = r.person_id and kind = substr(f, 4);
          update people set locked = array_remove(locked, f), updated_at = now() where id = r.person_id;
        else
          v := r.details->f;
          insert into people_history (person_id, school_id, changed, before) select id, school_id, array[f], jsonb_build_object(f, to_jsonb(p) -> f) from people p where id = r.person_id;
          update people set
            name = case when f = 'name' then coalesce(nullif(btrim(v #>> '{}'), ''), name) else name end,
            nickname = case when f = 'nickname' then left(coalesce(v #>> '{}', ''), 40) else nickname end,
            birthday = case when f = 'birthday' then nullif(v #>> '{}', '')::date else birthday end,
            email = case when f = 'email' then left(coalesce(v #>> '{}', ''), 120) else email end,
            phone = case when f = 'phone' then left(coalesce(v #>> '{}', ''), 30) else phone end,
            phone2 = case when f = 'phone2' then left(coalesce(v #>> '{}', ''), 30) else phone2 end,
            address = case when f = 'address' and jsonb_typeof(v) = 'object' then v else address end,
            emergency = case when f = 'emergency' and jsonb_typeof(v) = 'object' then v else emergency end,
            billing = case when f = 'billing' and jsonb_typeof(v) = 'object' then v else billing end,
            needs_check = array_remove(needs_check, f), updated_at = now(), updated_by = auth.uid()
          where id = r.person_id;
        end if;
      else
        -- removal: clear the detail and scrub it from the change history; training records stay
        if f like 'id_%' then
          delete from person_ids where person_id = r.person_id and kind = substr(f, 4);
        else
          update people set
            nickname = case when f = 'nickname' then '' else nickname end, birthday = case when f = 'birthday' then null else birthday end,
            email = case when f = 'email' then '' else email end, phone = case when f = 'phone' then '' else phone end, phone2 = case when f = 'phone2' then '' else phone2 end,
            address = case when f = 'address' then '{}'::jsonb else address end, emergency = case when f = 'emergency' then '{}'::jsonb else emergency end,
            billing = case when f = 'billing' then '{}'::jsonb else billing end,
            locked = array_remove(locked, f), needs_check = array_remove(needs_check, f), updated_at = now(), updated_by = auth.uid()
          where id = r.person_id;
        end if;
        update people_history set before = before - f where person_id = r.person_id;
      end if;
      done := done || f;
    end loop;
    perform set_config('ckr.people', '', true);
  end if;
  update office_requests set status = case when p_ok then 'approved' else 'declined' end, decided_by = auth.uid(), decided_at = now(), decision_note = left(coalesce(p_note, ''), 500), done_fields = done,
    details = case when r.kind = 'update' and p_ok then '{}'::jsonb else details end where id = p_id;
  insert into audit_log (school_id, action, target, detail) values (r.school_id, case when r.kind = 'removal' then 'removal_' else 'update_' end || case when p_ok then 'approved' else 'declined' end, r.person_id, jsonb_build_object('fields', done, 'asked', r.fields));
end $$;
revoke all on function public.withdraw_office_request(uuid), public.decide_office_request(uuid, boolean, text, text[]) from public, anon;
grant execute on function public.withdraw_office_request(uuid), public.decide_office_request(uuid, boolean, text, text[]) to authenticated;
-- the student app and renter portal show the school's name, logo and office phone
create or replace function public.my_school_brand() returns jsonb
language sql stable security definer set search_path = public as $$
  select jsonb_build_object('name', s.name, 'logo', s.logo, 'phone', s.settings->>'officePhone', 'home', s.home_airport)
  from schools s where s.id = coalesce(public.student_school(), public.renter_school());
$$;

-- =====================================================================================
-- Part 12 (2.2): which lesson a booking is for; one in-app notification inbox; requests about someone else's booking
-- (an instructor asking another to move a flight, or a renter asking for an instructor). Nothing on the schedule
-- changes until the person asked says yes. Booking changes and cancellations notify the people on the booking.
-- =====================================================================================
alter table public.bookings add column if not exists lesson_id text check (lesson_id is null or char_length(lesson_id) <= 60);
alter table public.bookings add column if not exists lesson_title text not null default '' check (char_length(lesson_title) <= 120);

create table if not exists public.notifications (
  id         uuid primary key default gen_random_uuid(),
  school_id  uuid references public.schools(id) on delete cascade,
  user_id    uuid not null references auth.users(id) on delete cascade,
  kind       text not null check (char_length(kind) <= 30),
  title      text not null check (char_length(title) <= 160),
  body       text not null default '' check (char_length(body) <= 500),
  ref        jsonb not null default '{}'::jsonb check (length(ref::text) <= 1000),
  created_at timestamptz not null default now(),
  read_at    timestamptz
);
create index if not exists notifications_user_idx on public.notifications (user_id, created_at desc);
alter table public.notifications enable row level security;
revoke all on public.notifications from anon;
revoke insert on public.notifications from authenticated;
grant select, update, delete on public.notifications to authenticated;
drop policy if exists nt_select on public.notifications;
drop policy if exists nt_update on public.notifications;
drop policy if exists nt_delete on public.notifications;
create policy nt_select on public.notifications for select to authenticated using (user_id = auth.uid());
create policy nt_update on public.notifications for update to authenticated using (user_id = auth.uid()) with check (user_id = auth.uid());
create policy nt_delete on public.notifications for delete to authenticated using (user_id = auth.uid());
create or replace function public.notifications_guard() returns trigger
language plpgsql as $$
begin
  if new.user_id <> old.user_id or new.kind <> old.kind or new.title <> old.title or new.body <> old.body or new.ref <> old.ref or new.created_at <> old.created_at then raise exception 'Only read or unread can change'; end if;
  return new;
end $$;
drop trigger if exists notifications_guard on public.notifications;
create trigger notifications_guard before update on public.notifications for each row execute function public.notifications_guard();
-- used only inside the database's own functions
create or replace function public.notify(p_school uuid, p_user uuid, p_kind text, p_title text, p_body text, p_ref jsonb) returns void
language plpgsql security definer set search_path = public as $$
begin
  if p_user is null or p_user = auth.uid() then return; end if;
  insert into notifications (school_id, user_id, kind, title, body, ref) values (p_school, p_user, left(p_kind, 30), left(p_title, 160), left(coalesce(p_body, ''), 500), coalesce(p_ref, '{}'::jsonb));
end $$;
revoke all on function public.notify(uuid, uuid, text, text, text, jsonb) from public, anon, authenticated;

-- who to tell about a booking: its instructor, the student's app account, the renter's login
create or replace function public.booking_people(b public.bookings) returns uuid[]
language sql stable security definer set search_path = public as $$
  select array_remove(array[b.instructor_id, (select user_id from student_accounts where student_id = b.student_id), (select user_id from renter_accounts where person_id = b.person_id)], null);
$$;
revoke all on function public.booking_people(public.bookings) from public, anon, authenticated;
create or replace function public.bookings_notify() returns trigger
language plpgsql security definer set search_path = public as $$
declare u uuid; what text; ac text;
begin
  select data->>'tail' into ac from aircraft where id = new.aircraft_id;
  what := coalesce(nullif(new.lesson_title, ''), initcap(new.kind)) || coalesce(' in ' || ac, '');
  if tg_op = 'UPDATE' and new.status = 'cancelled' and old.status <> 'cancelled' then
    foreach u in array public.booking_people(old) loop
      perform public.notify(new.school_id, u, 'cancelled', 'Cancelled: ' || what, '', jsonb_build_object('booking', new.id, 'starts', old.starts));
    end loop;
  elsif tg_op = 'UPDATE' and new.status = 'booked' and (new.starts <> old.starts or new.ends <> old.ends or new.aircraft_id is distinct from old.aircraft_id or new.instructor_id is distinct from old.instructor_id) then
    foreach u in array (select array_agg(distinct x) from unnest(public.booking_people(new) || public.booking_people(old)) x) loop
      perform public.notify(new.school_id, u, 'changed', 'Changed: ' || what, '', jsonb_build_object('booking', new.id, 'starts', new.starts, 'was', old.starts));
    end loop;
  elsif tg_op = 'INSERT' and new.status = 'booked' then
    foreach u in array public.booking_people(new) loop
      perform public.notify(new.school_id, u, 'booked', 'Booked: ' || what, '', jsonb_build_object('booking', new.id, 'starts', new.starts));
    end loop;
  end if;
  return new;
end $$;
drop trigger if exists bookings_notify on public.bookings;
create trigger bookings_notify after insert or update on public.bookings for each row execute function public.bookings_notify();

-- requests about a booking: 'swap' = an instructor asks another instructor to move or give up a flight;
-- 'renter' = a renter asks an instructor to fly with them. The asked instructor answers.
create table if not exists public.booking_requests (
  id          uuid primary key default gen_random_uuid(),
  school_id   uuid not null references public.schools(id) on delete cascade,
  booking_id  uuid not null references public.bookings(id) on delete cascade,
  kind        text not null default 'swap' check (kind in ('swap', 'renter')),
  from_user   uuid not null default auth.uid(),
  to_user     uuid not null,
  student_id  uuid references public.students(id) on delete set null,
  note        text not null default '' check (char_length(note) <= 300),
  status      text not null default 'pending' check (status in ('pending', 'accepted', 'declined', 'countered', 'withdrawn')),
  reply       text not null default '' check (char_length(reply) <= 300),
  created_at  timestamptz not null default now(),
  answered_at timestamptz
);
create index if not exists booking_requests_idx on public.booking_requests (to_user, status);
alter table public.booking_requests enable row level security;
revoke all on public.booking_requests from anon;
revoke insert, update, delete on public.booking_requests from authenticated;
grant select on public.booking_requests to authenticated;
drop policy if exists br_select on public.booking_requests;
create policy br_select on public.booking_requests for select to authenticated using (from_user = auth.uid() or to_user = auth.uid() or public.is_office(school_id)
  or (kind = 'swap' and public.is_member(school_id)));
create or replace function public.request_booking_change(p_booking uuid, p_note text, p_student uuid) returns uuid
language plpgsql security definer set search_path = public as $$
declare b bookings; v uuid; who text;
begin
  select * into b from bookings where id = p_booking;
  if b.id is null or not public.is_member(b.school_id) then raise exception 'Not allowed'; end if;
  if b.instructor_id is null or b.instructor_id = auth.uid() then raise exception 'Ask the office about bookings without another instructor.'; end if;
  if b.status <> 'booked' or b.ends < now() then raise exception 'That booking has already happened or was cancelled.'; end if;
  if p_student is not null and not public.can_see_student(p_student) then raise exception 'Pick one of your students'; end if;
  if exists (select 1 from booking_requests where booking_id = p_booking and from_user = auth.uid() and status = 'pending') then raise exception 'You already asked about this flight.'; end if;
  insert into booking_requests (school_id, booking_id, kind, to_user, student_id, note) values (b.school_id, b.id, 'swap', b.instructor_id, p_student, left(coalesce(p_note, ''), 300)) returning id into v;
  select display_name into who from members where school_id = b.school_id and user_id = auth.uid();
  perform public.notify(b.school_id, b.instructor_id, 'swap', coalesce(who, 'An instructor') || ' asks about your flight',
    coalesce(p_note, ''), jsonb_build_object('request', v, 'booking', b.id, 'starts', b.starts));
  return v;
end $$;
create or replace function public.answer_booking_request(p_id uuid, p_answer text, p_note text) returns void
language plpgsql security definer set search_path = public as $$
declare r booking_requests; b bookings; who text;
begin
  select * into r from booking_requests where id = p_id for update;
  if r.id is null then raise exception 'Not allowed'; end if;
  if p_answer = 'withdraw' then
    if r.from_user <> auth.uid() or r.status <> 'pending' then raise exception 'Not allowed'; end if;
    update booking_requests set status = 'withdrawn', answered_at = now() where id = p_id; return;
  end if;
  if r.to_user <> auth.uid() then raise exception 'Only the instructor asked can answer'; end if;
  if r.status not in ('pending', 'countered') then raise exception 'That request has already been answered.'; end if;
  select * into b from bookings where id = r.booking_id;
  if p_answer = 'give' and r.kind = 'swap' then
    update bookings set status = 'cancelled' where id = b.id;
    update booking_requests set status = 'accepted', reply = left(coalesce(p_note, ''), 300), answered_at = now() where id = p_id;
  elsif p_answer = 'moved' and r.kind = 'swap' then
    update booking_requests set status = 'accepted', reply = left(coalesce(p_note, ''), 300), answered_at = now() where id = p_id;
  elsif p_answer = 'accept' and r.kind = 'renter' then
    begin
      update bookings set instructor_id = auth.uid() where id = b.id and status = 'booked';
    exception when exclusion_violation then raise exception 'You''re already booked then.';
    end;
    update booking_requests set status = 'accepted', reply = left(coalesce(p_note, ''), 300), answered_at = now() where id = p_id;
  elsif p_answer = 'counter' then
    if coalesce(btrim(p_note), '') = '' then raise exception 'Say which other time works.'; end if;
    update booking_requests set status = 'countered', reply = left(p_note, 300), answered_at = now() where id = p_id;
  elsif p_answer = 'decline' then
    update booking_requests set status = 'declined', reply = left(coalesce(p_note, ''), 300), answered_at = now() where id = p_id;
  else raise exception 'Unknown answer';
  end if;
  select display_name into who from members where school_id = r.school_id and user_id = auth.uid();
  perform public.notify(r.school_id, r.from_user, 'answer', coalesce(who, 'The instructor') || case p_answer when 'give' then ' gave you the slot' when 'moved' then ' moved their flight' when 'accept' then ' will fly with you'
    when 'counter' then ' suggests another time' else ' can''t do it' end, coalesce(p_note, ''), jsonb_build_object('request', p_id, 'booking', r.booking_id, 'starts', b.starts));
end $$;
revoke all on function public.request_booking_change(uuid, text, uuid), public.answer_booking_request(uuid, text, text) from public, anon;
grant execute on function public.request_booking_change(uuid, text, uuid), public.answer_booking_request(uuid, text, text) to authenticated;
-- renters may ask for an instructor: the booking goes in without one, and the instructor decides
create or replace function public.renter_instructors() returns table (user_id uuid, name text)
language sql stable security definer set search_path = public as $$
  select m.user_id, m.display_name from members m where m.school_id = public.renter_school() and m.active and (m.role in ('admin', 'instructor') or 'instructor' = any(m.also)) order by 2;
$$;
create or replace function public.renter_request_instructor(p_booking uuid, p_instructor uuid, p_note text) returns uuid
language plpgsql security definer set search_path = public as $$
declare b bookings; v uuid; nm text;
begin
  select * into b from bookings where id = p_booking and person_id = public.my_person() and kind = 'rental' and status = 'booked' and school_id = public.renter_school();
  if b.id is null then raise exception 'Not allowed'; end if;
  if not exists (select 1 from public.renter_instructors() i where i.user_id = p_instructor) then raise exception 'Pick an instructor'; end if;
  if exists (select 1 from booking_requests where booking_id = b.id and status = 'pending') then raise exception 'You already asked an instructor for this rental.'; end if;
  insert into booking_requests (school_id, booking_id, kind, to_user, note) values (b.school_id, b.id, 'renter', p_instructor, left(coalesce(p_note, ''), 300)) returning id into v;
  select name into nm from people where id = b.person_id;
  perform public.notify(b.school_id, p_instructor, 'renter', coalesce(nm, 'A renter') || ' asks you to fly with them', coalesce(p_note, ''), jsonb_build_object('request', v, 'booking', b.id, 'starts', b.starts));
  return v;
end $$;
create or replace function public.renter_requests() returns table (id uuid, booking_id uuid, instructor text, status text, reply text, created_at timestamptz)
language sql stable security definer set search_path = public as $$
  select r.id, r.booking_id, (select display_name from members where school_id = r.school_id and user_id = r.to_user), r.status, r.reply, r.created_at
  from booking_requests r join bookings b on b.id = r.booking_id where r.kind = 'renter' and b.person_id = public.my_person();
$$;
revoke all on function public.renter_instructors(), public.renter_request_instructor(uuid, uuid, text), public.renter_requests() from public, anon;
grant execute on function public.renter_instructors(), public.renter_request_instructor(uuid, uuid, text), public.renter_requests() to authenticated;

-- =====================================================================================
-- Part 13 (2.2): the digital logbook. A finished flight (or ground lesson) is one entry: the basics come from finishing
-- it (Hobbs, tach, instruction time); the rest (route, landings, night, instrument, approaches...) is optional and can be
-- added later. It shows in the instructor's logbook (dual given) and the student's (dual received). Corrections keep the
-- earlier version. Students can also enter their flight time from before, as totals, for the IACRA summary.
-- =====================================================================================
alter table public.bookings add column if not exists log jsonb not null default '{}'::jsonb;
alter table public.bookings drop constraint if exists bookings_log_check;
alter table public.bookings add constraint bookings_log_check check (jsonb_typeof(log) = 'object' and length(log::text) <= 3000);
create table if not exists public.flight_log_history (
  id         bigint generated always as identity primary key,
  booking_id uuid not null references public.bookings(id) on delete cascade,
  school_id  uuid not null references public.schools(id) on delete cascade,
  at         timestamptz not null default now(),
  by_user    uuid default auth.uid(),
  before     jsonb not null
);
alter table public.flight_log_history enable row level security;
revoke all on public.flight_log_history from anon;
revoke insert, update, delete on public.flight_log_history from authenticated;
grant select on public.flight_log_history to authenticated;
drop policy if exists flh_select on public.flight_log_history;
create policy flh_select on public.flight_log_history for select to authenticated using (public.is_office(school_id)
  or exists (select 1 from bookings b where b.id = booking_id and b.instructor_id = auth.uid()));
create or replace function public.flight_log_ok(l jsonb) returns boolean
language plpgsql immutable as $$
declare k text; v numeric;
begin
  if jsonb_typeof(l) <> 'object' then return false; end if;
  for k in select jsonb_object_keys(l) loop
    if k not in ('from', 'to', 'via', 'ldg', 'nldg', 'night', 'xc', 'act', 'sim', 'appr', 'apprType', 'hold', 'track', 'pic', 'sic', 'ftd', 'gnd', 'rmk', 'covered', 'endorse', 'cat', 'cx', 'hp', 'tw') then return false; end if;
    if k in ('from', 'to') and (jsonb_typeof(l->k) <> 'string' or char_length(l->>k) > 6) then return false; end if;
    if k in ('via', 'apprType', 'cat') and (jsonb_typeof(l->k) <> 'string' or char_length(l->>k) > 80) then return false; end if;
    if k in ('rmk', 'covered', 'endorse') and (jsonb_typeof(l->k) <> 'string' or char_length(l->>k) > 600) then return false; end if;
    if k in ('hold', 'track', 'cx', 'hp', 'tw') and jsonb_typeof(l->k) <> 'boolean' then return false; end if;
    if k in ('ldg', 'nldg', 'appr', 'night', 'xc', 'act', 'sim', 'pic', 'sic', 'ftd', 'gnd') then
      if jsonb_typeof(l->k) <> 'number' then return false; end if;
      v := (l->>k)::numeric;
      if v < 0 or (k in ('ldg', 'nldg', 'appr') and (v > 99 or v <> trunc(v))) or (k not in ('ldg', 'nldg', 'appr') and v > 24) then return false; end if;
    end if;
  end loop;
  return true;
end $$;
alter table public.bookings drop constraint if exists bookings_log_ok;
alter table public.bookings add constraint bookings_log_ok check (public.flight_log_ok(log));
-- the instructor on the flight, or the office, adds or corrects the logbook details; the earlier version is kept
create or replace function public.set_flight_log(p_id uuid, p_log jsonb) returns void
language plpgsql security definer set search_path = public as $$
declare b bookings;
begin
  select * into b from bookings where id = p_id for update;
  if b.id is null or not (public.is_office(b.school_id) or (b.instructor_id = auth.uid() and public.is_member(b.school_id))) then raise exception 'Only the instructor on the flight or the office can change its logbook entry'; end if;
  if not public.flight_log_ok(coalesce(p_log, '{}'::jsonb)) then raise exception 'Check the logbook numbers (hours 0 to 24, landings and approaches whole numbers).'; end if;
  if b.log <> '{}'::jsonb and b.log is distinct from p_log then insert into flight_log_history (booking_id, school_id, before) values (b.id, b.school_id, b.log); end if;
  update bookings set log = coalesce(p_log, '{}'::jsonb) where id = p_id;
end $$;
revoke all on function public.set_flight_log(uuid, jsonb) from public, anon;
grant execute on function public.set_flight_log(uuid, jsonb) to authenticated;
-- finished flights for whoever asks: a student's (dual received), a renter's, or an instructor's own (dual given)
create or replace function public.my_flights(p_from date, p_to date) returns table (id uuid, kind text, starts timestamptz, ends timestamptz, aircraft text, model text, instructor text, student text,
  lesson text, hobbs_out numeric, hobbs_in numeric, tach_out numeric, tach_in numeric, instr_hours numeric, log jsonb, role text)
language sql stable security definer set search_path = public as $$
  select b.id, b.kind, b.starts, b.ends, a.data->>'tail', a.data->>'model', (select display_name from members m where m.school_id = b.school_id and m.user_id = b.instructor_id),
         coalesce(nullif(b.who, ''), (select name from students where id = b.student_id), (select name from people where id = b.person_id)), b.lesson_title,
         b.hobbs_out, b.hobbs_in, b.tach_out, b.tach_in, b.instr_hours, b.log,
         case when b.instructor_id = auth.uid() then 'given' when b.student_id is not null and b.student_id = public.my_student() then 'received' else 'own' end
  from bookings b left join aircraft a on a.id = b.aircraft_id
  where b.status = 'done' and (b.starts at time zone 'UTC')::date between coalesce(p_from, '1950-01-01') and coalesce(p_to, '2100-01-01')
    and (b.instructor_id = auth.uid() or (b.student_id is not null and b.student_id = public.my_student()) or (b.person_id is not null and b.person_id = public.my_person() and public.renter_school() is not null))
  order by b.starts;
$$;
revoke all on function public.my_flights(date, date) from public, anon;
grant execute on function public.my_flights(date, date) to authenticated;
-- flight time from before, as totals (every field optional)
create table if not exists public.student_prior (
  student_id uuid primary key references public.students(id) on delete cascade,
  school_id  uuid not null references public.schools(id) on delete cascade,
  data       jsonb not null default '{}'::jsonb,
  updated_at timestamptz not null default now()
);
create or replace function public.prior_ok(l jsonb) returns boolean
language plpgsql immutable as $$
declare k text; v numeric;
begin
  if jsonb_typeof(l) <> 'object' then return false; end if;
  for k in select jsonb_object_keys(l) loop
    if k not in ('total', 'pic', 'sic', 'dual', 'solo', 'xcDual', 'xcSolo', 'xcPic', 'inst', 'nightDual', 'nightLdg', 'nightPic', 'nightLdgPic', 'flights', 'note') then return false; end if;
    if k = 'note' then if jsonb_typeof(l->k) <> 'string' or char_length(l->>k) > 300 then return false; end if; continue; end if;
    if jsonb_typeof(l->k) <> 'number' then return false; end if;
    v := (l->>k)::numeric; if v < 0 or v > 30000 then return false; end if;
  end loop;
  return true;
end $$;
alter table public.student_prior drop constraint if exists student_prior_ok;
alter table public.student_prior add constraint student_prior_ok check (public.prior_ok(data));
alter table public.student_prior enable row level security;
revoke all on public.student_prior from anon;
grant select, insert, update on public.student_prior to authenticated;
drop policy if exists sp_select on public.student_prior;
drop policy if exists sp_insert on public.student_prior;
drop policy if exists sp_update on public.student_prior;
create policy sp_select on public.student_prior for select to authenticated using (student_id = public.my_student() or public.can_see_student(student_id));
create policy sp_insert on public.student_prior for insert to authenticated with check (student_id = public.my_student() and school_id = public.student_school());
create policy sp_update on public.student_prior for update to authenticated using (student_id = public.my_student()) with check (student_id = public.my_student() and school_id = public.student_school());
-- text/email delivery (optional, by the send-notices function): when a notice went out
alter table public.notifications add column if not exists sent_at timestamptz;

-- =====================================================================================
-- Part 14 (2.2): To Bill. The office ticks finished flights off as billed (one or many at once). Kept in the history.
-- =====================================================================================
alter table public.bookings add column if not exists billed_at timestamptz;
alter table public.bookings add column if not exists billed_by uuid;
create or replace function public.bookings_billed_guard() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if (new.billed_at is distinct from old.billed_at or new.billed_by is distinct from old.billed_by) and coalesce(current_setting('ckr.bill', true), '') <> 'on' then
    raise exception 'Only the office marks flights billed';
  end if;
  return new;
end $$;
drop trigger if exists bookings_billed_guard on public.bookings;
create trigger bookings_billed_guard before update on public.bookings for each row execute function public.bookings_billed_guard();
create or replace function public.mark_billed(p_ids uuid[], p_on boolean) returns integer
language plpgsql security definer set search_path = public as $$
declare n integer;
begin
  if exists (select 1 from bookings where id = any(p_ids) and not public.is_billing(school_id)) then raise exception 'Only the office can bill'; end if;
  perform set_config('ckr.bill', 'on', true);
  update bookings set billed_at = case when p_on then now() end, billed_by = case when p_on then auth.uid() end where id = any(p_ids) and status = 'done';
  get diagnostics n = row_count;
  perform set_config('ckr.bill', '', true);
  return n;
end $$;
revoke all on function public.mark_billed(uuid[], boolean) from public, anon;
grant execute on function public.mark_billed(uuid[], boolean) to authenticated;

-- =====================================================================================
-- Part 15 (2.2): at-home practice is multiple choice and scored honestly; the result keeps each topic's score and the
-- questions missed, so the instructor sees what to work on. Flashcard runs (self-graded) are marked and never scored.
-- =====================================================================================
alter table public.practice_results add column if not exists mode text not null default 'quiz' check (mode in ('quiz', 'cards'));
alter table public.practice_results add column if not exists detail jsonb not null default '{}'::jsonb;
alter table public.practice_results drop constraint if exists practice_results_detail_check;
alter table public.practice_results add constraint practice_results_detail_check check (jsonb_typeof(detail) = 'object' and length(detail::text) <= 6000);

-- =====================================================================================
-- Part 16 (2.2): school colors. An admin picks a ready-made scheme or the school's own color; every instructor,
-- office user, student and renter at the school sees it. Only a known scheme name or a plain #rrggbb color is stored.
-- =====================================================================================
alter table public.schools drop constraint if exists schools_theme_ok;
alter table public.schools add constraint schools_theme_ok check (
  settings->'theme' is null or jsonb_typeof(settings->'theme') = 'null' or (
    jsonb_typeof(settings->'theme') = 'object'
    and coalesce(settings->'theme'->>'preset', 'classic') in ('classic', 'sky', 'navy', 'teal', 'forest', 'crimson', 'sunset', 'violet', 'slate', 'custom')
    and (settings->'theme'->>'accent' is null or settings->'theme'->>'accent' ~ '^#[0-9a-fA-F]{6}$')
    and ((settings->'theme') - 'preset' - 'accent') = '{}'::jsonb));
create or replace function public.my_school_brand() returns jsonb
language sql stable security definer set search_path = public as $$
  select jsonb_build_object('name', s.name, 'logo', s.logo, 'phone', s.settings->>'officePhone', 'home', s.home_airport,
    'theme', case when jsonb_typeof(s.settings->'theme') = 'object' then jsonb_build_object('preset', s.settings->'theme'->>'preset', 'accent', s.settings->'theme'->>'accent') end)
  from schools s where s.id = coalesce(public.student_school(), public.renter_school());
$$;
revoke all on function public.my_school_brand() from public, anon;
grant execute on function public.my_school_brand() to authenticated;

-- =====================================================================================
-- Part 17 (2.2): the school decides what students see in their app. While a school is still getting set up, an
-- instructor can use the app on their own and students see only their training. Billing stays hidden from students
-- until the school turns it on; the schedule, documents, practice, logbook and My info can each be switched off.
-- Billing and the schedule are enforced here (students simply can't read them when they're off).
-- =====================================================================================
alter table public.schools drop constraint if exists schools_stushow_ok;
alter table public.schools add constraint schools_stushow_ok check (
  settings->'stuShow' is null or jsonb_typeof(settings->'stuShow') = 'null' or (
    jsonb_typeof(settings->'stuShow') = 'object'
    and ((settings->'stuShow') - 'account' - 'schedule' - 'docs' - 'practice' - 'logbook' - 'myinfo') = '{}'::jsonb
    and not jsonb_path_exists(settings->'stuShow', '$.* ? (@.type() != "boolean")')));
create or replace function public.school_shows(p_school uuid, p_key text) returns boolean
language sql stable security definer set search_path = public as $$
  select case when p_key = 'account' then coalesce(s.settings->'stuShow'->'account' = 'true'::jsonb, false)
              else coalesce(s.settings->'stuShow'->p_key <> 'false'::jsonb, true) end
  from schools s where s.id = p_school;
$$;
revoke all on function public.school_shows(uuid, text) from public, anon;
grant execute on function public.school_shows(uuid, text) to authenticated;
drop policy if exists bk_select on public.bookings;
create policy bk_select on public.bookings for select to authenticated using (public.is_staff(school_id) or (student_id is not null and student_id = public.my_student() and public.school_shows(school_id, 'schedule')));
drop policy if exists ch_select on public.charges;
create policy ch_select on public.charges for select to authenticated using (public.is_billing(school_id) or (student_id = public.my_student() and public.school_shows(school_id, 'account')));
drop policy if exists pm_select on public.payments;
create policy pm_select on public.payments for select to authenticated using (public.is_billing(school_id) or (student_id = public.my_student() and public.school_shows(school_id, 'account')));
create or replace function public.my_school_brand() returns jsonb
language sql stable security definer set search_path = public as $$
  select jsonb_build_object('name', s.name, 'logo', s.logo, 'phone', s.settings->>'officePhone', 'home', s.home_airport,
    'theme', case when jsonb_typeof(s.settings->'theme') = 'object' then jsonb_build_object('preset', s.settings->'theme'->>'preset', 'accent', s.settings->'theme'->>'accent') end,
    'show', jsonb_build_object('account', public.school_shows(s.id, 'account'), 'schedule', public.school_shows(s.id, 'schedule'), 'docs', public.school_shows(s.id, 'docs'),
      'practice', public.school_shows(s.id, 'practice'), 'logbook', public.school_shows(s.id, 'logbook'), 'myinfo', public.school_shows(s.id, 'myinfo')))
  from schools s where s.id = coalesce(public.student_school(), public.renter_school());
$$;
revoke all on function public.my_school_brand() from public, anon;
grant execute on function public.my_school_brand() to authenticated;

-- =====================================================================================
-- Part 18 (2.2): independent students. A school can let its instructors also teach on their own. The instructor's
-- independent students live in the instructor's own private workspace (a school of their own), so nothing about them
-- reaches the school. The one thing that crosses over is time: each side sees only when the instructor is busy on the
-- other side, with no student, airplane or notes. The same-instructor double-booking rule already spans every school.
-- =====================================================================================
create or replace function public.outside_busy(p_school uuid, p_from timestamptz, p_to timestamptz) returns table (user_id uuid, starts timestamptz, ends timestamptz)
language sql stable security definer set search_path = public as $$
  select b.instructor_id, b.starts, b.ends
  from bookings b
  where public.is_member(p_school)
    and b.school_id <> p_school
    and b.status in ('booked', 'done')
    and b.starts < p_to and b.ends > p_from
    and p_to - p_from <= interval '62 days'
    and b.instructor_id in (select m.user_id from members m where m.school_id = p_school and m.active is not false);
$$;
revoke all on function public.outside_busy(uuid, timestamptz, timestamptz) from public, anon;
grant execute on function public.outside_busy(uuid, timestamptz, timestamptz) to authenticated;
alter table public.schools drop constraint if exists schools_indep_ok;
alter table public.schools add constraint schools_indep_ok check (
  (settings->'allowIndep' is null or jsonb_typeof(settings->'allowIndep') = 'boolean')
  and (settings->'personal' is null or jsonb_typeof(settings->'personal') = 'boolean'));

-- =====================================================================================
-- Part 19 (2.2): who sees what, renter checkouts, checkout flights.
-- Administrators (owner, chief pilot) decide what each role may do beyond its own job: give instructors the Office
-- page, take billing away from the office, let maintenance see the office, and so on. Administrators always can do
-- everything; only they change school settings. Editing the syllabus stays a separate, per-instructor permission.
-- =====================================================================================
create or replace function public.role_can(p_role text, p_cap text, p_settings jsonb) returns boolean
language sql immutable set search_path = public as $$
  select case when jsonb_typeof(p_settings->'grants'->p_role->p_cap) = 'boolean' then (p_settings->'grants'->p_role->>p_cap)::boolean
              else (p_role = 'office' and p_cap in ('office', 'billing')) or (p_role = 'maintenance' and p_cap = 'maint') end;
$$;
create or replace function public.can_do(p_school uuid, p_cap text) returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from members m join schools s on s.id = m.school_id
    where m.school_id = p_school and m.user_id = auth.uid() and m.active
      and ((m.role = 'admin' and public.aal_ok())
        or exists (select 1 from unnest(array[m.role] || coalesce(m.also, '{}'::text[])) r where r <> 'admin' and public.role_can(r, p_cap, s.settings))));
$$;
revoke all on function public.can_do(uuid, text) from public, anon;
grant execute on function public.can_do(uuid, text) to authenticated;
create or replace function public.is_office(p_school uuid) returns boolean
language sql stable security definer set search_path = public as $$ select public.can_do(p_school, 'office'); $$;
create or replace function public.is_maint(p_school uuid) returns boolean
language sql stable security definer set search_path = public as $$ select public.can_do(p_school, 'maint'); $$;
create or replace function public.is_billing(p_school uuid) returns boolean
language sql stable security definer set search_path = public as $$ select public.can_do(p_school, 'billing'); $$;
alter table public.schools drop constraint if exists schools_grants_ok;
alter table public.schools add constraint schools_grants_ok check (
  settings->'grants' is null or jsonb_typeof(settings->'grants') = 'null' or (
    jsonb_typeof(settings->'grants') = 'object'
    and ((settings->'grants') - 'instructor' - 'office' - 'maintenance') = '{}'::jsonb
    and not jsonb_path_exists(settings->'grants', '$.* ? (@.type() != "object")')
    and not jsonb_path_exists(settings->'grants', '$.*.keyvalue() ? (!(@.key == "office" || @.key == "billing" || @.key == "billview" || @.key == "maint") || @.value.type() != "boolean")')));

-- renters fly only the airplanes the office has checked them out in
alter table public.people add column if not exists checkouts uuid[] not null default '{}';
create or replace function public.people_checkouts_guard() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if new.checkouts is distinct from old.checkouts and not public.is_office(new.school_id) then raise exception 'Only the office marks checkouts'; end if;
  if cardinality(new.checkouts) > 50 then raise exception 'Too many airplanes'; end if;
  return new;
end $$;
drop trigger if exists people_checkouts_guard on public.people;
create trigger people_checkouts_guard before update on public.people for each row execute function public.people_checkouts_guard();
create or replace function public.renter_fleet() returns table (aircraft_id uuid, tail text, model text)
language sql stable security definer set search_path = public as $$
  select a.id, a.data->>'tail', coalesce(a.data->>'model', '') from aircraft a
  where a.school_id = public.renter_school() and not a.archived and coalesce(a.data->>'tail', '') <> '' and coalesce(a.data->>'hiddenMarker', '') <> 'true' and coalesce(a.data->>'noRent', '') <> 'true'
    and a.id = any(coalesce((select p.checkouts from people p where p.id = public.my_person()), '{}'::uuid[]))
  order by 2;
$$;
create or replace function public.renter_busy(p_from date, p_to date) returns table (aircraft_id uuid, starts timestamptz, ends timestamptz, mine boolean, booking_id uuid, hold boolean)
language plpgsql stable security definer set search_path = public as $$
declare sc uuid := public.renter_school(); me uuid := public.my_person();
begin
  if sc is null then raise exception 'Not allowed'; end if;
  if p_to < p_from or p_to - p_from > 62 then raise exception 'Pick up to two months at a time'; end if;
  return query
    select b.aircraft_id, b.starts, b.ends, b.person_id = me and b.kind = 'rental', case when b.person_id = me and b.kind = 'rental' then b.id end, false
      from bookings b where b.school_id = sc and b.aircraft_id is not null and b.status in ('booked', 'done') and b.starts < (p_to + 1)::timestamptz and b.ends > p_from::timestamptz
        and (b.aircraft_id in (select f.aircraft_id from public.renter_fleet() f) or (b.person_id = me and b.kind = 'rental'))
    union all
    select h.aircraft_id, greatest(h.starts, p_from)::timestamptz, (least(coalesce(h.ends, p_to), p_to) + 1)::timestamptz, false, null::uuid, true
      from aircraft_holds h where h.school_id = sc and not h.lifted and h.starts <= p_to and (h.ends is null or h.ends >= p_from) and h.aircraft_id in (select f.aircraft_id from public.renter_fleet() f);
end $$;
-- (renter_book already refuses any airplane not in renter_fleet(), so checkouts are enforced there too)

-- a checkout flight is its own booking type, so it can have its own color
alter table public.bookings drop constraint if exists bookings_kind_check;
alter table public.bookings add constraint bookings_kind_check check (kind in ('lesson', 'solo', 'discovery', 'checkride', 'rental', 'ground', 'maintenance', 'other', 'checkout'));

-- the school's own colors for each airplane and each booking type (#rrggbb only)
alter table public.schools drop constraint if exists schools_colors_ok;
alter table public.schools add constraint schools_colors_ok check (
  settings->'colors' is null or jsonb_typeof(settings->'colors') = 'null' or (
    jsonb_typeof(settings->'colors') = 'object'
    and ((settings->'colors') - 'ac' - 'kind' - 'ins') = '{}'::jsonb
    and not jsonb_path_exists(settings->'colors', '$.*.* ? (@.type() != "string" || !(@ like_regex "^#[0-9a-fA-F]{6}$"))')
    and not jsonb_path_exists(settings->'colors', '$.* ? (@.type() != "object")')));

-- =====================================================================================
-- Part 20 (2.2): two libraries. The school library (POHs, weight and balance, forms) is kept by administrators and
-- syllabus editors, for every rating or just some. Each instructor also has their own library and their own
-- resources per topic, which reach only their own students (including students shared with them).
-- =====================================================================================
alter table public.documents add column if not exists scope text not null default 'school' check (scope in ('school', 'mine'));
alter table public.documents add column if not exists ratings text[] not null default '{}';
alter table public.documents drop constraint if exists documents_ratings_ok;
alter table public.documents add constraint documents_ratings_ok check (ratings <@ array['private', 'instrument', 'commercial', 'cfi', 'cfii', 'multi']::text[]);
-- the instructors a signed-in student flies with
create or replace function public.my_instructors() returns uuid[]
language sql stable security definer set search_path = public as $$
  select coalesce((select array[s.created_by] || s.shared_with from students s where s.id = public.my_student()), '{}'::uuid[]);
$$;
revoke all on function public.my_instructors() from public, anon;
grant execute on function public.my_instructors() to authenticated;
drop policy if exists doc_select on public.documents;
drop policy if exists doc_insert on public.documents;
create policy doc_select on public.documents for select to authenticated using (
  (public.is_member(school_id) and (scope = 'school' or owner = auth.uid() or public.is_admin(school_id)))
  or (shared and school_id = public.student_school() and (scope = 'school' or owner = any(public.my_instructors()))));
create policy doc_insert on public.documents for insert to authenticated with check (
  public.is_member(school_id) and owner = auth.uid() and (scope = 'mine' or public.can_edit_syllabus(school_id)));
drop policy if exists res_select on public.resources;
create policy res_select on public.resources for select to authenticated using (
  public.is_member(school_id)
  or (school_id = public.student_school() and (scope = 'school' or (scope = 'mine' and owner = any(public.my_instructors())) or student_id = public.my_student())));
do $$ begin
  if exists (select 1 from information_schema.tables where table_schema = 'storage' and table_name = 'objects') then
    execute 'drop policy if exists docs_read on storage.objects';
    execute $p$create policy docs_read on storage.objects for select to authenticated using (bucket_id = 'docs' and exists (
      select 1 from public.documents d where d.path = objects.name and (
        (public.is_member(d.school_id) and (d.scope = 'school' or d.owner = auth.uid() or public.is_admin(d.school_id)))
        or (d.shared and d.school_id = public.student_school() and (d.scope = 'school' or d.owner = any(public.my_instructors()))))))$p$;
  end if;
exception when insufficient_privilege then null;
end $$;

-- =====================================================================================
-- Part 21 (2.2): an instructor can add their own points to an area's "What to cover" (they see them; other
-- instructors may review and take them). Syllabus editors can add points for everyone at the school.
-- =====================================================================================
create table if not exists public.cover_points (
  id         uuid primary key default gen_random_uuid(),
  school_id  uuid not null references public.schools(id) on delete cascade,
  topic      text not null check (char_length(topic) between 1 and 60),
  scope      text not null default 'mine' check (scope in ('mine', 'school')),
  points     text[] not null check (cardinality(points) between 1 and 20 and char_length(array_to_string(points, '|')) <= 4000),
  created_by uuid default auth.uid() references auth.users(id) on delete set null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (school_id, topic, scope, created_by)
);
alter table public.cover_points enable row level security;
drop policy if exists cp_select on public.cover_points;
drop policy if exists cp_insert on public.cover_points;
drop policy if exists cp_update on public.cover_points;
drop policy if exists cp_delete on public.cover_points;
create policy cp_select on public.cover_points for select to authenticated using (public.is_member(school_id));
create policy cp_insert on public.cover_points for insert to authenticated with check (public.is_member(school_id) and created_by = auth.uid() and (scope = 'mine' or public.can_edit_syllabus(school_id)));
create policy cp_update on public.cover_points for update to authenticated using (created_by = auth.uid() or public.is_admin(school_id))
  with check (public.is_member(school_id) and (scope = 'mine' or public.can_edit_syllabus(school_id)));
create policy cp_delete on public.cover_points for delete to authenticated using (created_by = auth.uid() or public.is_admin(school_id));
grant select, insert, update, delete on public.cover_points to authenticated;

-- =====================================================================================
-- Part 22 (2.2): billing in two strengths, and a hold after too many unpaid flights.
-- "billview" lets an instructor see only what their own students owe and how many flights are unpaid: no charges,
-- no payments, no payment details, no other students. "billing" is the full office ability (charging, payments).
-- The owner can set how many unpaid flights a student may have; at that number new bookings for the student stop
-- (the office can still book, and the hold lifts by itself once they pay).
-- =====================================================================================
-- flights flown (finished bookings) that are not paid for yet: unbilled ones, plus the newest billed ones the balance still covers
create or replace function public.unpaid_flights(p_student uuid) returns integer
language plpgsql stable security definer set search_path = public as $$
declare bal numeric; n int := 0; r record; acc numeric := 0;
begin
  select coalesce((select sum(amount) from charges where student_id = p_student and not voided), 0) - coalesce((select sum(amount) from payments where student_id = p_student and not voided), 0) into bal;
  select count(*) into n from bookings b where b.student_id = p_student and b.status = 'done' and b.kind <> 'maintenance' and b.billed_at is null
    and not exists (select 1 from charges c where c.booking_id = b.id and not c.voided);
  if bal > 0.005 then
    for r in select b.id, coalesce((select sum(amount) from charges c where c.booking_id = b.id and not c.voided), 0) amt from bookings b
             where b.student_id = p_student and b.status = 'done' and exists (select 1 from charges c where c.booking_id = b.id and not c.voided) order by b.starts desc loop
      exit when acc >= bal - 0.005; acc := acc + r.amt; n := n + 1;
    end loop;
  end if;
  return n;
end $$;
revoke all on function public.unpaid_flights(uuid) from public, anon;
-- an instructor's own students: what they owe and how many flights are unpaid, nothing else
create or replace function public.my_student_balances(p_school uuid) returns table (student_id uuid, name text, balance numeric, unpaid integer, last_payment date, on_hold boolean)
language sql stable security definer set search_path = public as $$
  select s.id, s.name,
    coalesce((select sum(amount) from charges c where c.student_id = s.id and not c.voided), 0) - coalesce((select sum(amount) from payments p where p.student_id = s.id and not p.voided), 0),
    public.unpaid_flights(s.id),
    (select max(day) from payments p where p.student_id = s.id and not p.voided),
    coalesce((select (settings->>'holdAfter')::int from schools where id = p_school), 0) > 0 and public.unpaid_flights(s.id) >= (select (settings->>'holdAfter')::int from schools where id = p_school)
  from students s
  where s.school_id = p_school and (public.is_billing(p_school) or (public.can_do(p_school, 'billview') and (s.created_by = auth.uid() or auth.uid() = any(s.shared_with))));
$$;
revoke all on function public.my_student_balances(uuid) from public, anon;
grant execute on function public.my_student_balances(uuid) to authenticated;
alter table public.schools drop constraint if exists schools_holdafter_ok;
alter table public.schools add constraint schools_holdafter_ok check (settings->'holdAfter' is null or jsonb_typeof(settings->'holdAfter') = 'null' or (jsonb_typeof(settings->'holdAfter') = 'number' and (settings->>'holdAfter')::numeric between 1 and 20 and (settings->>'holdAfter')::numeric = floor((settings->>'holdAfter')::numeric)));
create or replace function public.bookings_unpaid_hold() returns trigger
language plpgsql security definer set search_path = public as $$
declare lim int; n int;
begin
  if new.student_id is null or new.status <> 'booked' or new.kind = 'maintenance' then return new; end if;
  if tg_op = 'UPDATE' and old.status = 'booked' and old.student_id is not distinct from new.student_id then return new; end if;
  select nullif(settings->>'holdAfter', '')::int into lim from schools where id = new.school_id;
  if lim is null or lim < 1 or public.is_billing(new.school_id) then return new; end if;
  n := public.unpaid_flights(new.student_id);
  if n >= lim then raise exception 'Billing hold: % unpaid flight(s). The student needs to pay before booking more (the office can still book).', n; end if;
  return new;
end $$;
drop trigger if exists bookings_unpaid_hold on public.bookings;
create trigger bookings_unpaid_hold before insert or update on public.bookings for each row execute function public.bookings_unpaid_hold();

-- =====================================================================================
-- Part 23 (2.2): homework is a checklist. The student ticks an item when they've reviewed it; their instructors can
-- see what was ticked. A new weak grade on the same area makes a new item, so ticking never hides a fresh problem.
-- =====================================================================================
create table if not exists public.homework_done (
  student_id uuid not null references public.students(id) on delete cascade,
  item       text not null check (char_length(item) between 1 and 200),
  done_at    timestamptz not null default now(),
  primary key (student_id, item)
);
alter table public.homework_done enable row level security;
drop policy if exists hd_select on public.homework_done;
drop policy if exists hd_insert on public.homework_done;
drop policy if exists hd_delete on public.homework_done;
create policy hd_select on public.homework_done for select to authenticated using (student_id = public.my_student() or public.can_see_student(student_id));
create policy hd_insert on public.homework_done for insert to authenticated with check (student_id = public.my_student());
create policy hd_delete on public.homework_done for delete to authenticated using (student_id = public.my_student());
grant select, insert, delete on public.homework_done to authenticated;

-- =====================================================================================
-- Part 24 (2.2): who edits the syllabus and lessons is the owner's choice, set in School -> Set-up:
--   sylEdit = 'chief' (default): only people ticked as Chief instructor (members.can_edit_syllabus)
--   sylEdit = 'all'           : every instructor at the school
--   ownerSyl = false          : administrators (owners) don't edit it unless also ticked as Chief instructor
-- =====================================================================================
alter table public.schools drop constraint if exists schools_syledit_ok;
alter table public.schools add constraint schools_syledit_ok check (
  (settings->'sylEdit' is null or settings->>'sylEdit' in ('chief', 'all'))
  and (settings->'ownerSyl' is null or jsonb_typeof(settings->'ownerSyl') = 'boolean'));
create or replace function public.can_edit_syllabus(p_school uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from members m join schools s on s.id = m.school_id
    where m.school_id = p_school and m.user_id = auth.uid() and m.active
      and (m.can_edit_syllabus
        or (m.role = 'admin' and coalesce((s.settings->>'ownerSyl')::boolean, true))
        or (s.settings->>'sylEdit' = 'all' and (m.role = 'instructor' or 'instructor' = any(m.also)))));
$$;
revoke all on function public.can_edit_syllabus(uuid) from public, anon;
grant execute on function public.can_edit_syllabus(uuid) to authenticated;

-- =====================================================================================
-- Part 25 (2.2): more ratings for the document libraries (CFII and multi-engine), ready for their syllabi.
-- Only widens the allowed list: nothing existing changes.
-- =====================================================================================
alter table public.documents drop constraint if exists documents_ratings_ok;
alter table public.documents add constraint documents_ratings_ok check (ratings <@ array['private', 'instrument', 'commercial', 'cfi', 'cfii', 'multi']::text[]);

-- =====================================================================================
-- Part 26 (2.2): one login for someone who is both a student and staff (an owner or office staff in training).
-- Off for everyone by default. Only an administrator can allow it, per student; then that student may join their
-- own school with the staff invite link and keeps their training exactly as it is.
-- =====================================================================================
alter table public.students add column if not exists staff_ok boolean not null default false;
create or replace function public.students_staff_ok_guard() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if tg_op = 'INSERT' then
    if new.staff_ok and not public.is_admin(new.school_id) then raise exception 'Only an administrator can allow staff access'; end if;
  elsif new.staff_ok is distinct from old.staff_ok and not public.is_admin(new.school_id) then
    raise exception 'Only an administrator can allow staff access';
  end if;
  return new;
end $$;
drop trigger if exists students_staff_ok_guard on public.students;
create trigger students_staff_ok_guard before insert or update on public.students for each row execute function public.students_staff_ok_guard();
create or replace function public.members_no_student() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if exists (select 1 from student_accounts sa where sa.user_id = new.user_id)
     and not exists (select 1 from student_accounts sa join students st on st.id = sa.student_id
                     where sa.user_id = new.user_id and st.staff_ok and st.school_id = new.school_id) then
    raise exception 'This is a student account. Instructors need their own account.';
  end if;
  if exists (select 1 from renter_accounts where user_id = new.user_id) then raise exception 'This is a renter account. Staff need their own account.'; end if;
  return new;
end $$;

-- =====================================================================================
-- Part 27 (2.2): "Report a problem" from any page, for everyone. The school's administrators get a notice and can
-- read the report; the person who sent it can see their own.
-- =====================================================================================
create table if not exists public.problem_reports (
  id         uuid primary key default gen_random_uuid(),
  school_id  uuid references public.schools(id) on delete cascade,
  user_id    uuid not null default auth.uid() references auth.users(id) on delete cascade,
  page       text not null default '' check (char_length(page) <= 120),
  note       text not null check (char_length(note) between 3 and 2000),
  info       jsonb not null default '{}'::jsonb check (length(info::text) <= 2000),
  status     text not null default 'new' check (status in ('new', 'seen', 'fixed')),
  created_at timestamptz not null default now()
);
alter table public.problem_reports enable row level security;
revoke all on public.problem_reports from anon;
revoke insert on public.problem_reports from authenticated;
grant select, update on public.problem_reports to authenticated;
drop policy if exists pr_select on public.problem_reports;
drop policy if exists pr_update on public.problem_reports;
create policy pr_select on public.problem_reports for select to authenticated using (user_id = auth.uid() or public.is_admin(school_id));
create policy pr_update on public.problem_reports for update to authenticated using (public.is_admin(school_id)) with check (public.is_admin(school_id));
create or replace function public.report_problem(p_school uuid, p_page text, p_note text, p_info jsonb) returns uuid
language plpgsql security definer set search_path = public as $$
declare rid uuid; sc uuid := p_school; a record;
begin
  if auth.uid() is null then raise exception 'Sign in first'; end if;
  if char_length(coalesce(trim(p_note), '')) < 3 then raise exception 'Say a few words about what went wrong.'; end if;
  -- only a school you belong to (staff, student or renter); otherwise the report has no school
  if sc is not null and not (public.is_member(sc) or sc = public.student_school() or exists (select 1 from renter_accounts where user_id = auth.uid() and school_id = sc)) then sc := null; end if;
  if (select count(*) from problem_reports where user_id = auth.uid() and created_at > now() - interval '1 hour') >= 10 then raise exception 'That''s a lot of reports in an hour. Try again a little later.'; end if;
  insert into problem_reports (school_id, user_id, page, note, info) values (sc, auth.uid(), left(coalesce(p_page, ''), 120), left(trim(p_note), 2000), coalesce(p_info, '{}'::jsonb))
    returning id into rid;
  if sc is not null then
    for a in select user_id from members where school_id = sc and role = 'admin' and active loop
      perform public.notify(sc, a.user_id, 'problem', 'Problem reported', left(trim(p_note), 300), jsonb_build_object('report', rid, 'page', left(coalesce(p_page, ''), 120)));
    end loop;
  end if;
  return rid;
end $$;
revoke all on function public.report_problem(uuid, text, text, jsonb) from public, anon;
grant execute on function public.report_problem(uuid, text, text, jsonb) to authenticated;

-- =====================================================================================
-- Part 28 (2.2): Hobbs check before billing. An instructor's Hobbs/tach is "entered" and waits for the office to check it;
-- nothing is charged until billing staff check it (their own entry from the paper or binder counts as the check).
-- The lesson page can also store the flight timer's estimate (time_est) so the office sees it, marked as not confirmed.
-- =====================================================================================
do $$ begin
  if not exists (select 1 from information_schema.columns where table_schema = 'public' and table_name = 'bookings' and column_name = 'hobbs_checked_at') then
    alter table public.bookings add column hobbs_checked_at timestamptz;
    alter table public.bookings add column hobbs_checked_by uuid;
    -- flights finished before this change were already charged when finished: treat them as checked (runs once)
    update public.bookings set hobbs_checked_at = coalesce(completed_at, now()), hobbs_checked_by = completed_by where status = 'done';
  end if;
end $$;
alter table public.bookings add column if not exists time_est numeric;
alter table public.bookings drop constraint if exists bookings_time_est_ok;
alter table public.bookings add constraint bookings_time_est_ok check (time_est is null or (time_est >= 0 and time_est <= 24));

create or replace function public.bookings_hobbs_guard() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if coalesce(current_setting('ckr.hobbs', true), '') = 'on' then return new; end if;
  if new.hobbs_checked_at is distinct from old.hobbs_checked_at or new.hobbs_checked_by is distinct from old.hobbs_checked_by then
    raise exception 'Only the office checks Hobbs times';
  end if;
  if old.hobbs_checked_at is not null and (new.hobbs_out is distinct from old.hobbs_out or new.hobbs_in is distinct from old.hobbs_in
      or new.tach_out is distinct from old.tach_out or new.tach_in is distinct from old.tach_in or new.instr_hours is distinct from old.instr_hours) then
    raise exception 'The office has already checked this flight''s times. Ask the office to change them.';
  end if;
  return new;
end $$;
drop trigger if exists bookings_hobbs_guard on public.bookings;
create trigger bookings_hobbs_guard before update on public.bookings for each row execute function public.bookings_hobbs_guard();

-- is billing switched on for a school (the Billing feature, or a school/full set-up with no override)
create or replace function public.billing_on(p_school uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select coalesce((select (settings->'features'->>'billing')::boolean from schools where id = p_school),
    coalesce((select settings->>'kind' from schools where id = p_school), 'full') in ('school', 'full'));
$$;
revoke all on function public.billing_on(uuid) from public, anon;
grant execute on function public.billing_on(uuid) to authenticated;
-- the charges for a checked flight (once per booking)
create or replace function public.charge_booking(p_id uuid) returns void
language plpgsql security definer set search_path = public as $$
declare b bookings; r rates; hrs numeric; billing boolean;
begin
  select * into b from bookings where id = p_id;
  if exists (select 1 from charges where booking_id = p_id and not coalesce(voided, false)) then return; end if;
  billing := coalesce((select (settings->'features'->>'billing')::boolean from schools where id = b.school_id), coalesce((select settings->>'kind' from schools where id = b.school_id), 'full') in ('school', 'full'));
  if not billing or b.student_id is null then return; end if;
  hrs := coalesce(b.hobbs_in - b.hobbs_out, b.tach_in - b.tach_out);
  if b.aircraft_id is not null and hrs is not null then
    select * into r from rates where school_id = b.school_id and kind = 'aircraft' and ref_id = b.aircraft_id;
    if found then
      insert into charges (school_id, student_id, booking_id, day, description, qty, rate, amount, created_by)
      values (b.school_id, b.student_id, b.id, (b.starts at time zone 'UTC')::date, left(r.name || ' (' || case r.basis when 'tach' then 'tach' else 'Hobbs' end || ')', 120),
        case when r.basis = 'tach' and b.tach_in is not null then b.tach_in - b.tach_out else hrs end, r.per_hour,
        round(r.per_hour * case when r.basis = 'tach' and b.tach_in is not null then b.tach_in - b.tach_out else hrs end, 2), auth.uid());
    end if;
  end if;
  if b.instructor_id is not null and coalesce(b.instr_hours, 0) > 0 then
    select * into r from rates where school_id = b.school_id and kind = 'instructor' and ref_id = b.instructor_id;
    if not found then select * into r from rates where school_id = b.school_id and kind = 'instructor' and ref_id is null; end if;
    if found then
      insert into charges (school_id, student_id, booking_id, day, description, qty, rate, amount, created_by)
      values (b.school_id, b.student_id, b.id, (b.starts at time zone 'UTC')::date, left('Instruction: ' || r.name, 120), b.instr_hours, r.per_hour, round(r.per_hour * b.instr_hours, 2), auth.uid());
    end if;
  end if;
end $$;
revoke all on function public.charge_booking(uuid) from public, anon, authenticated;

-- finishing a flight: the instructor's numbers are "entered"; billing staff's numbers are checked and charged.
-- An entered flight can be corrected by its instructor or the office until it's checked.
create or replace function public.complete_booking(p_id uuid, p_hobbs_out numeric, p_hobbs_in numeric, p_tach_out numeric, p_tach_in numeric, p_instr numeric) returns void
language plpgsql security definer set search_path = public as $$
declare b bookings; hrs numeric; ihrs numeric; ac aircraft; v_mx jsonb; checker boolean;
begin
  select * into b from bookings where id = p_id for update;
  if not found or not (public.is_office(b.school_id) or (b.instructor_id = auth.uid() and public.is_member(b.school_id))) then raise exception 'Not allowed'; end if;
  -- a checked flight is locked, except that billing staff may still correct one that has no charges and isn't billed
  -- (an independent CFI, or a school with billing off, fixing a typo)
  if b.status = 'done' and b.hobbs_checked_at is not null and not ((public.is_billing(b.school_id) or not public.billing_on(b.school_id)) and b.billed_at is null
      and not exists (select 1 from charges c where c.booking_id = b.id and not coalesce(c.voided, false))) then
    raise exception 'The office has already checked this flight. Ask the office to change it.';
  end if;
  if b.status = 'cancelled' then raise exception 'That booking was cancelled.'; end if;
  if b.status not in ('booked', 'done') then raise exception 'That booking can''t be finished.'; end if;
  if (p_hobbs_out is null) <> (p_hobbs_in is null) or (p_tach_out is null) <> (p_tach_in is null) then raise exception 'Enter both the out and in numbers.'; end if;
  if p_hobbs_in < p_hobbs_out or p_tach_in < p_tach_out then raise exception 'The "in" number can''t be lower than the "out" number.'; end if;
  if p_hobbs_in - p_hobbs_out > 24 or p_tach_in - p_tach_out > 24 then raise exception 'That''s more than 24 hours. Check the numbers.'; end if;
  if p_instr is not null and (p_instr < 0 or p_instr > 24) then raise exception 'Instruction time is 0 to 24 hours.'; end if;
  -- with billing off there's no office check: the instructor's numbers stand (nothing is charged)
  checker := public.is_billing(b.school_id) or not public.billing_on(b.school_id);
  hrs := coalesce(p_hobbs_in - p_hobbs_out, p_tach_in - p_tach_out);
  perform set_config('ckr.hobbs', 'on', true);
  if b.instructor_id is null and coalesce(p_instr, 0) > 0 then
    if not public.is_member(b.school_id) then raise exception 'Only an instructor can add dual time.'; end if;
    begin update bookings set instructor_id = auth.uid() where id = p_id; exception when exclusion_violation then raise exception 'You''re booked on another flight then.'; end;
    b.instructor_id := auth.uid();
  end if;
  ihrs := coalesce(p_instr, case when b.instructor_id is not null and b.kind not in ('solo', 'rental', 'maintenance') then coalesce(hrs, extract(epoch from (b.ends - b.starts)) / 3600.0) else 0 end);
  update bookings set status = 'done', hobbs_out = p_hobbs_out, hobbs_in = p_hobbs_in, tach_out = p_tach_out, tach_in = p_tach_in, instr_hours = ihrs,
    completed_by = case when b.status = 'done' and not checker then completed_by else auth.uid() end, completed_at = coalesce(completed_at, now()),
    hobbs_checked_at = case when checker then now() end, hobbs_checked_by = case when checker then auth.uid() end where id = p_id;
  perform set_config('ckr.hobbs', '', true);
  if b.aircraft_id is not null and p_tach_in is not null then
    select * into ac from aircraft where id = b.aircraft_id;
    v_mx := coalesce(ac.mx, '{}'::jsonb);
    if coalesce(nullif(v_mx->>'tach', '')::numeric, 0) <= p_tach_in then
      v_mx := jsonb_set(v_mx, '{tach}', to_jsonb(p_tach_in));
      v_mx := jsonb_set(v_mx, '{log}', coalesce(v_mx->'log', '[]'::jsonb) || jsonb_build_array(jsonb_build_object('tach', p_tach_in, 'day', (b.starts at time zone 'UTC')::date, 'at', (extract(epoch from now()) * 1000)::bigint, 'by', auth.uid(), 'src', 'booking')));
      update aircraft set mx = v_mx where id = b.aircraft_id;
    end if;
  end if;
  if checker then perform public.charge_booking(p_id); end if;
end $$;
revoke all on function public.complete_booking(uuid, numeric, numeric, numeric, numeric, numeric) from public, anon;
grant execute on function public.complete_booking(uuid, numeric, numeric, numeric, numeric, numeric) to authenticated;

-- the lesson page's timer estimate, shown to the office as "not confirmed"; never used for billing
create or replace function public.note_time_est(p_id uuid, p_hours numeric) returns void
language plpgsql security definer set search_path = public as $$
declare b bookings;
begin
  select * into b from bookings where id = p_id;
  if not found or not (public.is_office(b.school_id) or (b.instructor_id = auth.uid() and public.is_member(b.school_id))) then raise exception 'Not allowed'; end if;
  if p_hours is not null and (p_hours < 0 or p_hours > 24) then raise exception 'The timer estimate must be 0 to 24 hours.'; end if;
  perform set_config('ckr.hobbs', 'on', true);
  update bookings set time_est = round(p_hours, 1) where id = p_id;
  perform set_config('ckr.hobbs', '', true);
end $$;
revoke all on function public.note_time_est(uuid, numeric) from public, anon;
grant execute on function public.note_time_est(uuid, numeric) to authenticated;

-- billing staff can only mark checked flights billed
create or replace function public.mark_billed(p_ids uuid[], p_on boolean) returns integer
language plpgsql security definer set search_path = public as $$
declare n integer;
begin
  if exists (select 1 from bookings where id = any(p_ids) and not public.is_billing(school_id)) then raise exception 'Only the office can bill'; end if;
  if p_on and exists (select 1 from bookings where id = any(p_ids) and status = 'done' and hobbs_checked_at is null) then raise exception 'Check the Hobbs times first. Nothing is billed until it''s checked.'; end if;
  perform set_config('ckr.bill', 'on', true);
  update bookings set billed_at = case when p_on then now() end, billed_by = case when p_on then auth.uid() end where id = any(p_ids) and status = 'done';
  get diagnostics n = row_count;
  perform set_config('ckr.bill', '', true);
  return n;
end $$;
revoke all on function public.mark_billed(uuid[], boolean) from public, anon;
grant execute on function public.mark_billed(uuid[], boolean) to authenticated;

-- =====================================================================================
-- Part 29 (2.2): Requests inbox, student self-cancel, flight reminders, and settings for safety minimums,
-- payment instructions and text/email notices.
-- A request is anything someone asks for, in the app, at the desk, on the phone or on the ramp: reschedule or cancel,
-- a change of instructor, a copy of records, a billing question, a squawk. Each has an owner (office, chief instructor
-- or instructor) and is open or done. Students make their own; staff log them for anyone (walk-ins and callers too).
-- =====================================================================================
create table if not exists public.requests (
  id          uuid primary key default gen_random_uuid(),
  school_id   uuid not null references public.schools(id) on delete cascade,
  kind        text not null check (kind in ('reschedule', 'cancel', 'instructor', 'records', 'billing', 'question', 'squawk', 'other')),
  student_id  uuid references public.students(id) on delete set null,
  booking_id  uuid references public.bookings(id) on delete set null,
  from_user   uuid references auth.users(id) on delete set null default auth.uid(),
  from_name   text not null default '' check (char_length(from_name) <= 80),
  via         text not null default 'app' check (via in ('app', 'desk', 'phone', 'ramp')),
  to_role     text not null default 'office' check (to_role in ('office', 'chief', 'instructor')),
  note        text not null default '' check (char_length(note) <= 1000),
  status      text not null default 'open' check (status in ('open', 'done')),
  reply       text not null default '' check (char_length(reply) <= 500),
  done_by     uuid,
  done_at     timestamptz,
  created_at  timestamptz not null default now()
);
create index if not exists requests_school_idx on public.requests (school_id, status, created_at desc);
alter table public.requests enable row level security;
drop policy if exists rq_select on public.requests;
create policy rq_select on public.requests for select to authenticated using (public.is_staff(school_id) or from_user = auth.uid() or (student_id is not null and student_id = public.my_student()));
revoke all on public.requests from anon;
grant select on public.requests to authenticated;

create or replace function public.make_request(p_school uuid, p_kind text, p_note text, p_student uuid, p_booking uuid, p_via text, p_name text, p_to text) returns uuid
language plpgsql security definer set search_path = public as $$
declare rid uuid; staff boolean; sid uuid := p_student; who text; dest text := coalesce(nullif(p_to, ''), 'office'); m record; st students;
begin
  if auth.uid() is null then raise exception 'Not allowed'; end if;
  staff := public.is_staff(p_school);
  if not staff then
    if p_school is distinct from public.student_school() then raise exception 'Not allowed'; end if;
    sid := public.my_student();
    if p_kind = 'squawk' then raise exception 'Tell your instructor or the office about a squawk.'; end if;
    p_via := 'app'; p_name := '';
    if p_kind = 'instructor' then dest := 'chief'; elsif dest = 'chief' then dest := 'office'; end if;
  end if;
  if sid is not null and not exists (select 1 from students where id = sid and school_id = p_school) then raise exception 'Not allowed'; end if;
  if p_booking is not null and not exists (select 1 from bookings where id = p_booking and school_id = p_school and (staff or student_id = sid)) then raise exception 'Not allowed'; end if;
  if char_length(trim(coalesce(p_note, ''))) < 2 and p_kind in ('question', 'other', 'billing', 'squawk') then raise exception 'Say what it''s about in a few words.'; end if;
  if (select count(*) from requests where from_user = auth.uid() and created_at > now() - interval '1 hour') >= 20 then raise exception 'That''s a lot of requests in an hour. Try again a little later.'; end if;
  insert into requests (school_id, kind, student_id, booking_id, from_name, via, to_role, note)
    values (p_school, p_kind, sid, p_booking, left(trim(coalesce(p_name, '')), 80), coalesce(nullif(p_via, ''), 'app'), dest, left(trim(coalesce(p_note, '')), 1000))
    returning id into rid;
  select * into st from students where id = sid;
  who := coalesce(nullif(trim(p_name), ''), st.name, (select display_name from members where user_id = auth.uid() and school_id = p_school limit 1), 'Someone');
  for m in select user_id from members where school_id = p_school and active and (
      (dest = 'office' and role in ('admin', 'office')) or (dest = 'chief' and (can_edit_syllabus or role = 'admin')) or (dest = 'instructor' and user_id = st.created_by)) loop
    perform public.notify(p_school, m.user_id, 'request', who || ': ' || case p_kind when 'reschedule' then 'reschedule' when 'cancel' then 'cancel a flight' when 'instructor' then 'change of instructor'
      when 'records' then 'copy of records' when 'billing' then 'billing question' when 'squawk' then 'squawk' when 'question' then 'question' else 'request' end, left(coalesce(p_note, ''), 300), jsonb_build_object('request', rid));
  end loop;
  -- nobody matched (no instructor on file, nobody in the office): the owners get it
  if not exists (select 1 from notifications where ref->>'request' = rid::text) then
    for m in select user_id from members where school_id = p_school and active and role = 'admin' loop
      perform public.notify(p_school, m.user_id, 'request', who || ': request', left(coalesce(p_note, ''), 300), jsonb_build_object('request', rid));
    end loop;
  end if;
  return rid;
end $$;
revoke all on function public.make_request(uuid, text, text, uuid, uuid, text, text, text) from public, anon;
grant execute on function public.make_request(uuid, text, text, uuid, uuid, text, text, text) to authenticated;

create or replace function public.close_request(p_id uuid, p_done boolean, p_reply text) returns void
language plpgsql security definer set search_path = public as $$
declare r requests; u uuid;
begin
  select * into r from requests where id = p_id;
  if not found or not public.is_staff(r.school_id) then raise exception 'Not allowed'; end if;
  update requests set status = case when p_done then 'done' else 'open' end, reply = left(coalesce(p_reply, ''), 500),
    done_by = case when p_done then auth.uid() end, done_at = case when p_done then now() end where id = p_id;
  if p_done then
    u := coalesce((select user_id from student_accounts where student_id = r.student_id), r.from_user);
    perform public.notify(r.school_id, u, 'request', 'Your request is done', left(coalesce(nullif(p_reply, ''), 'The school has taken care of it.'), 300), jsonb_build_object('request', p_id));
  end if;
end $$;
revoke all on function public.close_request(uuid, boolean, text) from public, anon;
grant execute on function public.close_request(uuid, boolean, text) to authenticated;

-- students cancel their own flight up to the school's cutoff (settings.cancelHours, default 24); closer in, they ask the office
alter table public.schools drop constraint if exists schools_cancelhours_ok;
alter table public.schools add constraint schools_cancelhours_ok check (settings->'cancelHours' is null or jsonb_typeof(settings->'cancelHours') = 'null'
  or (jsonb_typeof(settings->'cancelHours') = 'number' and (settings->>'cancelHours')::numeric between 0 and 168));
create or replace function public.student_cancel_booking(p_id uuid, p_why text) returns void
language plpgsql security definer set search_path = public as $$
declare b bookings; h numeric; nm text;
begin
  select * into b from bookings where id = p_id for update;
  if not found or b.student_id is null or b.student_id is distinct from public.my_student() then raise exception 'Not allowed'; end if;
  if b.status <> 'booked' then raise exception 'That flight isn''t booked any more.'; end if;
  h := coalesce((select (settings->>'cancelHours')::numeric from schools where id = b.school_id), 24);
  if b.starts < now() + make_interval(mins => (h * 60)::int) then raise exception 'It''s less than % hours away. Ask the office to cancel it.', h; end if;
  update bookings set status = 'cancelled', notes = left(trim(coalesce(b.notes, '') || ' Cancelled by the student' || case when coalesce(trim(p_why), '') <> '' then ': ' || trim(p_why) else '' end || '.'), 300) where id = p_id;
  select name into nm from students where id = b.student_id;
  perform public.notify(b.school_id, b.instructor_id, 'booking', coalesce(nm, 'Your student') || ' cancelled', to_char(b.starts at time zone 'UTC', 'Mon DD HH24:MI') || coalesce(' · ' || nullif(trim(p_why), ''), ''), jsonb_build_object('booking', b.id, 'starts', b.starts));
  perform public.notify(b.school_id, m.user_id, 'booking', coalesce(nm, 'A student') || ' cancelled', to_char(b.starts at time zone 'UTC', 'Mon DD HH24:MI'), jsonb_build_object('booking', b.id, 'starts', b.starts))
    from members m where m.school_id = b.school_id and m.active and m.role = 'office';
end $$;
revoke all on function public.student_cancel_booking(uuid, text) from public, anon;
grant execute on function public.student_cancel_booking(uuid, text) to authenticated;

-- reminders the day before: queued as notices; the send-notices function texts/emails them when the school turns it on
alter table public.bookings add column if not exists reminded_at timestamptz;
create or replace function public.queue_flight_reminders() returns integer
language plpgsql security definer set search_path = public as $$
declare b record; n integer := 0; t text;
begin
  for b in select * from bookings where status = 'booked' and reminded_at is null and kind <> 'maintenance' and starts between now() + interval '20 hours' and now() + interval '28 hours' loop
    t := 'Reminder: ' || case b.kind when 'ground' then 'ground lesson' when 'checkride' then 'checkride' when 'rental' then 'rental' else 'flight' end || ' tomorrow';
    perform public.notify(b.school_id, (select user_id from student_accounts where student_id = b.student_id), 'reminder', t, coalesce(b.lesson_title, ''), jsonb_build_object('booking', b.id, 'starts', b.starts));
    perform public.notify(b.school_id, (select user_id from renter_accounts where person_id = b.person_id), 'reminder', t, '', jsonb_build_object('booking', b.id, 'starts', b.starts));
    perform public.notify(b.school_id, b.instructor_id, 'reminder', t, coalesce(nullif(b.who, ''), (select name from students where id = b.student_id), ''), jsonb_build_object('booking', b.id, 'starts', b.starts));
    update bookings set reminded_at = now() where id = b.id; n := n + 1;
  end loop;
  return n;
end $$;
revoke all on function public.queue_flight_reminders() from public, anon, authenticated;

-- settings shapes: safety minimums by stage, payment instructions, and the text/email set-up
alter table public.schools drop constraint if exists schools_mins_ok;
alter table public.schools add constraint schools_mins_ok check (settings->'mins' is null or jsonb_typeof(settings->'mins') in ('object', 'null'));
alter table public.schools drop constraint if exists schools_payinfo_ok;
alter table public.schools add constraint schools_payinfo_ok check (settings->'payInfo' is null or jsonb_typeof(settings->'payInfo') = 'null'
  or (jsonb_typeof(settings->'payInfo') = 'string' and char_length(settings->>'payInfo') <= 1000));
alter table public.schools drop constraint if exists schools_messaging_ok;
alter table public.schools add constraint schools_messaging_ok check (settings->'messaging' is null or jsonb_typeof(settings->'messaging') = 'null'
  or (jsonb_typeof(settings->'messaging') = 'object' and coalesce(settings->'messaging'->>'provider', '') in ('', 'resend', 'twilio', 'both')));
-- the student/renter app also needs the cancel cutoff, payment instructions and safety minimums (all non-sensitive)
create or replace function public.my_school_brand() returns jsonb
language sql stable security definer set search_path = public as $$
  select jsonb_build_object('name', s.name, 'logo', s.logo, 'phone', s.settings->>'officePhone', 'home', s.home_airport,
    'theme', case when jsonb_typeof(s.settings->'theme') = 'object' then jsonb_build_object('preset', s.settings->'theme'->>'preset', 'accent', s.settings->'theme'->>'accent') end,
    'show', jsonb_build_object('account', public.school_shows(s.id, 'account'), 'schedule', public.school_shows(s.id, 'schedule'), 'docs', public.school_shows(s.id, 'docs'),
      'practice', public.school_shows(s.id, 'practice'), 'logbook', public.school_shows(s.id, 'logbook'), 'myinfo', public.school_shows(s.id, 'myinfo')),
    'cancelHours', coalesce((s.settings->>'cancelHours')::numeric, 24), 'payInfo', coalesce(s.settings->>'payInfo', ''),
    'mins', case when jsonb_typeof(s.settings->'mins') = 'object' then s.settings->'mins' end,
    -- one instructor (an independent CFI or an instructor's private workspace), whether anyone is marked chief, and whether texts/email are on
    'solo', coalesce(s.settings->>'kind', '') = 'cfi' or coalesce((s.settings->>'personal')::boolean, false),
    'chief', exists (select 1 from members m where m.school_id = s.id and m.active and m.can_edit_syllabus),
    'notify', coalesce(s.settings->'messaging'->>'provider', ''),
    -- the student's own instructor's phone, for Call my CFI (set under School > You)
    'cfiPhone', (select p.data->>'phone' from instructor_prefs p join students st on st.created_by = p.user_id where st.id = public.my_student()))
  from schools s where s.id = coalesce(public.student_school(), public.renter_school());
$$;
revoke all on function public.my_school_brand() from public, anon;
grant execute on function public.my_school_brand() to authenticated;
-- the student's own logbook also records approaches (whole number), holding and tracking (1 = done), for instrument currency
create or replace function public.student_log_hrs_ok(h jsonb) returns boolean
language plpgsql immutable as $$
declare k text; v numeric; tot numeric;
begin
  if jsonb_typeof(h) <> 'object' then return false; end if;
  for k in select jsonb_object_keys(h) loop
    if k not in ('total', 'dual', 'solo', 'xc', 'soloxc', 'night', 'inst', 'ldg', 'nldg', 'appr', 'hold', 'track') then return false; end if;
    if jsonb_typeof(h->k) <> 'number' then return false; end if;
    v := (h->>k)::numeric;
    if v < 0 or (k in ('ldg', 'nldg', 'appr') and (v > 99 or v <> trunc(v))) or (k in ('hold', 'track') and v not in (0, 1)) or (k not in ('ldg', 'nldg', 'appr', 'hold', 'track') and v > 24) then return false; end if;
  end loop;
  tot := coalesce((h->>'total')::numeric, 0);
  if tot <= 0 then return false; end if;
  if coalesce((h->>'dual')::numeric, 0) + coalesce((h->>'solo')::numeric, 0) > tot + 0.05 then return false; end if;
  foreach k in array array['xc', 'soloxc', 'night', 'inst'] loop
    if coalesce((h->>k)::numeric, 0) > tot + 0.05 then return false; end if;
  end loop;
  return true;
end $$;

-- =====================================================================================
-- Part 30 (2.3): the rest of the user stories.
--  * maintenance records live in aircraft.mx (ADs, inoperative equipment, logbook entries, inspection costs): more room
--  * approvals (waivers, refunds, special access) are a kind of request, decided by an owner
--  * renters finish their own rental (Hobbs/tach and squawks), which waits for the office to check, and see their status
--  * a public school page (programs, prices) where a prospect asks for a discovery flight
--  * importing students, prior hours and opening balances from a spreadsheet
-- =====================================================================================
create or replace function public.set_aircraft_mx(p_id uuid, p_mx jsonb) returns jsonb
language plpgsql security definer set search_path = public as $$
declare a aircraft; t numeric; free text[] := array['tach', 'log', 'lastFlight'];
begin
  select * into a from aircraft where id = p_id;
  if not found or not public.is_staff(a.school_id) then raise exception 'Not allowed'; end if;
  if jsonb_typeof(p_mx) <> 'object' or length(p_mx::text) > 120000 then raise exception 'Maintenance data is too large'; end if;
  if not public.is_maint(a.school_id) and (p_mx - free) is distinct from (coalesce(a.mx, '{}'::jsonb) - free) then
    raise exception 'Only maintenance can change inspections. You can still log tach.';
  end if;
  t := nullif(p_mx->>'tach', '')::numeric;
  if t is not null and (t < 0 or t > 99999) then raise exception 'Tach time must be between 0 and 99,999'; end if;
  if p_mx ? 'ads' and jsonb_typeof(p_mx->'ads') <> 'array' then raise exception 'Bad AD list'; end if;
  if p_mx ? 'inop' and jsonb_typeof(p_mx->'inop') <> 'array' then raise exception 'Bad inoperative list'; end if;
  if p_mx ? 'entries' and jsonb_typeof(p_mx->'entries') <> 'array' then raise exception 'Bad logbook entries'; end if;
  update aircraft set mx = p_mx where id = p_id;
  return p_mx;
end $$;
revoke all on function public.set_aircraft_mx(uuid, jsonb) from public, anon;
grant execute on function public.set_aircraft_mx(uuid, jsonb) to authenticated;

-- approvals: staff log them as requests; only an owner decides
alter table public.requests drop constraint if exists requests_kind_check;
alter table public.requests add constraint requests_kind_check check (kind in ('reschedule', 'cancel', 'instructor', 'records', 'billing', 'question', 'squawk', 'other', 'approval', 'cfi', 'handoff'));
create or replace function public.requests_approval_guard() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if new.kind = 'approval' and new.status = 'done' and old.status <> 'done' and auth.uid() is not null and not public.is_admin(new.school_id) then
    raise exception 'Only an owner decides approvals.';
  end if;
  return new;
end $$;
drop trigger if exists requests_approval_guard on public.requests;
create trigger requests_approval_guard before update on public.requests for each row execute function public.requests_approval_guard();

-- renters: what's waiting for them to finish, and when they last flew / had a checkout
create or replace function public.renter_status() returns jsonb
language plpgsql stable security definer set search_path = public as $$
declare sc uuid := public.renter_school(); me uuid := public.my_person();
begin
  if sc is null or me is null then raise exception 'Not allowed'; end if;
  return jsonb_build_object(
    'toFinish', coalesce((select jsonb_agg(jsonb_build_object('booking_id', b.id, 'starts', b.starts, 'ends', b.ends, 'aircraft_id', b.aircraft_id, 'tail', a.data->>'tail') order by b.starts)
      from bookings b left join aircraft a on a.id = b.aircraft_id where b.person_id = me and b.school_id = sc and b.status = 'booked' and b.ends < now() and b.ends > now() - interval '30 days'), '[]'::jsonb),
    'waiting', coalesce((select count(*) from bookings b where b.person_id = me and b.school_id = sc and b.status = 'done' and b.hobbs_checked_at is null), 0),
    'lastFlight', (select max(b.starts)::date from bookings b where b.person_id = me and b.school_id = sc and b.status = 'done'),
    'lastCheckout', (select max(b.starts)::date from bookings b where b.person_id = me and b.school_id = sc and b.status = 'done' and b.kind = 'checkout'));
end $$;
revoke all on function public.renter_status() from public, anon;
grant execute on function public.renter_status() to authenticated;
create or replace function public.renter_finish_booking(p_id uuid, p_hobbs_out numeric, p_hobbs_in numeric, p_tach_out numeric, p_tach_in numeric, p_squawk text) returns void
language plpgsql security definer set search_path = public as $$
declare b bookings; me uuid := public.my_person(); m record; nm text;
begin
  select * into b from bookings where id = p_id for update;
  if not found or b.person_id is distinct from me or me is null or b.school_id is distinct from public.renter_school() then raise exception 'Not allowed'; end if;
  if b.status <> 'booked' then raise exception 'That rental is already finished.'; end if;
  if b.ends > now() + interval '30 minutes' then raise exception 'Finish it after you land.'; end if;
  if p_hobbs_out is null or p_hobbs_in is null then raise exception 'Enter the Hobbs out and in.'; end if;
  if (p_tach_out is null) <> (p_tach_in is null) then raise exception 'Enter both tach numbers, or neither.'; end if;
  if p_hobbs_in < p_hobbs_out or p_tach_in < p_tach_out then raise exception 'The "in" number can''t be lower than the "out" number.'; end if;
  if p_hobbs_in - p_hobbs_out > 24 or p_tach_in - p_tach_out > 24 then raise exception 'That''s more than 24 hours. Check the numbers.'; end if;
  perform set_config('ckr.hobbs', 'on', true);
  update bookings set status = 'done', hobbs_out = p_hobbs_out, hobbs_in = p_hobbs_in, tach_out = p_tach_out, tach_in = p_tach_in, instr_hours = 0,
    completed_by = auth.uid(), completed_at = now(), hobbs_checked_at = null, hobbs_checked_by = null where id = p_id;
  perform set_config('ckr.hobbs', '', true);
  select name into nm from people where id = me;
  if char_length(trim(coalesce(p_squawk, ''))) >= 3 and b.aircraft_id is not null then
    insert into squawks (school_id, aircraft_id, text, reported_by) values (b.school_id, b.aircraft_id, left(trim(p_squawk), 500), auth.uid());
  end if;
  for m in select user_id from members where school_id = b.school_id and active and role in ('admin', 'office', 'maintenance') loop
    if char_length(trim(coalesce(p_squawk, ''))) >= 3 or m.user_id is not null then
      perform public.notify(b.school_id, m.user_id, 'hobbs', coalesce(nm, 'A renter') || ' finished a rental', case when char_length(trim(coalesce(p_squawk, ''))) >= 3 then 'Squawk: ' || left(trim(p_squawk), 200) else 'Hobbs ' || p_hobbs_out || '–' || p_hobbs_in || ' to check' end, jsonb_build_object('booking', b.id));
    end if;
  end loop;
end $$;
revoke all on function public.renter_finish_booking(uuid, numeric, numeric, numeric, numeric, text) from public, anon;
grant execute on function public.renter_finish_booking(uuid, numeric, numeric, numeric, numeric, text) to authenticated;

-- the renter/student app also sees the club rules and renter currency rules
create or replace function public.my_school_brand() returns jsonb
language sql stable security definer set search_path = public as $$
  select jsonb_build_object('name', s.name, 'logo', s.logo, 'phone', s.settings->>'officePhone', 'home', s.home_airport,
    'theme', case when jsonb_typeof(s.settings->'theme') = 'object' then jsonb_build_object('preset', s.settings->'theme'->>'preset', 'accent', s.settings->'theme'->>'accent') end,
    'show', jsonb_build_object('account', public.school_shows(s.id, 'account'), 'schedule', public.school_shows(s.id, 'schedule'), 'docs', public.school_shows(s.id, 'docs'),
      'practice', public.school_shows(s.id, 'practice'), 'logbook', public.school_shows(s.id, 'logbook'), 'myinfo', public.school_shows(s.id, 'myinfo')),
    'cancelHours', coalesce((s.settings->>'cancelHours')::numeric, 24), 'payInfo', coalesce(s.settings->>'payInfo', ''),
    'mins', case when jsonb_typeof(s.settings->'mins') = 'object' then s.settings->'mins' end,
    'solo', coalesce(s.settings->>'kind', '') = 'cfi' or coalesce((s.settings->>'personal')::boolean, false),
    'chief', exists (select 1 from members m where m.school_id = s.id and m.active and m.can_edit_syllabus),
    'notify', coalesce(s.settings->'messaging'->>'provider', ''),
    'cfiPhone', (select p.data->>'phone' from instructor_prefs p join students st on st.created_by = p.user_id where st.id = public.my_student()),
    'clubRules', coalesce(s.settings->>'clubRules', ''),
    'renterRules', case when jsonb_typeof(s.settings->'renterRules') = 'object' then s.settings->'renterRules' end)
  from schools s where s.id = coalesce(public.student_school(), public.renter_school());
$$;
revoke all on function public.my_school_brand() from public, anon;
grant execute on function public.my_school_brand() to authenticated;
alter table public.schools drop constraint if exists schools_clubrules_ok;
alter table public.schools add constraint schools_clubrules_ok check (settings->'clubRules' is null or jsonb_typeof(settings->'clubRules') = 'null'
  or (jsonb_typeof(settings->'clubRules') = 'string' and char_length(settings->>'clubRules') <= 3000));
alter table public.schools drop constraint if exists schools_pubpage_ok;
alter table public.schools add constraint schools_pubpage_ok check (settings->'pub' is null or jsonb_typeof(settings->'pub') = 'null'
  or (jsonb_typeof(settings->'pub') = 'object' and length((settings->'pub')::text) <= 8000 and coalesce(settings->'pub'->>'slug', '') ~ '^[a-z0-9-]{0,40}$'));

-- the public school page: anyone with the link sees name, programs and prices, and can ask for a discovery flight
create or replace function public.public_school_page(p_slug text) returns jsonb
language sql stable security definer set search_path = public as $$
  select jsonb_build_object('name', s.name, 'logo', s.logo, 'phone', s.settings->>'officePhone', 'home', s.home_airport,
    'intro', coalesce(s.settings->'pub'->>'intro', ''), 'programs', coalesce(s.settings->'pub'->'programs', '[]'::jsonb),
    'discovery', coalesce(s.settings->'pub'->'discovery', '{}'::jsonb),
    'theme', case when jsonb_typeof(s.settings->'theme') = 'object' then jsonb_build_object('preset', s.settings->'theme'->>'preset', 'accent', s.settings->'theme'->>'accent') end)
  from schools s where coalesce((s.settings->'pub'->>'on')::boolean, false) and s.settings->'pub'->>'slug' = lower(p_slug) and char_length(p_slug) >= 3;
$$;
revoke all on function public.public_school_page(text) from public;
grant execute on function public.public_school_page(text) to anon, authenticated;
create or replace function public.request_discovery(p_slug text, p_name text, p_phone text, p_email text, p_times text, p_note text, p_hp text) returns boolean
language plpgsql security definer set search_path = public as $$
declare sc uuid; pid uuid; m record; nm text := left(btrim(regexp_replace(coalesce(p_name, ''), '[[:cntrl:]<>]', '', 'g')), 60);
begin
  if coalesce(p_hp, '') <> '' then return true; end if;   -- a form robot filled the hidden field: pretend it worked
  select id into sc from schools where coalesce((settings->'pub'->>'on')::boolean, false) and settings->'pub'->>'slug' = lower(p_slug) and char_length(p_slug) >= 3;
  if sc is null then raise exception 'This page isn''t available.'; end if;
  if char_length(nm) < 2 then raise exception 'Please add your name.'; end if;
  if char_length(btrim(coalesce(p_phone, ''))) < 7 and coalesce(p_email, '') !~ '^[^@\s]+@[^@\s]+\.[^@\s]+$' then raise exception 'Add a phone number or an email so the school can reach you.'; end if;
  if (select count(*) from prospects where school_id = sc and source = 'Website' and created_at > now() - interval '1 hour') >= 20 then raise exception 'Lots of requests right now. Please call the school instead.'; end if;
  insert into prospects (school_id, name, phone, email, goal, times, source, status, notes, created_by)
    values (sc, nm, left(regexp_replace(coalesce(p_phone, ''), '[^0-9+()\-. x]', '', 'g'), 30), left(lower(btrim(coalesce(p_email, ''))), 120), 'Discovery flight',
      left(regexp_replace(coalesce(p_times, ''), '[<>]', '', 'g'), 200), 'Website', 'new', left(regexp_replace(coalesce(p_note, ''), '[<>]', '', 'g'), 1000), null)
    returning id into pid;
  for m in select user_id from members where school_id = sc and active and role in ('admin', 'office') loop
    perform public.notify(sc, m.user_id, 'prospect', 'Discovery flight request: ' || nm, left(coalesce(p_times, ''), 200), jsonb_build_object('prospect', pid));
  end loop;
  return true;
end $$;
revoke all on function public.request_discovery(text, text, text, text, text, text, text) from public;
grant execute on function public.request_discovery(text, text, text, text, text, text, text) to anon, authenticated;

-- importing a school's students from a spreadsheet (owners only): student, contact details, prior hours, opening balance
create or replace function public.import_students(p_school uuid, p_rows jsonb) returns integer
language plpgsql security definer set search_path = public as $$
declare r jsonb; sid uuid; ins uuid; n integer := 0; hrs jsonb; k text; bal numeric; billing boolean := public.billing_on(p_school);
begin
  if not public.is_admin(p_school) then raise exception 'Only an owner can import.'; end if;
  if jsonb_typeof(p_rows) <> 'array' or jsonb_array_length(p_rows) > 500 then raise exception 'Import up to 500 students at a time.'; end if;
  for r in select * from jsonb_array_elements(p_rows) loop
    if char_length(btrim(coalesce(r->>'name', ''))) < 2 then raise exception 'Row %: every student needs a name.', n + 1; end if;
    select m.user_id into ins from members m where m.school_id = p_school and m.active and (lower(m.display_name) = lower(btrim(coalesce(r->>'instructor', ''))) or m.user_id::text = coalesce(r->>'instructor_id', '')) limit 1;
    insert into students (school_id, name, goal, created_by) values (p_school, left(btrim(r->>'name'), 80), left(coalesce(r->>'goal', ''), 80), coalesce(ins, auth.uid())) returning id into sid;
    update people set email = left(lower(btrim(coalesce(r->>'email', ''))), 120), phone = left(regexp_replace(coalesce(r->>'phone', ''), '[^0-9+()\-. x]', '', 'g'), 30)
      where student_id = sid and (coalesce(r->>'email', '') <> '' or coalesce(r->>'phone', '') <> '');
    hrs := '{}'::jsonb;
    foreach k in array array['total', 'pic', 'dual', 'solo', 'xcDual', 'xcSolo', 'xcPic', 'inst', 'nightDual', 'nightLdg', 'nightPic', 'flights'] loop
      if coalesce(r->>k, '') ~ '^\d+(\.\d+)?$' and (r->>k)::numeric > 0 then hrs := hrs || jsonb_build_object(k, least((r->>k)::numeric, 30000)); end if;
    end loop;
    if coalesce(r->>'note', '') <> '' then hrs := hrs || jsonb_build_object('note', left(r->>'note', 300)); end if;
    if hrs <> '{}'::jsonb then insert into student_prior (student_id, school_id, data) values (sid, p_school, hrs) on conflict (student_id) do update set data = excluded.data, updated_at = now(); end if;
    bal := case when coalesce(r->>'balance', '') ~ '^-?\d+(\.\d{1,2})?$' then (r->>'balance')::numeric end;
    if billing and bal is not null and bal > 0 then
      insert into charges (school_id, student_id, day, description, qty, rate, amount, created_by) values (p_school, sid, current_date, 'Opening balance (imported)', 1, bal, bal, auth.uid());
    end if;
    n := n + 1;
  end loop;
  insert into audit_log (school_id, action, target, detail) values (p_school, 'students_imported', null, jsonb_build_object('count', n));
  return n;
end $$;
revoke all on function public.import_students(uuid, jsonb) from public, anon;
grant execute on function public.import_students(uuid, jsonb) to authenticated;

-- =====================================================================================
-- Part 31 (2.4): the change log. Settings anyone on staff may be allowed to change, photos (Hobbs tins, logbook pages,
-- squawks), owners who don't teach can't read training records, renter requirements, renters asking for an instructor,
-- passing a question to the right person, join links for a role, discovery-flight follow-up, demo access requests,
-- hour corrections, squawk details and sending messages.
-- =====================================================================================

-- photos: a picture of a paper Hobbs tin, a signed logbook page, a squawk, a checklist. Stored as a small JPEG.
create table if not exists public.photos (
  id         uuid primary key default gen_random_uuid(),
  school_id  uuid not null references public.schools(id) on delete cascade,
  kind       text not null check (kind in ('hobbs', 'mxlog', 'squawk', 'checklist', 'inop', 'renter', 'other')),
  ref        text not null default '' check (char_length(ref) <= 80),
  data       text not null check (data like 'data:image/jpeg;base64,%' and char_length(data) <= 900000),
  by_user    uuid default auth.uid(),
  at         timestamptz not null default now(),
  hidden     boolean not null default false
);
create index if not exists photos_ref_idx on public.photos (school_id, kind, ref);
alter table public.photos enable row level security;
drop policy if exists ph_select on public.photos;
drop policy if exists ph_insert on public.photos;
drop policy if exists ph_update on public.photos;
create policy ph_select on public.photos for select to authenticated using (public.is_staff(school_id) or by_user = auth.uid());
create policy ph_insert on public.photos for insert to authenticated with check (by_user = auth.uid() and not hidden and (public.is_staff(school_id)
  or (kind in ('hobbs', 'renter', 'squawk') and school_id = public.renter_school())));
create policy ph_update on public.photos for update to authenticated using (public.is_admin(school_id) or public.is_office(school_id) or public.is_maint(school_id)) with check (public.is_staff(school_id));
grant select, insert, update on public.photos to authenticated;
revoke all on public.photos from anon;

-- settings a non-owner may change: the owner decides which groups each role may edit (settings.perms = {group: [roles]})
create or replace function public.setting_group(k text) returns text
language sql immutable as $$
  select case
    when k in ('durations', 'cancelHours', 'dutyBuffer', 'dutyWarn') then 'schedule'
    when k in ('msgTemplates', 'msgGroups') then 'messages'
    when k in ('mxMode', 'mxChecklists') then 'maintenance'
    when k in ('clubRules', 'clubPdf', 'renterRules', 'renterReqs') then 'renters'
    when k in ('pub', 'prospect', 'firstFlight') then 'prospects'
    when k in ('mins', 'rules') then 'safety'
    when k in ('signupForm', 'hobbsCheck', 'docItems') then 'office'
    when k in ('part', 'reqs141') then 'training'
    else null end;
$$;
create or replace function public.update_school_settings(p_school uuid, p_patch jsonb) returns jsonb
language plpgsql security definer set search_path = public as $$
declare st jsonb; k text; g text; m members; roles text[];
begin
  if jsonb_typeof(p_patch) <> 'object' then raise exception 'Bad settings'; end if;
  select * into m from members where school_id = p_school and user_id = auth.uid() and active;
  if m.user_id is null then raise exception 'Not allowed'; end if;
  select settings into st from schools where id = p_school;
  if m.role <> 'admin' then
    for k in select jsonb_object_keys(p_patch) loop
      g := public.setting_group(k);
      if g is null then raise exception 'Only an owner can change that setting.'; end if;
      roles := array(select jsonb_array_elements_text(coalesce(st->'perms'->g, '[]'::jsonb)));
      if not (m.role = any(roles) or exists (select 1 from unnest(coalesce(m.also, '{}')) a where a = any(roles))
              or ('chief' = any(roles) and m.can_edit_syllabus)) then
        raise exception 'The owner hasn''t let your role change % settings.', g;
      end if;
    end loop;
  end if;
  update schools set settings = coalesce(settings, '{}'::jsonb) || p_patch where id = p_school returning settings into st;
  insert into audit_log (school_id, action, detail) values (p_school, 'settings_changed', jsonb_build_object('keys', (select jsonb_agg(x) from jsonb_object_keys(p_patch) x)));
  return st;
end $$;
revoke all on function public.update_school_settings(uuid, jsonb) from public, anon;
grant execute on function public.update_school_settings(uuid, jsonb) to authenticated;

-- owners who don't teach don't read grades or lesson notes (settings.ownerPrivate, on unless the owner turns it off)
create or replace function public.training_blind(p_student uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select exists (
    select 1 from students s join schools sc on sc.id = s.school_id
    join members m on m.school_id = s.school_id and m.user_id = auth.uid() and m.active and m.role = 'admin'
    where s.id = p_student and coalesce(sc.settings->>'ownerPrivate', 'true') <> 'false'
      and not ('instructor' = any(coalesce(m.also, '{}')) or m.can_edit_syllabus or s.created_by = auth.uid()
               or auth.uid() = any(coalesce(s.shared_with, '{}')) or s.shared_all));
$$;
drop policy if exists plans_blind on public.student_plans;
create policy plans_blind on public.student_plans as restrictive for select to authenticated using (not public.training_blind(student_id));
drop policy if exists progress_blind on public.progress;
create policy progress_blind on public.progress as restrictive for select to authenticated using (not public.training_blind(student_id));

-- the owner's statistics: how far each student is and how recently they flew, without grades or notes
create or replace function public.training_summary(p_school uuid) returns table (student_id uuid, instructor uuid, done integer, last_day date, avg_grade numeric, hours numeric, started date, finished date)
language sql stable security definer set search_path = public as $$
  select s.id, s.created_by,
    coalesce((select count(*)::int from student_plans p, jsonb_each(coalesce(p.data->'L', '{}'::jsonb)) e where p.student_id = s.id and e.value->>'st' in ('done', 'credit')), 0),
    (select max(b.starts)::date from bookings b where b.student_id = s.id and b.status = 'done'),
    case when public.training_blind(s.id) or not public.can_see_student(s.id) then null else
      (select round(avg((g.value)::numeric), 2) from student_plans p, jsonb_each(coalesce(p.data->'L', '{}'::jsonb)) e, jsonb_each_text(coalesce(e.value->'g', '{}'::jsonb)) g
        where p.student_id = s.id and g.value ~ '^[1-5]$') end,
    coalesce((select sum(coalesce(b.hobbs_in - b.hobbs_out, extract(epoch from b.ends - b.starts) / 3600)) from bookings b where b.student_id = s.id and b.status = 'done' and b.kind <> 'ground'), 0),
    s.created_at::date,
    (select max((c->>'date')::date) from jsonb_array_elements(case when jsonb_typeof(s.notes->'ckr') = 'array' then s.notes->'ckr' else '[]'::jsonb end) c
      where c->>'result' = 'pass' and coalesce((c->>'del')::boolean, false) = false and coalesce(c->>'date', '') ~ '^\d{4}-\d{2}-\d{2}$')
  from students s where s.school_id = p_school and (public.is_admin(p_school) or public.is_office(p_school) or public.can_see_student(s.id)) and not coalesce(s.archived, false) = true;
$$;
revoke all on function public.training_summary(uuid) from public, anon;
grant execute on function public.training_summary(uuid) to authenticated;

-- renters: what the office has checked (settings.renterReqs lists what's required to rent)
alter table public.people add column if not exists reqs jsonb not null default '{}'::jsonb;
alter table public.people drop constraint if exists people_reqs_ok;
alter table public.people add constraint people_reqs_ok check (jsonb_typeof(reqs) = 'object' and length(reqs::text) <= 6000);
create or replace function public.people_reqs_guard() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if new.reqs is distinct from old.reqs and auth.uid() is not null and not public.is_office(new.school_id) then
    -- the renter may add details and photos, never approve them
    if exists (select 1 from jsonb_each(new.reqs) e where coalesce(e.value->>'ok', '') is distinct from coalesce(old.reqs->e.key->>'ok', '')) then
      raise exception 'Only the office approves requirements.';
    end if;
  end if;
  return new;
end $$;
drop trigger if exists people_reqs_guard on public.people;
create trigger people_reqs_guard before update on public.people for each row execute function public.people_reqs_guard();
create or replace function public.renter_reqs_missing(p_person uuid) returns text[]
language sql stable security definer set search_path = public as $$
  select coalesce(array(
    select r->>'label' from people p join schools sc on sc.id = p.school_id, jsonb_array_elements(coalesce(sc.settings->'renterReqs', '[]'::jsonb)) r
    where p.id = p_person and coalesce((r->>'on')::boolean, true)
      and not (coalesce((p.reqs->(r->>'k')->>'ok')::boolean, false)
               and (coalesce(p.reqs->(r->>'k')->>'exp', '') !~ '^\d{4}-\d{2}-\d{2}$' or (p.reqs->(r->>'k')->>'exp')::date >= current_date))), '{}');
$$;
create or replace function public.renter_save_req(p_key text, p_detail text, p_exp date, p_photo uuid) returns void
language plpgsql security definer set search_path = public as $$
declare me uuid := public.my_person(); cur jsonb;
begin
  if me is null or public.renter_school() is null then raise exception 'Not allowed'; end if;
  if p_key !~ '^[a-z0-9_]{1,30}$' then raise exception 'Bad item'; end if;
  select coalesce(reqs->p_key, '{}'::jsonb) into cur from people where id = me;
  update people set reqs = reqs || jsonb_build_object(p_key, (cur - 'ok' - 'by' - 'okAt') || jsonb_strip_nulls(jsonb_build_object('detail', left(coalesce(p_detail, ''), 120), 'exp', p_exp, 'photo', p_photo, 'at', now())))
    where id = me;
  perform public.notify(public.renter_school(), m.user_id, 'renter', 'A renter sent a document to check', coalesce((select name from people where id = me), ''), jsonb_build_object('person', me))
    from members m where m.school_id = public.renter_school() and m.active and (m.role in ('admin', 'office') or 'office' = any(m.also));
end $$;
revoke all on function public.renter_reqs_missing(uuid), public.renter_save_req(text, text, date, uuid) from public, anon;
grant execute on function public.renter_reqs_missing(uuid), public.renter_save_req(text, text, date, uuid) to authenticated;
create or replace function public.renter_book(p_aircraft uuid, p_starts timestamptz, p_ends timestamptz) returns uuid
language plpgsql security definer set search_path = public as $$
declare sc uuid := public.renter_school(); me uuid := public.my_person(); v_id uuid; maxh numeric; ahead int; miss text[];
begin
  if sc is null then raise exception 'Your renter access is off. Ask the office.'; end if;
  miss := public.renter_reqs_missing(me);
  if array_length(miss, 1) > 0 then raise exception 'Before you can book, the office needs to approve: %', array_to_string(miss, ', '); end if;
  if not exists (select 1 from public.renter_fleet() f where f.aircraft_id = p_aircraft) then raise exception 'Pick one of the rental airplanes'; end if;
  select coalesce(nullif(settings->'renter'->>'maxH', '')::numeric, 8), coalesce(nullif(settings->'renter'->>'days', '')::int, 60) into maxh, ahead from schools where id = sc;
  if p_starts is null or p_ends is null or p_ends <= p_starts then raise exception 'The end has to be after the start'; end if;
  if p_starts < now() then raise exception 'That time has already passed'; end if;
  if p_ends - p_starts > make_interval(mins => (maxh * 60)::int) then raise exception 'Rentals here are up to % hours. Call the office for longer trips.', maxh; end if;
  if p_starts > now() + make_interval(days => ahead) then raise exception 'You can book up to % days ahead.', ahead; end if;
  begin
    insert into bookings (school_id, kind, aircraft_id, person_id, who, starts, ends, status, created_by)
      values (sc, 'rental', p_aircraft, me, left((select name from people where id = me), 60), p_starts, p_ends, 'booked', auth.uid()) returning id into v_id;
  exception when exclusion_violation then raise exception 'That airplane is already booked then. Pick another time.';
  end;
  return v_id;
end $$;

-- requests: a renter asking for an instructor (flight review, IPC, checkout), and the office passing a question on
alter table public.requests add column if not exists to_user uuid references auth.users(id) on delete set null;
alter table public.requests add column if not exists person_id uuid references public.people(id) on delete set null;
alter table public.requests add column if not exists meta jsonb not null default '{}'::jsonb;
alter table public.requests drop constraint if exists requests_kind_check;
alter table public.requests add constraint requests_kind_check check (kind in ('reschedule', 'cancel', 'instructor', 'records', 'billing', 'question', 'squawk', 'other', 'approval', 'cfi', 'handoff'));
alter table public.requests drop constraint if exists requests_to_role_check;
alter table public.requests add constraint requests_to_role_check check (to_role in ('office', 'chief', 'instructor', 'owner'));
alter table public.requests drop constraint if exists requests_meta_ok;
alter table public.requests add constraint requests_meta_ok check (jsonb_typeof(meta) = 'object' and length(meta::text) <= 1000);
create or replace function public.renter_ask_cfi(p_for text, p_instructor uuid, p_times text, p_note text) returns uuid
language plpgsql security definer set search_path = public as $$
declare sc uuid := public.renter_school(); me uuid := public.my_person(); v uuid; nm text;
begin
  if sc is null or me is null then raise exception 'Your renter access is off. Ask the office.'; end if;
  if p_for not in ('flight review', 'IPC', 'checkout', 'other') then raise exception 'Pick what it''s for'; end if;
  if p_instructor is not null and not exists (select 1 from public.renter_instructors() i where i.user_id = p_instructor) then raise exception 'Pick an instructor'; end if;
  if (select count(*) from requests where person_id = me and kind = 'cfi' and status = 'open') >= 3 then raise exception 'You already have open requests. The office will be in touch.'; end if;
  select name into nm from people where id = me;
  insert into requests (school_id, kind, person_id, from_name, to_role, to_user, note, meta)
    values (sc, 'cfi', me, left(coalesce(nm, ''), 80), 'instructor', p_instructor, left(coalesce(p_note, ''), 1000), jsonb_build_object('for', p_for, 'times', left(coalesce(p_times, ''), 200), 'any', p_instructor is null))
    returning id into v;
  perform public.notify(sc, m.user_id, 'request', coalesce(nm, 'A renter') || ' asks for an instructor: ' || p_for, coalesce(p_times, ''), jsonb_build_object('request', v))
    from members m where m.school_id = sc and m.active and (
      m.role in ('admin', 'office') or 'office' = any(m.also)
      or (p_instructor is null and (m.role = 'instructor' or 'instructor' = any(m.also)))
      or m.user_id = p_instructor);
  return v;
end $$;
create or replace function public.take_request(p_id uuid) returns void
language plpgsql security definer set search_path = public as $$
declare r requests; nm text; u uuid;
begin
  select * into r from requests where id = p_id for update;
  if r.id is null or not public.is_member(r.school_id) then raise exception 'Not allowed'; end if;
  if r.kind <> 'cfi' or r.status <> 'open' then raise exception 'Someone already took this one.'; end if;
  if r.to_user is not null and r.to_user <> auth.uid() and coalesce((r.meta->>'any')::boolean, false) = false then raise exception 'This request is for another instructor.'; end if;
  select display_name into nm from members where school_id = r.school_id and user_id = auth.uid();
  update requests set to_user = auth.uid(), status = 'done', done_by = auth.uid(), done_at = now(), reply = left('Accepted by ' || coalesce(nm, 'an instructor') || '. They will set up a time with you.', 500) where id = p_id;
  u := r.from_user;
  if u is null then select coalesce(user_id, (select ra.user_id from renter_accounts ra where ra.person_id = r.person_id limit 1)) into u from people where id = r.person_id; end if;
  perform public.notify(r.school_id, u, 'request', coalesce(nm, 'An instructor') || ' will fly with you', 'For your ' || coalesce(r.meta->>'for', 'request') || '.', jsonb_build_object('request', r.id));
end $$;
create or replace function public.renter_my_requests() returns setof requests
language sql stable security definer set search_path = public as $$
  select * from requests where person_id = public.my_person() and kind = 'cfi' order by created_at desc limit 20;
$$;
-- passing a question on: the office hands a question to an instructor or the owner, who answers in the same place
create or replace function public.pass_request(p_school uuid, p_to uuid, p_note text, p_person uuid, p_student uuid) returns uuid
language plpgsql security definer set search_path = public as $$
declare v uuid; nm text;
begin
  if not public.is_staff(p_school) then raise exception 'Not allowed'; end if;
  if not exists (select 1 from members where school_id = p_school and user_id = p_to and active) then raise exception 'Pick who it goes to'; end if;
  if char_length(btrim(coalesce(p_note, ''))) < 3 then raise exception 'Add a short note'; end if;
  select display_name into nm from members where school_id = p_school and user_id = auth.uid();
  insert into requests (school_id, kind, student_id, person_id, from_name, via, to_role, to_user, note)
    values (p_school, 'handoff', p_student, p_person, left(coalesce(nm, ''), 80), 'app', case when public.is_admin(p_school) and not exists (select 1 from members where school_id = p_school and user_id = p_to and role = 'admin') then 'instructor' when exists (select 1 from members where school_id = p_school and user_id = p_to and role = 'admin') then 'owner' else 'instructor' end, p_to, left(p_note, 1000))
    returning id into v;
  perform public.notify(p_school, p_to, 'request', coalesce(nm, 'The office') || ' passed you a question', left(p_note, 300), jsonb_build_object('request', v));
  return v;
end $$;
revoke all on function public.renter_ask_cfi(text, uuid, text, text), public.take_request(uuid), public.renter_my_requests(), public.pass_request(uuid, uuid, text, uuid, uuid) from public, anon;
grant execute on function public.renter_ask_cfi(text, uuid, text, text), public.take_request(uuid), public.renter_my_requests(), public.pass_request(uuid, uuid, text, uuid, uuid) to authenticated;

-- join links for one role: staff roles join directly; students and renters fill the school's sign-up form, the office approves
create table if not exists public.role_invites (
  code       text primary key check (code ~ '^[A-Z0-9]{8,12}$'),
  school_id  uuid not null references public.schools(id) on delete cascade,
  role       text not null check (role in ('student', 'renter', 'instructor', 'office', 'maintenance')),
  created_by uuid default auth.uid(),
  created_at timestamptz not null default now(),
  expires    timestamptz not null default now() + interval '30 days',
  uses       integer not null default 0
);
alter table public.role_invites enable row level security;
drop policy if exists ri_select on public.role_invites;
create policy ri_select on public.role_invites for select to authenticated using (public.is_office(school_id) or public.is_admin(school_id) or created_by = auth.uid());
grant select on public.role_invites to authenticated;
revoke all on public.role_invites from anon;
create table if not exists public.signups (
  id         uuid primary key default gen_random_uuid(),
  school_id  uuid not null references public.schools(id) on delete cascade,
  user_id    uuid not null default auth.uid(),
  role       text not null check (role in ('student', 'renter')),
  name       text not null check (char_length(name) between 2 and 80),
  answers    jsonb not null default '{}'::jsonb check (jsonb_typeof(answers) = 'object' and length(answers::text) <= 8000),
  status     text not null default 'pending' check (status in ('pending', 'approved', 'declined')),
  note       text not null default '' check (char_length(note) <= 300),
  person_id  uuid references public.people(id) on delete set null,
  decided_by uuid,
  decided_at timestamptz,
  created_at timestamptz not null default now()
);
alter table public.signups enable row level security;
drop policy if exists su_select on public.signups;
create policy su_select on public.signups for select to authenticated using (user_id = auth.uid() or public.is_office(school_id) or public.is_admin(school_id));
grant select on public.signups to authenticated;
revoke all on public.signups from anon;
create or replace function public.make_role_invite(p_school uuid, p_role text) returns text
language plpgsql security definer set search_path = public as $$
declare c text; kind text;
begin
  select settings->>'kind' into kind from schools where id = p_school;
  if p_role in ('student', 'renter') then
    if not (public.is_office(p_school) or public.is_admin(p_school) or (kind in ('cfi', 'group') and public.is_member(p_school))) then raise exception 'Not allowed'; end if;
  elsif not (public.is_admin(p_school) or (p_role = 'instructor' and kind = 'group' and public.is_member(p_school)) or (public.is_office(p_school) and p_role in ('instructor', 'maintenance', 'office'))) then
    raise exception 'Only an owner can invite that role.';
  end if;
  if p_role not in ('student', 'renter', 'instructor', 'office', 'maintenance') then raise exception 'Pick a role'; end if;
  c := upper(substr(replace(gen_random_uuid()::text, '-', ''), 1, 10));
  insert into role_invites (code, school_id, role) values (c, p_school, p_role);
  return c;
end $$;
create or replace function public.peek_role_invite(p_code text) returns jsonb
language sql stable security definer set search_path = public as $$
  select jsonb_build_object('role', i.role, 'school', s.name, 'form', coalesce(s.settings->'signupForm'->i.role, '[]'::jsonb))
  from role_invites i join schools s on s.id = i.school_id where i.code = upper(btrim(p_code)) and i.expires > now();
$$;
create or replace function public.redeem_role_invite(p_code text, p_name text, p_answers jsonb) returns text
language plpgsql security definer set search_path = public as $$
declare i role_invites; v uuid;
begin
  select * into i from role_invites where code = upper(btrim(p_code)) and expires > now();
  if i.code is null then raise exception 'That link has expired or isn''t right. Ask for a new one.'; end if;
  if char_length(btrim(coalesce(p_name, ''))) < 2 then raise exception 'Add your name'; end if;
  update role_invites set uses = uses + 1 where code = i.code;
  if i.role in ('instructor', 'office', 'maintenance') then
    insert into members (school_id, user_id, role, display_name, active) values (i.school_id, auth.uid(), i.role, left(btrim(p_name), 60), true)
      on conflict (school_id, user_id) do nothing;
    perform public.notify(i.school_id, m.user_id, 'request', left(btrim(p_name), 60) || ' joined as ' || i.role, '', '{}'::jsonb) from members m where m.school_id = i.school_id and m.role = 'admin' and m.active;
    return 'joined';
  end if;
  if exists (select 1 from signups where school_id = i.school_id and user_id = auth.uid() and status = 'pending') then raise exception 'Your sign-up is already waiting for the office.'; end if;
  insert into signups (school_id, role, name, answers) values (i.school_id, i.role, left(btrim(p_name), 80), coalesce(p_answers, '{}'::jsonb)) returning id into v;
  perform public.notify(i.school_id, m.user_id, 'request', 'New ' || i.role || ' sign-up: ' || left(btrim(p_name), 60), 'Check it on the Office page.', jsonb_build_object('signup', v))
    from members m where m.school_id = i.school_id and m.active and (m.role in ('admin', 'office') or 'office' = any(m.also));
  return 'pending';
end $$;
create or replace function public.decide_signup(p_id uuid, p_ok boolean, p_note text) returns void
language plpgsql security definer set search_path = public as $$
declare s signups; pid uuid; sid uuid;
begin
  select * into s from signups where id = p_id for update;
  if s.id is null or not (public.is_office(s.school_id) or public.is_admin(s.school_id)) then raise exception 'Not allowed'; end if;
  if s.status <> 'pending' then raise exception 'Already decided'; end if;
  if p_ok then
    if s.role = 'student' then
      insert into students (school_id, name, created_by) values (s.school_id, s.name, auth.uid()) returning id into sid;
      insert into student_accounts (user_id, student_id, school_id) values (s.user_id, sid, s.school_id) on conflict do nothing;
      select id into pid from people where student_id = sid;
    else
      insert into people (school_id, name, tags, status, user_id) values (s.school_id, s.name, array['Renter'], 'active', s.user_id) returning id into pid;
      insert into renter_accounts (user_id, person_id, school_id) values (s.user_id, pid, s.school_id) on conflict do nothing;
    end if;
    update people set email = left(lower(coalesce(s.answers->>'email', email)), 120), phone = left(coalesce(s.answers->>'phone', phone), 30) where id = pid;
  end if;
  update signups set status = case when p_ok then 'approved' else 'declined' end, note = left(coalesce(p_note, ''), 300), person_id = pid, decided_by = auth.uid(), decided_at = now() where id = p_id;
  perform public.notify(s.school_id, s.user_id, 'request', case when p_ok then 'You''re in! Open the app to get started.' else 'Your sign-up wasn''t approved' end, coalesce(p_note, ''), '{}'::jsonb);
end $$;
revoke all on function public.make_role_invite(uuid, text), public.peek_role_invite(text), public.redeem_role_invite(text, text, jsonb), public.decide_signup(uuid, boolean, text) from public, anon;
grant execute on function public.make_role_invite(uuid, text), public.peek_role_invite(text), public.redeem_role_invite(text, text, jsonb), public.decide_signup(uuid, boolean, text) to authenticated;

-- discovery-flight follow-up: the prospect answers from a link (no sign-in) and the office sees it
alter table public.prospects add column if not exists fu_token uuid not null default gen_random_uuid();
alter table public.prospects add column if not exists answer text not null default '' check (char_length(answer) <= 40);
alter table public.prospects add column if not exists answer_at timestamptz;
create or replace function public.prospect_followup_page(p_token uuid) returns jsonb
language sql stable security definer set search_path = public as $$
  select jsonb_build_object('name', split_part(p.name, ' ', 1), 'school', s.name, 'logo', s.logo, 'answered', p.answer <> '',
    'q', coalesce(s.settings->'prospect'->'fu', '{}'::jsonb), 'expect', coalesce(s.settings->'firstFlight', '{}'::jsonb))
  from prospects p join schools s on s.id = p.school_id where p.fu_token = p_token;
$$;
create or replace function public.prospect_followup(p_token uuid, p_choice text) returns void
language plpgsql security definer set search_path = public as $$
declare p prospects;
begin
  if p_choice not in ('lessons', 'again', 'no') then raise exception 'Pick an answer'; end if;
  select * into p from prospects where fu_token = p_token;
  if p.id is null then raise exception 'This link isn''t right.'; end if;
  update prospects set answer = p_choice, answer_at = now(), status = case when p_choice = 'no' then 'closed' else status end,
    next_at = case when p_choice = 'no' then null else current_date end where id = p.id;
  perform public.notify(p.school_id, m.user_id, 'prospect', p.name || case p_choice when 'lessons' then ' wants to start lessons' when 'again' then ' wants to fly again' else ' isn''t interested for now' end,
    'From the discovery-flight follow-up.', jsonb_build_object('prospect', p.id))
    from members m where m.school_id = p.school_id and m.active and (m.role in ('admin', 'office') or 'office' = any(m.also));
end $$;
revoke all on function public.prospect_followup_page(uuid), public.prospect_followup(uuid, text) from public;
grant execute on function public.prospect_followup_page(uuid), public.prospect_followup(uuid, text) to anon, authenticated;

-- schools asking to try the demo
create table if not exists public.demo_requests (
  id         bigint generated always as identity primary key,
  name       text not null check (char_length(name) between 2 and 80),
  school     text not null check (char_length(school) between 2 and 120),
  email      text not null check (email ~ '^[^@\s]+@[^@\s]+\.[^@\s]+$' and char_length(email) <= 120),
  phone      text not null default '' check (char_length(phone) <= 30),
  note       text not null default '' check (char_length(note) <= 600),
  created_at timestamptz not null default now()
);
alter table public.demo_requests enable row level security;
revoke all on public.demo_requests from anon, authenticated;
create or replace function public.request_demo(p_name text, p_school text, p_email text, p_phone text, p_note text, p_hp text) returns void
language plpgsql security definer set search_path = public as $$
begin
  if coalesce(p_hp, '') <> '' then return; end if;
  if (select count(*) from demo_requests where created_at > now() - interval '1 hour') > 30 then raise exception 'Too many requests right now. Try again later.'; end if;
  insert into demo_requests (name, school, email, phone, note) values (btrim(p_name), btrim(p_school), lower(btrim(p_email)), left(coalesce(p_phone, ''), 30), left(coalesce(p_note, ''), 600));
end $$;
revoke all on function public.request_demo(text, text, text, text, text, text) from public;
grant execute on function public.request_demo(text, text, text, text, text, text) to anon, authenticated;

-- chief instructor: correct a student's hours; every change keeps the old value, who and why
create table if not exists public.hour_fixes (
  id         bigint generated always as identity primary key,
  school_id  uuid not null references public.schools(id) on delete cascade,
  student_id uuid not null references public.students(id) on delete cascade,
  k          text not null check (k ~ '^[a-zA-Z]{2,20}$'),
  delta      numeric not null check (delta between -3000 and 3000),
  reason     text not null check (char_length(reason) between 3 and 300),
  by_user    uuid default auth.uid(),
  at         timestamptz not null default now()
);
alter table public.hour_fixes enable row level security;
drop policy if exists hf_select on public.hour_fixes;
drop policy if exists hf_insert on public.hour_fixes;
create policy hf_select on public.hour_fixes for select to authenticated using (public.can_see_student(student_id) or student_id = public.my_student());
create policy hf_insert on public.hour_fixes for insert to authenticated with check (by_user = auth.uid() and public.can_see_student(student_id)
  and exists (select 1 from members m where m.school_id = hour_fixes.school_id and m.user_id = auth.uid() and m.active and (m.can_edit_syllabus or (m.role = 'admin' and 'instructor' = any(coalesce(m.also, '{}'))))));
grant select, insert on public.hour_fixes to authenticated;
revoke all on public.hour_fixes from anon;

-- squawks: which system, whether it's safe to fly, the tach, parts on order; the reporter hears when it's fixed
alter table public.squawks add column if not exists system text not null default '' check (char_length(system) <= 40);
alter table public.squawks add column if not exists safe text not null default '' check (safe in ('', 'yes', 'no', 'unsure'));
alter table public.squawks add column if not exists tach numeric check (tach is null or tach between 0 and 100000);
alter table public.squawks add column if not exists parts text not null default '' check (char_length(parts) <= 200);
alter table public.squawks add column if not exists parts_eta date;
alter table public.squawks drop constraint if exists squawks_status_check;
alter table public.squawks add constraint squawks_status_check check (status in ('open', 'inwork', 'deferred', 'fixed'));
create or replace function public.squawk_closed_notify() returns trigger
language plpgsql security definer set search_path = public as $$
declare t text;
begin
  if new.status is distinct from old.status and new.status in ('fixed', 'deferred', 'inwork') then
    select data->>'tail' into t from aircraft where id = new.aircraft_id;
    perform public.notify(new.school_id, new.reported_by, 'squawk',
      coalesce(t, 'Airplane') || ': your squawk is ' || case new.status when 'fixed' then 'fixed' when 'deferred' then 'deferred' else 'being worked on' end,
      left(new.text, 120) || case when new.note <> '' then ' — ' || left(new.note, 200) else '' end, jsonb_build_object('aircraft', new.aircraft_id));
  end if;
  return new;
end $$;
drop trigger if exists squawk_closed_notify on public.squawks;
create trigger squawk_closed_notify after update on public.squawks for each row execute function public.squawk_closed_notify();

-- sending a message (standard or typed) to people with accounts: it lands in their bell, and goes out by email/text
-- once the school turns that on. The owner decides which roles may send to which groups (settings.msgGroups).
create or replace function public.send_message(p_school uuid, p_users uuid[], p_title text, p_body text) returns integer
language plpgsql security definer set search_path = public as $$
declare n integer := 0; u uuid;
begin
  if not public.is_staff(p_school) then raise exception 'Not allowed'; end if;
  if char_length(btrim(coalesce(p_title, ''))) < 2 then raise exception 'Add a subject'; end if;
  if coalesce(array_length(p_users, 1), 0) > 1000 then raise exception 'Too many people at once'; end if;
  foreach u in array coalesce(p_users, '{}') loop
    if exists (select 1 from members where school_id = p_school and user_id = u)
       or exists (select 1 from student_accounts where school_id = p_school and user_id = u)
       or exists (select 1 from renter_accounts where school_id = p_school and user_id = u) then
      insert into notifications (school_id, user_id, kind, title, body, ref) values (p_school, u, 'message', left(p_title, 160), left(coalesce(p_body, ''), 500), jsonb_build_object('from', auth.uid()));
      n := n + 1;
    end if;
  end loop;
  insert into audit_log (school_id, action, detail) values (p_school, 'message_sent', jsonb_build_object('to', n, 'title', left(p_title, 80)));
  return n;
end $$;
create or replace function public.log_export(p_school uuid, p_what text) returns void
language plpgsql security definer set search_path = public as $$
begin
  if not public.is_staff(p_school) then raise exception 'Not allowed'; end if;
  insert into audit_log (school_id, action, detail) values (p_school, 'records_exported', jsonb_build_object('what', left(coalesce(p_what, ''), 120)));
end $$;
revoke all on function public.send_message(uuid, uuid[], text, text), public.log_export(uuid, text) from public, anon;
grant execute on function public.send_message(uuid, uuid[], text, text), public.log_export(uuid, text) to authenticated;

-- the student and renter apps also get the owner's page choices (settings.ui), the school's rules, what renters must
-- supply, how Hobbs times are checked and the club rules PDF
create or replace function public.my_school_brand() returns jsonb
language sql stable security definer set search_path = public as $$
  select jsonb_build_object('name', s.name, 'logo', s.logo, 'phone', s.settings->>'officePhone', 'home', s.home_airport,
    'theme', case when jsonb_typeof(s.settings->'theme') = 'object' then jsonb_build_object('preset', s.settings->'theme'->>'preset', 'accent', s.settings->'theme'->>'accent') end,
    'show', jsonb_build_object('account', public.school_shows(s.id, 'account'), 'schedule', public.school_shows(s.id, 'schedule'), 'docs', public.school_shows(s.id, 'docs'),
      'practice', public.school_shows(s.id, 'practice'), 'logbook', public.school_shows(s.id, 'logbook'), 'myinfo', public.school_shows(s.id, 'myinfo')),
    'cancelHours', coalesce((s.settings->>'cancelHours')::numeric, 24), 'payInfo', coalesce(s.settings->>'payInfo', ''),
    'mins', case when jsonb_typeof(s.settings->'mins') = 'object' then s.settings->'mins' end,
    'solo', coalesce(s.settings->>'kind', '') = 'cfi' or coalesce((s.settings->>'personal')::boolean, false),
    'chief', exists (select 1 from members m where m.school_id = s.id and m.active and m.can_edit_syllabus),
    'notify', coalesce(s.settings->'messaging'->>'provider', ''),
    'cfiPhone', (select p.data->>'phone' from instructor_prefs p join students st on st.created_by = p.user_id where st.id = public.my_student()),
    'clubRules', coalesce(s.settings->>'clubRules', ''),
    'renterRules', case when jsonb_typeof(s.settings->'renterRules') = 'object' then s.settings->'renterRules' end,
    'ui', case when jsonb_typeof(s.settings->'ui') = 'object' then s.settings->'ui' end,
    'fuel', case when jsonb_typeof(s.settings->'fuel') = 'object' then jsonb_build_object('routes', s.settings->'fuel'->'routes', 'receipt', s.settings->'fuel'->>'receipt', 'ask', s.settings->'fuel'->>'ask', 'tankPrice', s.settings->'fuel'->'tankPrice', 'oilPrice', s.settings->'fuel'->'oilPrice') end,
    'school_id', s.id,
    'rules', case when jsonb_typeof(s.settings->'rules') = 'array' then s.settings->'rules' end,
    'renterReqs', case when jsonb_typeof(s.settings->'renterReqs') = 'array' then s.settings->'renterReqs' end,
    'reqs', (select reqs from people where id = public.my_person()),
    'hobbsCheck', coalesce(s.settings->>'hobbsCheck', 'tins'),
    'clubPdf', s.settings->'clubPdf',
    'renterAsk', coalesce((s.settings->'ui'->>'ren.askCfi')::boolean, true))
  from schools s where s.id = coalesce(public.student_school(), public.renter_school());
$$;
revoke all on function public.my_school_brand() from public, anon;
grant execute on function public.my_school_brand() to authenticated;

-- renters can open the club rules PDF the school picked (settings.clubPdf.id)
create or replace function public.is_club_pdf(p_doc uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from schools s where s.id = public.renter_school() and s.settings->'clubPdf'->>'id' = p_doc::text);
$$;
drop policy if exists doc_select on public.documents;
create policy doc_select on public.documents for select to authenticated using (
  (public.is_member(school_id) and (scope = 'school' or owner = auth.uid() or public.is_admin(school_id)))
  or (shared and school_id = public.student_school() and (scope = 'school' or owner = any(public.my_instructors())))
  or (school_id = public.renter_school() and public.is_club_pdf(id)));
do $$ begin
  if exists (select 1 from information_schema.tables where table_schema = 'storage' and table_name = 'objects') then
    execute 'drop policy if exists docs_read on storage.objects';
    execute $p$create policy docs_read on storage.objects for select to authenticated using (bucket_id = 'docs' and exists (
      select 1 from public.documents d where d.path = objects.name and (
        (public.is_member(d.school_id) and (d.scope = 'school' or d.owner = auth.uid() or public.is_admin(d.school_id)))
        or (d.shared and d.school_id = public.student_school() and (d.scope = 'school' or d.owner = any(public.my_instructors())))
        or (d.school_id = public.renter_school() and public.is_club_pdf(d.id)))))$p$;
  end if;
exception when insufficient_privilege then null;
end $$;

-- the public page also carries what the owner chose to show prospects (cost and time, comparing ways to train, what to
-- bring on the first flight, what to expect). Statistics are worked out by the owner's app and saved with the settings.
create or replace function public.public_school_page(p_slug text) returns jsonb
language sql stable security definer set search_path = public as $$
  select jsonb_build_object('name', s.name, 'logo', s.logo, 'phone', s.settings->>'officePhone', 'home', s.home_airport,
    'intro', coalesce(s.settings->'pub'->>'intro', ''), 'programs', coalesce(s.settings->'pub'->'programs', '[]'::jsonb),
    'discovery', coalesce(s.settings->'pub'->'discovery', '{}'::jsonb),
    'prospect', coalesce(s.settings->'prospect', '{}'::jsonb) - 'fu',
    'firstFlight', coalesce(s.settings->'firstFlight', '{}'::jsonb) - 'cfi',
    'theme', case when jsonb_typeof(s.settings->'theme') = 'object' then jsonb_build_object('preset', s.settings->'theme'->>'preset', 'accent', s.settings->'theme'->>'accent') end)
  from schools s where coalesce((s.settings->'pub'->>'on')::boolean, false) and s.settings->'pub'->>'slug' = lower(p_slug) and char_length(p_slug) >= 3;
$$;
revoke all on function public.public_school_page(text) from public;
grant execute on function public.public_school_page(text) to anon, authenticated;

-- the chief instructor sees every student at the school (all training data, remarks and flags)
create or replace function public.is_chief(p_school uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from members where school_id = p_school and user_id = auth.uid() and active and can_edit_syllabus);
$$;
create or replace function public.can_see_student(p_student uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select exists (
    select 1 from students s
    join members m on m.school_id = s.school_id and m.user_id = auth.uid() and m.active and (m.role in ('admin', 'instructor') or 'instructor' = any(m.also))
    where s.id = p_student
      and (s.created_by = auth.uid() or s.shared_all or m.role = 'admin' or m.can_edit_syllabus
           or (auth.uid() = any(s.shared_with) and public.share_ok(s.id, s.share_until, auth.uid())))
  );
$$;
drop policy if exists students_select on public.students;
drop policy if exists students_update on public.students;
create policy students_select on public.students for select to authenticated using (
  public.is_admin(school_id) or public.is_chief(school_id)
  or (public.is_member(school_id) and (created_by = auth.uid() or shared_all
      or (auth.uid() = any(shared_with) and public.share_ok(id, share_until, auth.uid())))));
create policy students_update on public.students for update to authenticated
  using (public.is_admin(school_id) or public.is_chief(school_id)
         or (public.is_member(school_id) and (created_by = auth.uid() or shared_all
             or (auth.uid() = any(shared_with) and public.share_ok(id, share_until, auth.uid())))))
  with check (public.is_member(school_id) or public.is_chief(school_id));


-- a school that trusts its instructors' Hobbs (settings.hobbsCheck = 'trust') skips the office check
create or replace function public.complete_booking(p_id uuid, p_hobbs_out numeric, p_hobbs_in numeric, p_tach_out numeric, p_tach_in numeric, p_instr numeric) returns void
language plpgsql security definer set search_path = public as $$
declare b bookings; hrs numeric; ihrs numeric; ac aircraft; v_mx jsonb; checker boolean;
begin
  select * into b from bookings where id = p_id for update;
  if not found or not (public.is_office(b.school_id) or (b.instructor_id = auth.uid() and public.is_member(b.school_id))) then raise exception 'Not allowed'; end if;
  -- a checked flight is locked, except that billing staff may still correct one that has no charges and isn't billed
  -- (an independent CFI, or a school with billing off, fixing a typo)
  if b.status = 'done' and b.hobbs_checked_at is not null and not ((public.is_billing(b.school_id) or not public.billing_on(b.school_id)) and b.billed_at is null
      and not exists (select 1 from charges c where c.booking_id = b.id and not coalesce(c.voided, false))) then
    raise exception 'The office has already checked this flight. Ask the office to change it.';
  end if;
  if b.status = 'cancelled' then raise exception 'That booking was cancelled.'; end if;
  if b.status not in ('booked', 'done') then raise exception 'That booking can''t be finished.'; end if;
  if (p_hobbs_out is null) <> (p_hobbs_in is null) or (p_tach_out is null) <> (p_tach_in is null) then raise exception 'Enter both the out and in numbers.'; end if;
  if p_hobbs_in < p_hobbs_out or p_tach_in < p_tach_out then raise exception 'The "in" number can''t be lower than the "out" number.'; end if;
  if p_hobbs_in - p_hobbs_out > 24 or p_tach_in - p_tach_out > 24 then raise exception 'That''s more than 24 hours. Check the numbers.'; end if;
  if p_instr is not null and (p_instr < 0 or p_instr > 24) then raise exception 'Instruction time is 0 to 24 hours.'; end if;
  -- with billing off there's no office check: the instructor's numbers stand (nothing is charged)
  checker := public.is_billing(b.school_id) or not public.billing_on(b.school_id)
    or coalesce((select settings->>'hobbsCheck' from schools where id = b.school_id), '') = 'trust';
  hrs := coalesce(p_hobbs_in - p_hobbs_out, p_tach_in - p_tach_out);
  perform set_config('ckr.hobbs', 'on', true);
  if b.instructor_id is null and coalesce(p_instr, 0) > 0 then
    if not public.is_member(b.school_id) then raise exception 'Only an instructor can add dual time.'; end if;
    begin update bookings set instructor_id = auth.uid() where id = p_id; exception when exclusion_violation then raise exception 'You''re booked on another flight then.'; end;
    b.instructor_id := auth.uid();
  end if;
  ihrs := coalesce(p_instr, case when b.instructor_id is not null and b.kind not in ('solo', 'rental', 'maintenance') then coalesce(hrs, extract(epoch from (b.ends - b.starts)) / 3600.0) else 0 end);
  update bookings set status = 'done', hobbs_out = p_hobbs_out, hobbs_in = p_hobbs_in, tach_out = p_tach_out, tach_in = p_tach_in, instr_hours = ihrs,
    completed_by = case when b.status = 'done' and not checker then completed_by else auth.uid() end, completed_at = coalesce(completed_at, now()),
    hobbs_checked_at = case when checker then now() end, hobbs_checked_by = case when checker then auth.uid() end where id = p_id;
  perform set_config('ckr.hobbs', '', true);
  if b.aircraft_id is not null and p_tach_in is not null then
    select * into ac from aircraft where id = b.aircraft_id;
    v_mx := coalesce(ac.mx, '{}'::jsonb);
    if coalesce(nullif(v_mx->>'tach', '')::numeric, 0) <= p_tach_in then
      v_mx := jsonb_set(v_mx, '{tach}', to_jsonb(p_tach_in));
      v_mx := jsonb_set(v_mx, '{log}', coalesce(v_mx->'log', '[]'::jsonb) || jsonb_build_array(jsonb_build_object('tach', p_tach_in, 'day', (b.starts at time zone 'UTC')::date, 'at', (extract(epoch from now()) * 1000)::bigint, 'by', auth.uid(), 'src', 'booking')));
      update aircraft set mx = v_mx where id = b.aircraft_id;
    end if;
  end if;
  if checker then perform public.charge_booking(p_id); end if;
end $$;

-- someone who just signed up from a join link can attach photos of their documents to that sign-up
drop policy if exists ph_insert on public.photos;
create policy ph_insert on public.photos for insert to authenticated with check (by_user = auth.uid() and not hidden and (public.is_staff(school_id)
  or (kind in ('hobbs', 'renter', 'squawk') and school_id = public.renter_school())
  or (kind = 'renter' and exists (select 1 from signups s where s.user_id = auth.uid() and s.school_id = photos.school_id and s.status = 'pending' and photos.ref like s.id::text || ':%'))));

-- who a message goes to: the owner decides which roles may send to which groups (settings.msgGroups)
create or replace function public.message_group(p_school uuid, p_group text, p_instructor uuid, p_day date) returns table (user_id uuid, name text)
language plpgsql stable security definer set search_path = public as $$
declare m members; allowed jsonb;
begin
  select * into m from members where school_id = p_school and members.user_id = auth.uid() and active;
  if m.user_id is null then raise exception 'Not allowed'; end if;
  if m.role <> 'admin' then
    select settings->'msgGroups'->m.role into allowed from schools where id = p_school;
    if allowed is null then
      if not ((m.role = 'office' or 'office' = any(m.also)) or (m.role = 'instructor' and p_group in ('one', 'insToday', 'insStudents')) or (m.role = 'maintenance' and p_group in ('one', 'staff'))) then raise exception 'You can''t send to that group.'; end if;
    elsif not (allowed ? p_group) then raise exception 'You can''t send to that group.';
    end if;
    if m.role = 'instructor' and p_group in ('insToday', 'insStudents') and p_instructor is distinct from auth.uid() then raise exception 'Only your own students.'; end if;
  end if;
  return query
  with stu as (select sa.user_id, s.name, s.id sid, s.created_by from students s join student_accounts sa on sa.student_id = s.id where s.school_id = p_school and not s.archived),
       ren as (select ra.user_id, p.name, p.id pid from renter_accounts ra join people p on p.id = ra.person_id where ra.school_id = p_school and p.status = 'active'),
       bk as (select * from bookings b where b.school_id = p_school and b.status = 'booked' and b.starts::date = coalesce(p_day, current_date))
  select distinct x.user_id, x.name from (
    select stu.user_id, stu.name from stu where p_group = 'students'
    union all select ren.user_id, ren.name from ren where p_group = 'renters'
    union all select mm.user_id, mm.display_name from members mm where mm.school_id = p_school and mm.active and p_group = 'staff'
    union all select mm.user_id, mm.display_name from members mm where mm.school_id = p_school and mm.active and p_group = 'instructors' and (mm.role = 'instructor' or 'instructor' = any(mm.also))
    union all select stu.user_id, stu.name from stu where p_group = 'insStudents' and stu.created_by = p_instructor
    union all select stu.user_id, stu.name from stu join bk on bk.student_id = stu.sid where p_group in ('today', 'insToday') and (p_group = 'today' or bk.instructor_id = p_instructor)
    union all select ren.user_id, ren.name from ren join bk on bk.person_id = ren.pid where p_group = 'today'
    union all select mm.user_id, mm.display_name from members mm join bk on bk.instructor_id = mm.user_id where mm.school_id = p_school and p_group = 'today'
  ) x where x.user_id is not null;
end $$;
drop function if exists public.send_message(uuid, uuid[], text, text);
create or replace function public.send_message(p_school uuid, p_users uuid[], p_names text[], p_title text, p_body text) returns integer
language plpgsql security definer set search_path = public as $$
declare n integer := 0; i integer; u uuid; nm text; m members; allowed jsonb; wide boolean;
begin
  if not public.is_staff(p_school) then raise exception 'Not allowed'; end if;
  select * into m from members where school_id = p_school and members.user_id = auth.uid() and active;
  select settings->'msgGroups'->m.role into allowed from schools where id = p_school;
  -- owners and the office may message anyone at the school; others only staff and their own students,
  -- unless the owner gave their role a wider group (students, renters, today)
  wide := m.role = 'admin' or m.role = 'office' or 'office' = any(coalesce(m.also, '{}'))
          or (allowed is not null and (allowed ? 'students' or allowed ? 'renters' or allowed ? 'today'));
  if char_length(btrim(coalesce(p_title, ''))) < 2 then raise exception 'Add a subject'; end if;
  if coalesce(array_length(p_users, 1), 0) > 1000 then raise exception 'Too many people at once'; end if;
  for i in 1 .. coalesce(array_length(p_users, 1), 0) loop
    u := p_users[i]; nm := coalesce(p_names[i], '');
    if not wide and not exists (select 1 from members where school_id = p_school and user_id = u)
       and not exists (select 1 from student_accounts sa where sa.school_id = p_school and sa.user_id = u and public.can_see_student(sa.student_id)) then
      continue;
    end if;
    if exists (select 1 from members where school_id = p_school and user_id = u)
       or exists (select 1 from student_accounts where school_id = p_school and user_id = u)
       or exists (select 1 from renter_accounts where school_id = p_school and user_id = u) then
      insert into notifications (school_id, user_id, kind, title, body, ref) values (p_school, u, 'message',
        left(replace(replace(p_title, '{first}', split_part(nm, ' ', 1)), '{name}', nm), 160),
        left(replace(replace(coalesce(p_body, ''), '{first}', split_part(nm, ' ', 1)), '{name}', nm), 500), jsonb_build_object('from', auth.uid()));
      n := n + 1;
    end if;
  end loop;
  insert into audit_log (school_id, action, detail) values (p_school, 'message_sent', jsonb_build_object('to', n, 'title', left(p_title, 80)));
  return n;
end $$;
revoke all on function public.message_group(uuid, text, uuid, date), public.send_message(uuid, uuid[], text[], text, text) from public, anon;
grant execute on function public.message_group(uuid, text, uuid, date), public.send_message(uuid, uuid[], text[], text, text) to authenticated;

-- a renter starts training (or a student starts renting): one person, one login, both pages
create or replace function public.add_person_role(p_person uuid, p_role text) returns void
language plpgsql security definer set search_path = public as $$
declare p people; u uuid; sid uuid; extra uuid;
begin
  select * into p from people where id = p_person for update;
  if p.id is null or not (public.is_office(p.school_id) or public.is_admin(p.school_id)) then raise exception 'Not allowed'; end if;
  u := coalesce(p.user_id, (select user_id from renter_accounts where person_id = p.id), (select sa.user_id from student_accounts sa where sa.student_id = p.student_id));
  if p_role = 'student' then
    if p.student_id is not null then raise exception 'Already a student.'; end if;
    -- the office doesn't teach: the student starts with the owner until an instructor is picked
    insert into students (school_id, name, created_by) values (p.school_id, p.name, coalesce(
      (select m.user_id from members m where m.school_id = p.school_id and m.user_id = auth.uid() and m.active and (m.role in ('admin', 'instructor') or 'instructor' = any(m.also))),
      (select m.user_id from members m where m.school_id = p.school_id and m.active and m.role = 'admin' limit 1))) returning id into sid;
    select id into extra from people where student_id = sid and id <> p.id;
    if extra is not null then delete from people where id = extra; end if;
    perform set_config('ckr.people', 'on', true);
    update people set student_id = sid where id = p.id;
    perform set_config('ckr.people', '', true);
    if u is not null then insert into student_accounts (user_id, student_id, school_id) values (u, sid, p.school_id) on conflict do nothing; end if;
  elsif p_role = 'renter' then
    update people set tags = array(select distinct unnest(tags || array['Renter'])) where id = p.id;
    if u is not null then insert into renter_accounts (user_id, person_id, school_id) values (u, p.id, p.school_id) on conflict do nothing; end if;
  else raise exception 'Pick student or renter'; end if;
  insert into audit_log (school_id, action, target, detail) values (p.school_id, 'role_added', p.id, jsonb_build_object('role', p_role));
end $$;
revoke all on function public.add_person_role(uuid, text) from public, anon;
grant execute on function public.add_person_role(uuid, text) to authenticated;

-- one tap to ground an airplane: an open-ended maintenance hold, and everyone booked in it is told
create or replace function public.ground_aircraft(p_aircraft uuid, p_reason text) returns integer
language plpgsql security definer set search_path = public as $$
declare a aircraft; n integer := 0; b record; t text;
begin
  select * into a from aircraft where id = p_aircraft;
  if a.id is null or not (public.is_maint(a.school_id) or public.is_office(a.school_id) or public.is_admin(a.school_id)) then raise exception 'Not allowed'; end if;
  t := coalesce(a.data->>'tail', 'The airplane');
  if not exists (select 1 from aircraft_holds where aircraft_id = a.id and not lifted and kind = 'maintenance' and starts <= current_date and (ends is null or ends >= current_date)) then
    insert into aircraft_holds (school_id, aircraft_id, kind, reason, starts, ends, placed_by) values (a.school_id, a.id, 'maintenance', left(coalesce(nullif(btrim(p_reason), ''), 'Grounded'), 200), current_date, null, auth.uid());
  end if;
  for b in select * from bookings where aircraft_id = a.id and status = 'booked' and ends > now() and kind <> 'maintenance' loop
    n := n + 1;
    perform public.notify(a.school_id, x, 'changed', t || ' is grounded', 'Your booking ' || to_char(b.starts at time zone 'UTC', 'Mon DD HH24:MI') || ' UTC needs another airplane. The office will be in touch.', jsonb_build_object('booking', b.id))
      from unnest(array[b.instructor_id, (select user_id from student_accounts where student_id = b.student_id), (select user_id from renter_accounts where person_id = b.person_id)]) x where x is not null;
  end loop;
  perform public.notify(a.school_id, m.user_id, 'changed', t || ' grounded: ' || n || ' booking' || case when n = 1 then '' else 's' end || ' to move', left(coalesce(p_reason, ''), 200), jsonb_build_object('aircraft', a.id))
    from members m where m.school_id = a.school_id and m.active and (m.role in ('admin', 'office') or 'office' = any(m.also));
  return n;
end $$;
create or replace function public.return_to_service(p_aircraft uuid) returns void
language plpgsql security definer set search_path = public as $$
declare a aircraft;
begin
  select * into a from aircraft where id = p_aircraft;
  if a.id is null or not (public.is_maint(a.school_id) or public.is_office(a.school_id) or public.is_admin(a.school_id)) then raise exception 'Not allowed'; end if;
  update aircraft_holds set lifted = true, lifted_by = auth.uid(), lifted_at = now() where aircraft_id = a.id and kind = 'maintenance' and not lifted and starts <= current_date;
  perform public.notify(a.school_id, m.user_id, 'changed', coalesce(a.data->>'tail', 'The airplane') || ' is back in service', '', jsonb_build_object('aircraft', a.id))
    from members m where m.school_id = a.school_id and m.active;
end $$;
-- a renter reports a problem with an airplane they fly
create or replace function public.renter_report_squawk(p_aircraft uuid, p_system text, p_text text, p_safe text, p_tach numeric) returns uuid
language plpgsql security definer set search_path = public as $$
declare sc uuid := public.renter_school(); v uuid;
begin
  if sc is null then raise exception 'Not allowed'; end if;
  if not exists (select 1 from aircraft where id = p_aircraft and school_id = sc) then raise exception 'Pick an airplane'; end if;
  if char_length(btrim(coalesce(p_text, ''))) < 3 then raise exception 'Describe the problem in a few words.'; end if;
  insert into squawks (school_id, aircraft_id, text, reported_by, system, safe, tach) values (sc, p_aircraft, left(btrim(p_text), 500), auth.uid(), left(coalesce(p_system, ''), 40), case when p_safe in ('yes', 'no', 'unsure') then p_safe else '' end, p_tach) returning id into v;
  perform public.notify(sc, m.user_id, 'squawk', 'New squawk from a renter', left(p_text, 200), jsonb_build_object('aircraft', p_aircraft))
    from members m where m.school_id = sc and m.active and (m.role in ('admin', 'office', 'maintenance') or m.also && array['office', 'maintenance']);
  return v;
end $$;
-- renters see their airplanes' status and squawks (read-only)
create or replace function public.renter_fleet_status() returns table (aircraft_id uuid, tail text, mx jsonb, held boolean, squawks jsonb)
language sql stable security definer set search_path = public as $$
  select a.id, a.data->>'tail', coalesce(a.data->'mx', '{}'::jsonb) - 'entries',
    exists (select 1 from aircraft_holds h where h.aircraft_id = a.id and not h.lifted and h.starts <= current_date and (h.ends is null or h.ends >= current_date) and h.kind = 'maintenance'),
    coalesce((select jsonb_agg(jsonb_build_object('text', s.text, 'status', s.status, 'system', s.system, 'safe', s.safe, 'note', s.note, 'at', s.reported_at) order by s.reported_at desc) from squawks s where s.aircraft_id = a.id and s.status <> 'fixed'), '[]'::jsonb)
  from aircraft a where a.id in (select f.aircraft_id from public.renter_fleet() f);
$$;
revoke all on function public.ground_aircraft(uuid, text), public.return_to_service(uuid), public.renter_report_squawk(uuid, text, text, text, numeric), public.renter_fleet_status() from public, anon;
grant execute on function public.ground_aircraft(uuid, text), public.return_to_service(uuid), public.renter_report_squawk(uuid, text, text, text, numeric), public.renter_fleet_status() to authenticated;

-- an instructor's own "what to expect" for their discovery flights, when the owner allows it (firstFlight.perCfi)
create or replace function public.prospect_followup_page(p_token uuid) returns jsonb
language sql stable security definer set search_path = public as $$
  select jsonb_build_object('name', split_part(p.name, ' ', 1), 'school', s.name, 'logo', s.logo, 'answered', p.answer <> '',
    'q', coalesce(s.settings->'prospect'->'fu', '{}'::jsonb),
    'expect', coalesce(s.settings->'firstFlight', '{}'::jsonb) || case when coalesce((s.settings->'firstFlight'->>'perCfi')::boolean, false)
      and coalesce((select ip.data->>'expect' from instructor_prefs ip where ip.user_id = p.instructor), '') <> ''
      then jsonb_build_object('expect', (select ip.data->>'expect' from instructor_prefs ip where ip.user_id = p.instructor)) else '{}'::jsonb end)
  from prospects p join schools s on s.id = p.school_id where p.fu_token = p_token;
$$;
revoke all on function public.prospect_followup_page(uuid) from public;
grant execute on function public.prospect_followup_page(uuid) to anon, authenticated;


-- renters must stay within the club's currency rule, when the school set one
create or replace function public.renter_book(p_aircraft uuid, p_starts timestamptz, p_ends timestamptz) returns uuid
language plpgsql security definer set search_path = public as $$
declare sc uuid := public.renter_school(); me uuid := public.my_person(); v_id uuid; maxh numeric; ahead int; miss text[];
begin
  if sc is null then raise exception 'Your renter access is off. Ask the office.'; end if;
  miss := public.renter_reqs_missing(me);
  if array_length(miss, 1) > 0 then raise exception 'Before you can book, the office needs to approve: %', array_to_string(miss, ', '); end if;
  if not exists (select 1 from public.renter_fleet() f where f.aircraft_id = p_aircraft) then raise exception 'Pick one of the rental airplanes'; end if;
  -- the club's currency rule, only if the school set one (settings.renterRules.days)
  if coalesce(nullif((select settings->'renterRules'->>'days' from schools where id = sc), '')::int, 0) > 0
     and exists (select 1 from bookings where person_id = me and status = 'done')
     and (select max(starts)::date from bookings where person_id = me and status = 'done') < current_date - (select (settings->'renterRules'->>'days')::int from schools where id = sc) then
    raise exception 'It''s been more than % days since you flew here. Book a checkout with an instructor first.', (select settings->'renterRules'->>'days' from schools where id = sc);
  end if;
  select coalesce(nullif(settings->'renter'->>'maxH', '')::numeric, 8), coalesce(nullif(settings->'renter'->>'days', '')::int, 60) into maxh, ahead from schools where id = sc;
  if p_starts is null or p_ends is null or p_ends <= p_starts then raise exception 'The end has to be after the start'; end if;
  if p_starts < now() then raise exception 'That time has already passed'; end if;
  if p_ends - p_starts > make_interval(mins => (maxh * 60)::int) then raise exception 'Rentals here are up to % hours. Call the office for longer trips.', maxh; end if;
  if p_starts > now() + make_interval(days => ahead) then raise exception 'You can book up to % days ahead.', ahead; end if;
  begin
    insert into bookings (school_id, kind, aircraft_id, person_id, who, starts, ends, status, created_by)
      values (sc, 'rental', p_aircraft, me, left((select name from people where id = me), 60), p_starts, p_ends, 'booked', auth.uid()) returning id into v_id;
  exception when exclusion_violation then raise exception 'That airplane is already booked then. Pick another time.';
  end;
  return v_id;
end $$;

-- =====================================================================================
-- Part 32 (2.5): owner-approved staff roles for students and renters; time off; maintenance hours
-- =====================================================================================
-- a renter can hold a staff role only when the owner gives it (the trigger lets this function through)
create or replace function public.members_no_student() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if coalesce(current_setting('ckr.staffgrant', true), '') = 'on' then return new; end if;
  if exists (select 1 from student_accounts sa where sa.user_id = new.user_id)
     and not exists (select 1 from student_accounts sa join students st on st.id = sa.student_id
                     where sa.user_id = new.user_id and st.staff_ok and st.school_id = new.school_id) then
    raise exception 'This is a student account. Instructors need their own account.';
  end if;
  if exists (select 1 from renter_accounts where user_id = new.user_id) then raise exception 'This is a renter account. Staff need their own account.'; end if;
  return new;
end $$;
-- the owner gives (or takes away) staff roles for someone who has a student or renter login at the school
create or replace function public.set_staff_roles(p_school uuid, p_user uuid, p_roles text[], p_name text) returns void
language plpgsql security definer set search_path = public as $$
declare r text[] := array(select distinct x from unnest(coalesce(p_roles, '{}')) x where x in ('instructor', 'office', 'maintenance') order by 1); m members; nm text;
begin
  if not public.is_admin(p_school) then raise exception 'Only the owner can give staff roles.'; end if;
  if p_user = auth.uid() then raise exception 'Change your own role from the staff list.'; end if;
  if not exists (select 1 from student_accounts where user_id = p_user and school_id = p_school) and not exists (select 1 from renter_accounts where user_id = p_user and school_id = p_school)
     and not exists (select 1 from members where user_id = p_user and school_id = p_school) then
    raise exception 'They need to sign in to the app first (send their student or renter link).';
  end if;
  select * into m from members where school_id = p_school and user_id = p_user;
  if m.user_id is not null and m.role = 'admin' then raise exception 'That person is an owner.'; end if;
  update students set staff_ok = cardinality(r) > 0 where id in (select student_id from student_accounts where user_id = p_user and school_id = p_school);
  if cardinality(r) = 0 then
    if m.user_id is not null then update members set active = false where school_id = p_school and user_id = p_user; end if;
    insert into audit_log (school_id, action, target, detail) values (p_school, 'staff_roles', p_user, jsonb_build_object('roles', '[]'::jsonb));
    return;
  end if;
  nm := left(btrim(coalesce(nullif(p_name, ''), (select name from students s join student_accounts sa on sa.student_id = s.id where sa.user_id = p_user limit 1),
              (select p.name from people p join renter_accounts ra on ra.person_id = p.id where ra.user_id = p_user limit 1), 'Staff')), 80);
  perform set_config('ckr.staffgrant', 'on', true);
  if m.user_id is null then
    insert into members (school_id, user_id, role, also, display_name) values (p_school, p_user, r[1], r[2:], nm);
  else
    update members set role = r[1], also = r[2:], active = true where school_id = p_school and user_id = p_user;
  end if;
  perform set_config('ckr.staffgrant', '', true);
  insert into audit_log (school_id, action, target, detail) values (p_school, 'staff_roles', p_user, jsonb_build_object('roles', to_jsonb(r)));
end $$;
revoke all on function public.set_staff_roles(uuid, uuid, text[], text) from public, anon;
grant execute on function public.set_staff_roles(uuid, uuid, text[], text) to authenticated;

-- time off: every staff member can mark days they're out; the school can require approval (settings.timeOff = {require, approver})
create table if not exists public.time_off (
  id         uuid primary key default gen_random_uuid(),
  school_id  uuid not null references public.schools(id) on delete cascade,
  user_id    uuid not null references auth.users(id) on delete cascade default auth.uid(),
  starts     date not null,
  ends       date not null,
  part       text not null default 'all' check (part in ('all', 'am', 'pm')),
  kind       text not null default 'away' check (kind in ('away', 'vacation', 'sick', 'training', 'other')),
  note       text not null default '' check (char_length(note) <= 200),
  status     text not null default 'approved' check (status in ('approved', 'pending', 'declined', 'cancelled')),
  decided_by uuid references auth.users(id) on delete set null,
  decided_at timestamptz,
  reply      text not null default '' check (char_length(reply) <= 200),
  created_at timestamptz not null default now(),
  check (ends >= starts and ends <= starts + 366)
);
alter table public.time_off enable row level security;
create index if not exists time_off_school on public.time_off (school_id, starts);
drop policy if exists to_select on public.time_off;
drop policy if exists to_insert on public.time_off;
drop policy if exists to_update on public.time_off;
drop policy if exists to_delete on public.time_off;
create policy to_select on public.time_off for select to authenticated using (public.is_staff(school_id));
create policy to_insert on public.time_off for insert to authenticated with check (user_id = auth.uid() and public.is_member(school_id));
create policy to_update on public.time_off for update to authenticated using (user_id = auth.uid()) with check (user_id = auth.uid());
create policy to_delete on public.time_off for delete to authenticated using (user_id = auth.uid() and (status <> 'approved' or ends < current_date or not coalesce((select (settings->'timeOff'->>'require')::boolean from schools where id = school_id), false)));
grant select, insert, update, delete on public.time_off to authenticated;
revoke all on public.time_off from anon;
-- who approves: the owner, the chief instructor or either (settings.timeOff.approver)
create or replace function public.time_off_approver(p_school uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select public.is_admin(p_school) and coalesce((select settings->'timeOff'->>'approver' from schools where id = p_school), 'owner') in ('owner', 'either')
      or public.is_chief(p_school) and coalesce((select settings->'timeOff'->>'approver' from schools where id = p_school), 'owner') in ('chief', 'either')
      or public.is_admin(p_school) and coalesce((select settings->'timeOff'->>'approver' from schools where id = p_school), 'owner') = 'chief'
         and not exists (select 1 from members where school_id = p_school and active and can_edit_syllabus);
$$;
-- new time off: pending when the school requires approval, and the approvers are told; a person can't approve their own
create or replace function public.time_off_guard() returns trigger
language plpgsql security definer set search_path = public as $$
declare st jsonb; nm text; who text;
begin
  select settings into st from schools where id = new.school_id;
  if tg_op = 'INSERT' then
    new.decided_by := null; new.decided_at := null; new.reply := '';
    if coalesce((st->'timeOff'->>'require')::boolean, false) and new.ends >= current_date then
      new.status := 'pending';
      if (st->'timeOff'->>'notice') ~ '^\d{1,3}$' and new.kind not in ('sick') and new.starts < current_date + (st->'timeOff'->>'notice')::int then
        raise exception 'The school asks for % days'' notice for time off (sick days excepted).', st->'timeOff'->>'notice';
      end if;
      select display_name into nm from members where school_id = new.school_id and user_id = new.user_id;
      who := coalesce(st->'timeOff'->>'approver', 'owner');
      perform public.notify(new.school_id, m.user_id, 'timeoff', coalesce(nm, 'Someone') || ' asks for time off',
        to_char(new.starts, 'Mon DD') || case when new.ends > new.starts then ' – ' || to_char(new.ends, 'Mon DD') else '' end || case when new.note <> '' then ' · ' || new.note else '' end, jsonb_build_object('timeoff', new.id))
        from members m where m.school_id = new.school_id and m.active and m.user_id <> new.user_id
          and ((m.role = 'admin' and (who in ('owner', 'either') or not exists (select 1 from members c where c.school_id = new.school_id and c.active and c.can_edit_syllabus)))
            or (m.can_edit_syllabus and who in ('chief', 'either')));
    else new.status := 'approved';
    end if;
  else
    if new.school_id <> old.school_id or new.user_id <> old.user_id then raise exception 'That can''t be changed'; end if;
    if coalesce(current_setting('ckr.timeoff', true), '') <> 'on' then
      -- the person may edit their own request while it waits, or cancel it
      if new.status not in (old.status, 'cancelled') or new.decided_by is distinct from old.decided_by or new.decided_at is distinct from old.decided_at or new.reply <> old.reply then raise exception 'Only an approver can decide time off.'; end if;
      if old.status = 'approved' and coalesce((st->'timeOff'->>'require')::boolean, false) and new.status <> 'cancelled'
         and (new.starts, new.ends, new.part) is distinct from (old.starts, old.ends, old.part) then
        new.status := 'pending';
      end if;
    end if;
  end if;
  return new;
end $$;
drop trigger if exists time_off_guard on public.time_off;
create trigger time_off_guard before insert or update on public.time_off for each row execute function public.time_off_guard();
create or replace function public.decide_time_off(p_id uuid, p_ok boolean, p_reply text) returns void
language plpgsql security definer set search_path = public as $$
declare t time_off;
begin
  select * into t from time_off where id = p_id for update;
  if t.id is null or not public.time_off_approver(t.school_id) then raise exception 'Not allowed'; end if;
  if t.user_id = auth.uid() then raise exception 'Someone else approves your own time off.'; end if;
  if t.status <> 'pending' then raise exception 'Already decided.'; end if;
  perform set_config('ckr.timeoff', 'on', true);
  update time_off set status = case when p_ok then 'approved' else 'declined' end, decided_by = auth.uid(), decided_at = now(), reply = left(coalesce(p_reply, ''), 200) where id = p_id;
  perform set_config('ckr.timeoff', '', true);
  perform public.notify(t.school_id, t.user_id, 'timeoff', case when p_ok then 'Time off approved' else 'Time off declined' end,
    to_char(t.starts, 'Mon DD') || case when t.ends > t.starts then ' – ' || to_char(t.ends, 'Mon DD') else '' end || case when coalesce(p_reply, '') <> '' then ' · ' || p_reply else '' end, jsonb_build_object('timeoff', t.id));
  insert into audit_log (school_id, action, target, detail) values (t.school_id, case when p_ok then 'timeoff_approved' else 'timeoff_declined' end, t.user_id, jsonb_build_object('from', t.starts, 'to', t.ends));
end $$;
revoke all on function public.decide_time_off(uuid, boolean, text), public.time_off_approver(uuid) from public, anon;
grant execute on function public.decide_time_off(uuid, boolean, text), public.time_off_approver(uuid) to authenticated;
-- the time-off rules are owner settings (timeOff is not in any group a non-owner may change)

-- the prospect page designer (settings.pubDesign): the office designs it unless the owner says otherwise
create or replace function public.setting_group(k text) returns text
language sql immutable as $$
  select case
    when k in ('durations', 'cancelHours', 'dutyBuffer', 'dutyWarn') then 'schedule'
    when k in ('msgTemplates', 'msgGroups') then 'messages'
    when k in ('mxMode', 'mxChecklists') then 'maintenance'
    when k in ('clubRules', 'clubPdf', 'renterRules', 'renterReqs') then 'renters'
    when k in ('pub', 'prospect', 'firstFlight', 'pubDesign') then 'prospects'
    when k in ('mins', 'rules') then 'safety'
    when k in ('signupForm', 'hobbsCheck', 'docItems') then 'office'
    when k in ('part', 'reqs141') then 'training'
    else null end;
$$;
create or replace function public.update_school_settings(p_school uuid, p_patch jsonb) returns jsonb
language plpgsql security definer set search_path = public as $$
declare st jsonb; k text; g text; m members; roles text[];
begin
  if jsonb_typeof(p_patch) <> 'object' then raise exception 'Bad settings'; end if;
  if length(p_patch::text) > 600000 then raise exception 'That is too large to save.'; end if;
  select * into m from members where school_id = p_school and user_id = auth.uid() and active;
  if m.user_id is null then raise exception 'Not allowed'; end if;
  select settings into st from schools where id = p_school;
  if m.role <> 'admin' then
    for k in select jsonb_object_keys(p_patch) loop
      g := public.setting_group(k);
      if g is null then raise exception 'Only an owner can change that setting.'; end if;
      -- the office designs the prospect page by default; every other group is off until the owner turns it on
      roles := array(select jsonb_array_elements_text(coalesce(st->'perms'->g, case when g = 'prospects' then '["office"]'::jsonb when g = 'mxtimes' then '["maintenance","office"]'::jsonb when g = 'money' then '["office"]'::jsonb else '[]'::jsonb end)));
      if not (m.role = any(roles) or exists (select 1 from unnest(coalesce(m.also, '{}')) a where a = any(roles))
              or ('chief' = any(roles) and m.can_edit_syllabus)) then
        raise exception 'The owner hasn''t let your role change % settings.', g;
      end if;
    end loop;
  end if;
  update schools set settings = coalesce(settings, '{}'::jsonb) || p_patch where id = p_school returning settings into st;
  insert into audit_log (school_id, action, detail) values (p_school, 'settings_changed', jsonb_build_object('keys', (select jsonb_agg(x) from jsonb_object_keys(p_patch) x)));
  return st;
end $$;
revoke all on function public.update_school_settings(uuid, jsonb) from public, anon;
grant execute on function public.update_school_settings(uuid, jsonb) to authenticated;
-- may this person change a settings group (the same rule as update_school_settings)
create or replace function public.can_set_group(p_school uuid, p_group text) returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from members m join schools s on s.id = m.school_id where m.school_id = p_school and m.user_id = auth.uid() and m.active
    and (m.role = 'admin' or exists (select 1 from jsonb_array_elements_text(coalesce(s.settings->'perms'->p_group, case when p_group = 'prospects' then '["office"]'::jsonb when p_group = 'mxtimes' then '["maintenance","office"]'::jsonb when p_group = 'money' then '["office"]'::jsonb else '[]'::jsonb end)) r
      where r.value = m.role or r.value = any(coalesce(m.also, '{}')) or (r.value = 'chief' and m.can_edit_syllabus))));
$$;
revoke all on function public.can_set_group(uuid, text) from public, anon;
grant execute on function public.can_set_group(uuid, text) to authenticated;
-- pictures for the prospect page (the hero and a small gallery), kept out of settings so the app stays light
create table if not exists public.pub_assets (
  school_id  uuid not null references public.schools(id) on delete cascade,
  k          text not null check (k in ('hero', 'g1', 'g2', 'g3', 'g4')),
  data       text not null check (data ~ '^data:image/(jpeg|png|webp);base64,' and length(data) <= 700000),
  updated_at timestamptz not null default now(),
  primary key (school_id, k)
);
alter table public.pub_assets enable row level security;
drop policy if exists pa_select on public.pub_assets;
drop policy if exists pa_write on public.pub_assets;
create policy pa_select on public.pub_assets for select to authenticated using (public.is_member(school_id));
create policy pa_write on public.pub_assets for all to authenticated using (public.can_set_group(school_id, 'prospects')) with check (public.can_set_group(school_id, 'prospects'));
grant select, insert, update, delete on public.pub_assets to authenticated;
revoke all on public.pub_assets from anon;
create or replace function public.public_school_page(p_slug text) returns jsonb
language sql stable security definer set search_path = public as $$
  select jsonb_build_object('name', s.name, 'logo', s.logo, 'phone', s.settings->>'officePhone', 'home', s.home_airport,
    'intro', coalesce(s.settings->'pub'->>'intro', ''), 'programs', coalesce(s.settings->'pub'->'programs', '[]'::jsonb),
    'discovery', coalesce(s.settings->'pub'->'discovery', '{}'::jsonb),
    'prospect', coalesce(s.settings->'prospect', '{}'::jsonb) - 'fu',
    'firstFlight', coalesce(s.settings->'firstFlight', '{}'::jsonb) - 'cfi',
    'design', coalesce(s.settings->'pubDesign', '{}'::jsonb),
    'assets', coalesce((select jsonb_object_agg(pa.k, pa.data) from pub_assets pa where pa.school_id = s.id), '{}'::jsonb),
    'counts', jsonb_build_object('aircraft', (select count(*) from aircraft a where a.school_id = s.id and not coalesce(a.archived, false)),
                                 'instructors', (select count(*) from members m where m.school_id = s.id and m.active and (m.role = 'instructor' or 'instructor' = any(m.also)))),
    'theme', case when jsonb_typeof(s.settings->'theme') = 'object' then jsonb_build_object('preset', s.settings->'theme'->>'preset', 'accent', s.settings->'theme'->>'accent') end)
  from schools s where coalesce((s.settings->'pub'->>'on')::boolean, false) and s.settings->'pub'->>'slug' = lower(p_slug) and char_length(p_slug) >= 3;
$$;
revoke all on function public.public_school_page(text) from public;
grant execute on function public.public_school_page(text) to anon, authenticated;

-- =====================================================================================
-- Part 33 (2.6): filling open slots. A cancelled flight (or a gap an instructor posts) is offered to students who want
-- more flying; the first to take it gets it. settings.fillSlots = { mode: auto | ask | off, who: mine | all, notice: hours }
-- =====================================================================================
alter table public.students add column if not exists wants_more boolean not null default false;
create table if not exists public.open_slots (
  id            uuid primary key default gen_random_uuid(),
  school_id     uuid not null references public.schools(id) on delete cascade,
  starts        timestamptz not null,
  ends          timestamptz not null,
  aircraft_id   uuid references public.aircraft(id) on delete set null,
  instructor_id uuid references auth.users(id) on delete set null,
  kind          text not null default 'lesson' check (kind in ('lesson', 'ground', 'solo')),
  note          text not null default '' check (char_length(note) <= 200),
  offered_to    uuid[] not null default '{}',
  status        text not null default 'open' check (status in ('open', 'taken', 'closed')),
  taken_by      uuid references public.students(id) on delete set null,
  booking_id    uuid references public.bookings(id) on delete set null,
  from_booking  uuid references public.bookings(id) on delete set null,
  created_by    uuid references auth.users(id) on delete set null default auth.uid(),
  created_at    timestamptz not null default now(),
  check (ends > starts and ends <= starts + interval '12 hours'),
  check (aircraft_id is not null or instructor_id is not null)
);
alter table public.open_slots enable row level security;
create index if not exists open_slots_school on public.open_slots (school_id, starts);
drop policy if exists os_select on public.open_slots;
create policy os_select on public.open_slots for select to authenticated using (public.is_staff(school_id));
grant select on public.open_slots to authenticated;
revoke all on public.open_slots from anon;

-- who gets the offer: students who want more flying, not on hold, with a login; the instructor's own students unless the school says anyone
create or replace function public.slot_audience(p_school uuid, p_instructor uuid, p_skip uuid) returns uuid[]
language sql stable security definer set search_path = public as $$
  select coalesce(array_agg(s.id), '{}') from students s join schools sc on sc.id = s.school_id
  where s.school_id = p_school and not coalesce(s.archived, false) and s.wants_more and s.id is distinct from p_skip
    and coalesce((s.notes->'hold'->>'on')::boolean, false) = false
    and exists (select 1 from student_accounts sa where sa.student_id = s.id)
    and (p_instructor is null or coalesce(sc.settings->'fillSlots'->>'who', 'mine') = 'all'
         or s.created_by = p_instructor or p_instructor = any(coalesce(s.shared_with, '{}')) or s.shared_all);
$$;
revoke all on function public.slot_audience(uuid, uuid, uuid) from public, anon, authenticated;
create or replace function public.slot_post(p_school uuid, p_starts timestamptz, p_ends timestamptz, p_aircraft uuid, p_instructor uuid, p_kind text, p_note text, p_skip uuid, p_from uuid) returns uuid
language plpgsql security definer set search_path = public as $$
declare v uuid; aud uuid[]; nm text; tail text; s uuid; u uuid;
begin
  aud := public.slot_audience(p_school, p_instructor, p_skip);
  insert into open_slots (school_id, starts, ends, aircraft_id, instructor_id, kind, note, offered_to, from_booking)
    values (p_school, p_starts, p_ends, p_aircraft, p_instructor, case when p_kind in ('lesson', 'ground', 'solo') then p_kind else 'lesson' end, left(coalesce(p_note, ''), 200), aud, p_from) returning id into v;
  select display_name into nm from members where school_id = p_school and user_id = p_instructor;
  select data->>'tail' into tail from aircraft where id = p_aircraft;
  foreach s in array aud loop
    select user_id into u from student_accounts where student_id = s;
    perform public.notify(p_school, u, 'slot', 'Open slot: a flight you can take', concat_ws(' · ', case when nm is not null then 'With ' || nm end, tail, 'First to take it gets it.'),
      jsonb_build_object('slot', v, 'starts', p_starts, 'ends', p_ends));
  end loop;
  return v;
end $$;
revoke all on function public.slot_post(uuid, timestamptz, timestamptz, uuid, uuid, text, text, uuid, uuid) from public, anon, authenticated;

-- an instructor (their own time) or the office offers a time to students
create or replace function public.offer_slot(p_school uuid, p_starts timestamptz, p_ends timestamptz, p_aircraft uuid, p_instructor uuid, p_kind text, p_note text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare v uuid; n int;
begin
  if not (public.is_office(p_school) or public.is_admin(p_school) or (p_instructor = auth.uid() and public.is_member(p_school))) then raise exception 'You can only offer your own time.'; end if;
  if p_starts < now() + interval '30 minutes' then raise exception 'Pick a time at least 30 minutes from now.'; end if;
  if p_ends <= p_starts or p_ends > p_starts + interval '12 hours' then raise exception 'Check the start and end times.'; end if;
  if p_aircraft is null and p_instructor is null then raise exception 'Pick an airplane or an instructor.'; end if;
  if p_aircraft is not null and not exists (select 1 from aircraft where id = p_aircraft and school_id = p_school) then raise exception 'Not allowed'; end if;
  if p_instructor is not null and not exists (select 1 from members where school_id = p_school and user_id = p_instructor and active and (role in ('admin', 'instructor') or 'instructor' = any(also))) then raise exception 'Pick an instructor at this school.'; end if;
  if exists (select 1 from bookings b where b.school_id = p_school and b.status = 'booked' and b.starts < p_ends and b.ends > p_starts
             and ((p_aircraft is not null and b.aircraft_id = p_aircraft) or (p_instructor is not null and b.instructor_id = p_instructor))) then
    raise exception 'That time is already booked.';
  end if;
  if exists (select 1 from open_slots o where o.school_id = p_school and o.status = 'open' and o.starts < p_ends and o.ends > p_starts
             and ((p_aircraft is not null and o.aircraft_id = p_aircraft) or (p_instructor is not null and o.instructor_id = p_instructor))) then
    raise exception 'That time is already offered.';
  end if;
  v := public.slot_post(p_school, p_starts, p_ends, p_aircraft, p_instructor, p_kind, p_note, null, null);
  select cardinality(offered_to) into n from open_slots where id = v;
  return jsonb_build_object('id', v, 'offered', n);
end $$;
revoke all on function public.offer_slot(uuid, timestamptz, timestamptz, uuid, uuid, text, text) from public, anon;
grant execute on function public.offer_slot(uuid, timestamptz, timestamptz, uuid, uuid, text, text) to authenticated;

-- a student takes it: the first one wins; the booking is made with the slot's instructor and airplane
create or replace function public.take_slot(p_id uuid) returns uuid
language plpgsql security definer set search_path = public as $$
declare o open_slots; me uuid := public.my_student(); b uuid; nm text; u uuid;
begin
  select * into o from open_slots where id = p_id for update;
  if o.id is null or me is null or not (me = any(o.offered_to)) then raise exception 'Not allowed'; end if;
  if o.status <> 'open' then raise exception 'Someone already took this one.'; end if;
  if o.starts < now() + interval '15 minutes' then update open_slots set status = 'closed' where id = p_id; raise exception 'This one has passed.'; end if;
  if exists (select 1 from bookings x where x.school_id = o.school_id and x.status = 'booked' and x.starts < o.ends and x.ends > o.starts
             and ((o.aircraft_id is not null and x.aircraft_id = o.aircraft_id) or (o.instructor_id is not null and x.instructor_id = o.instructor_id))) then
    update open_slots set status = 'closed' where id = p_id; raise exception 'Someone already took this one.';
  end if;
  if exists (select 1 from bookings x where x.student_id = me and x.status = 'booked' and x.starts < o.ends and x.ends > o.starts) then raise exception 'You already have a flight then.'; end if;
  insert into bookings (school_id, kind, aircraft_id, instructor_id, student_id, starts, ends, notes, created_by)
    values (o.school_id, o.kind, o.aircraft_id, o.instructor_id, me, o.starts, o.ends, left('From an open slot' || case when o.note <> '' then ': ' || o.note else '' end, 300), coalesce(o.instructor_id, o.created_by))
    returning id into b;
  update open_slots set status = 'taken', taken_by = me, booking_id = b where id = p_id;
  select name into nm from students where id = me;
  perform public.notify(o.school_id, o.instructor_id, 'slot', coalesce(nm, 'A student') || ' took your open slot', 'It''s on your schedule now.', jsonb_build_object('booking', b));
  if o.created_by is distinct from o.instructor_id then perform public.notify(o.school_id, o.created_by, 'slot', coalesce(nm, 'A student') || ' took the open slot', 'It''s on the schedule now.', jsonb_build_object('booking', b)); end if;
  return b;
end $$;
revoke all on function public.take_slot(uuid) from public, anon;
grant execute on function public.take_slot(uuid) to authenticated;
create or replace function public.close_slot(p_id uuid) returns void
language plpgsql security definer set search_path = public as $$
declare o open_slots;
begin
  select * into o from open_slots where id = p_id for update;
  if o.id is null or not (public.is_office(o.school_id) or public.is_admin(o.school_id) or o.instructor_id = auth.uid() or o.created_by = auth.uid()) then raise exception 'Not allowed'; end if;
  if o.status = 'open' then update open_slots set status = 'closed' where id = p_id; end if;
end $$;
revoke all on function public.close_slot(uuid) from public, anon;
grant execute on function public.close_slot(uuid) to authenticated;
-- what a student is offered right now
create or replace function public.my_open_slots() returns table (id uuid, starts timestamptz, ends timestamptz, kind text, note text, instructor text, tail text)
language sql stable security definer set search_path = public as $$
  select o.id, o.starts, o.ends, o.kind, o.note, (select display_name from members m where m.school_id = o.school_id and m.user_id = o.instructor_id), (select a.data->>'tail' from aircraft a where a.id = o.aircraft_id)
  from open_slots o where o.status = 'open' and o.starts > now() + interval '15 minutes' and public.my_student() = any(o.offered_to)
  order by o.starts;
$$;
revoke all on function public.my_open_slots() from public, anon;
grant execute on function public.my_open_slots() to authenticated;
-- a student says they'd like more flights (their instructor or the office can set it too)
create or replace function public.set_wants_more(p_on boolean) returns void
language plpgsql security definer set search_path = public as $$
declare me uuid := public.my_student();
begin
  if me is null then raise exception 'Not allowed'; end if;
  update students set wants_more = coalesce(p_on, false) where id = me;
end $$;
revoke all on function public.set_wants_more(boolean) from public, anon;
grant execute on function public.set_wants_more(boolean) to authenticated;

-- a lesson is cancelled: with fillSlots.mode = auto the time goes straight out; with ask, the instructor gets a one-tap offer
create or replace function public.bookings_open_slot() returns trigger
language plpgsql security definer set search_path = public as $$
declare st jsonb; mode text; hrs numeric;
begin
  if not (old.status = 'booked' and new.status = 'cancelled' and new.kind in ('lesson', 'ground') and new.instructor_id is not null) then return new; end if;
  select settings->'fillSlots' into st from schools where id = new.school_id;
  mode := coalesce(st->>'mode', 'ask'); hrs := coalesce(nullif(st->>'notice', '')::numeric, 2);
  if mode = 'off' or new.starts < now() + make_interval(mins => (hrs * 60)::int) then return new; end if;
  if mode = 'auto' then
    if not exists (select 1 from open_slots o where o.from_booking = new.id) then
      perform public.slot_post(new.school_id, new.starts, new.ends, new.aircraft_id, new.instructor_id, new.kind, '', new.student_id, new.id);
    end if;
  else
    -- straight into the bell, even when the instructor cancelled it themselves: the notice is the one-tap offer
    insert into notifications (school_id, user_id, kind, title, body, ref) values (new.school_id, new.instructor_id, 'gap', 'A gap opened in your day',
      'A ' || new.kind || ' was cancelled. Offer the time to students who want more flying?', jsonb_build_object('gap', new.id, 'starts', new.starts, 'ends', new.ends));
  end if;
  return new;
end $$;
drop trigger if exists bookings_open_slot on public.bookings;
create trigger bookings_open_slot after update on public.bookings for each row execute function public.bookings_open_slot();
-- the fill-slots rules are a scheduling setting
create or replace function public.setting_group(k text) returns text
language sql immutable as $$
  select case
    when k in ('durations', 'cancelHours', 'dutyBuffer', 'dutyWarn', 'fillSlots') then 'schedule'
    when k in ('msgTemplates', 'msgGroups') then 'messages'
    when k in ('mxMode', 'mxChecklists') then 'maintenance'
    when k in ('clubRules', 'clubPdf', 'renterRules', 'renterReqs') then 'renters'
    when k in ('pub', 'prospect', 'firstFlight', 'pubDesign') then 'prospects'
    when k in ('mins', 'rules') then 'safety'
    when k in ('signupForm', 'hobbsCheck', 'docItems') then 'office'
    when k in ('part', 'reqs141') then 'training'
    else null end;
$$;

-- open flights: an instructor can say no to one (it leaves their list but stays viewable while it's open);
-- when every instructor has declined, the office and owner are told
create table if not exists public.flight_declines (
  request_id uuid not null references public.flight_requests(id) on delete cascade,
  user_id    uuid not null references auth.users(id) on delete cascade default auth.uid(),
  school_id  uuid not null references public.schools(id) on delete cascade,
  reason     text not null default '' check (char_length(reason) <= 120),
  at         timestamptz not null default now(),
  primary key (request_id, user_id)
);
alter table public.flight_declines enable row level security;
drop policy if exists fd_select on public.flight_declines;
drop policy if exists fd_insert on public.flight_declines;
drop policy if exists fd_delete on public.flight_declines;
create policy fd_select on public.flight_declines for select to authenticated using (public.is_staff(school_id));
create policy fd_insert on public.flight_declines for insert to authenticated with check (user_id = auth.uid() and public.is_member(school_id)
  and exists (select 1 from flight_requests f where f.id = request_id and f.school_id = flight_declines.school_id and f.status = 'open')
  and coalesce((select (settings->'openFlights'->>'decline')::boolean from schools where id = school_id), true));
create policy fd_delete on public.flight_declines for delete to authenticated using (user_id = auth.uid());
grant select, insert, delete on public.flight_declines to authenticated;
revoke all on public.flight_declines from anon;
create or replace function public.flight_declined_all() returns trigger
language plpgsql security definer set search_path = public as $$
declare f flight_requests; n_ins int; n_dec int;
begin
  select * into f from flight_requests where id = new.request_id;
  if f.status <> 'open' or not coalesce((select (settings->'openFlights'->>'tellOffice')::boolean from schools where id = f.school_id), true) then return new; end if;
  select count(*) into n_ins from members m where m.school_id = f.school_id and m.active and (m.role = 'instructor' or 'instructor' = any(coalesce(m.also, '{}')));
  select count(*) into n_dec from flight_declines d join members m on m.user_id = d.user_id and m.school_id = f.school_id where d.request_id = f.id and m.active and (m.role = 'instructor' or 'instructor' = any(coalesce(m.also, '{}')));
  if n_ins > 0 and n_dec >= n_ins then
    insert into notifications (school_id, user_id, kind, title, body, ref)
      select f.school_id, m.user_id, 'request', 'No instructor can take a flight', f.who || ' · ' || to_char(f.day, 'Mon DD') || case when f.start_time <> '' then ' ' || f.start_time else '' end || '. Every instructor declined.', jsonb_build_object('flight', f.id)
      from members m where m.school_id = f.school_id and m.active and (m.role in ('admin', 'office') or 'office' = any(coalesce(m.also, '{}')));
  end if;
  return new;
end $$;
drop trigger if exists flight_declined_all on public.flight_declines;
create trigger flight_declined_all after insert on public.flight_declines for each row execute function public.flight_declined_all();

-- calendar sync: a private link per person that calendar apps subscribe to (served by the `calendar` edge function)
create table if not exists public.calendar_feeds (
  token      text primary key default substr(md5(random()::text || clock_timestamp()::text) || md5(random()::text || clock_timestamp()::text), 1, 36),
  user_id    uuid not null references auth.users(id) on delete cascade,
  school_id  uuid not null references public.schools(id) on delete cascade,
  scope      text not null default 'mine' check (scope in ('mine', 'school')),
  created_at timestamptz not null default now(),
  unique (user_id, school_id, scope)
);
alter table public.calendar_feeds enable row level security;
drop policy if exists cf_select on public.calendar_feeds;
create policy cf_select on public.calendar_feeds for select to authenticated using (user_id = auth.uid());
grant select on public.calendar_feeds to authenticated;
revoke all on public.calendar_feeds from anon;
-- get (or make a new) link; the whole-school calendar is for the office and owners when the school allows it
create or replace function public.my_calendar_feed(p_school uuid, p_scope text, p_new boolean) returns text
language plpgsql security definer set search_path = public as $$
declare tk text; st jsonb;
begin
  select settings into st from schools where id = p_school;
  if coalesce((st->'calendar'->>'on')::boolean, true) = false then raise exception 'The school has turned calendar sync off.'; end if;
  if not (public.is_member(p_school) or exists (select 1 from student_accounts where user_id = auth.uid() and school_id = p_school) or exists (select 1 from renter_accounts where user_id = auth.uid() and school_id = p_school)) then raise exception 'Not allowed'; end if;
  if p_scope = 'school' and not ((public.is_office(p_school) or public.is_admin(p_school)) and coalesce((st->'calendar'->>'school')::boolean, true)) then raise exception 'Not allowed'; end if;
  if coalesce(p_new, false) then delete from calendar_feeds where user_id = auth.uid() and school_id = p_school and scope = coalesce(p_scope, 'mine'); end if;
  select token into tk from calendar_feeds where user_id = auth.uid() and school_id = p_school and scope = coalesce(p_scope, 'mine');
  if tk is null then insert into calendar_feeds (user_id, school_id, scope) values (auth.uid(), p_school, coalesce(p_scope, 'mine')) returning token into tk; end if;
  return tk;
end $$;
revoke all on function public.my_calendar_feed(uuid, text, boolean) from public, anon;
grant execute on function public.my_calendar_feed(uuid, text, boolean) to authenticated;

-- 2.6: groups for the new settings (calendar, targets and the weekly summary stay owner-only)
create or replace function public.setting_group(k text) returns text
language sql immutable as $$
  select case
    when k in ('durations', 'cancelHours', 'dutyBuffer', 'dutyWarn', 'fillSlots', 'openFlights', 'rebook') then 'schedule'
    when k in ('msgTemplates', 'msgGroups') then 'messages'
    when k in ('mxTimes') then 'mxtimes'
    when k in ('fuel', 'mxLabor', 'payMethods', 'qb', 'priceList') then 'money'
    when k in ('mxMode', 'mxChecklists', 'mxQr', 'parts', 'workOrders') then 'maintenance'
    when k in ('clubRules', 'clubPdf', 'renterRules', 'renterReqs', 'renterTools') then 'renters'
    when k in ('pub', 'prospect', 'firstFlight', 'pubDesign', 'discovery', 'gift') then 'prospects'
    when k in ('mins', 'rules', 'safetySys') then 'safety'
    when k in ('signupForm', 'hobbsCheck', 'docItems', 'reminders', 'licenseScan') then 'office'
    when k in ('part', 'reqs141', 'instrTools', 'readiness', 'stageChecks') then 'training'
    else null end;
$$;

-- =====================================================================================
-- Part 34 (2.6): ease of use. Reminders the school can tune, parts on hand with low-stock alerts, a weekly summary for
-- the owner, discovery-flight times a prospect can pick on the public page (the office confirms), gift certificates.
-- =====================================================================================

-- reminders: settings.reminders = { on, hours, students, renters, instructors }. Default: on, 24 hours, everyone.
create or replace function public.queue_flight_reminders() returns integer
language plpgsql security definer set search_path = public as $$
declare b record; n integer := 0; t text; r jsonb; h integer;
begin
  for b in select bk.*, s.settings->'reminders' as rset from bookings bk join schools s on s.id = bk.school_id
    where bk.status = 'booked' and bk.reminded_at is null and bk.kind <> 'maintenance'
      and coalesce((s.settings->'reminders'->>'on')::boolean, true)
      and bk.starts between now() + make_interval(hours => greatest(0, coalesce((s.settings->'reminders'->>'hours')::int, 24) - 4))
                        and now() + make_interval(hours => coalesce((s.settings->'reminders'->>'hours')::int, 24) + 4) loop
    r := coalesce(b.rset, '{}'::jsonb); h := coalesce((r->>'hours')::int, 24);
    t := 'Reminder: ' || case b.kind when 'ground' then 'ground lesson' when 'checkride' then 'checkride' when 'rental' then 'rental' else 'flight' end
      || case when h >= 20 and h <= 30 then ' tomorrow' else ' in about ' || h || ' hours' end;
    if coalesce((r->>'students')::boolean, true) then
      perform public.notify(b.school_id, (select user_id from student_accounts where student_id = b.student_id), 'reminder', t, coalesce(b.lesson_title, ''), jsonb_build_object('booking', b.id, 'starts', b.starts)); end if;
    if coalesce((r->>'renters')::boolean, true) then
      perform public.notify(b.school_id, (select user_id from renter_accounts where person_id = b.person_id), 'reminder', t, '', jsonb_build_object('booking', b.id, 'starts', b.starts)); end if;
    if coalesce((r->>'instructors')::boolean, true) then
      perform public.notify(b.school_id, b.instructor_id, 'reminder', t, coalesce(nullif(b.who, ''), (select name from students where id = b.student_id), ''), jsonb_build_object('booking', b.id, 'starts', b.starts)); end if;
    update bookings set reminded_at = now() where id = b.id; n := n + 1;
  end loop;
  perform public.queue_weekly_summaries();
  return n;
end $$;
revoke all on function public.queue_flight_reminders() from public, anon, authenticated;

-- the owner's weekly summary: settings.weekly = { on, day (0 = Sunday), to: owner | chief }. Sent once a week, on that day.
alter table public.schools add column if not exists weekly_sent date;
create or replace function public.queue_weekly_summaries() returns integer
language plpgsql security definer set search_path = public as $$
declare s record; n integer := 0; body text; fl integer; hrs numeric; cn integer; nw integer; sq integer; u uuid;
begin
  for s in select * from schools where coalesce((settings->'weekly'->>'on')::boolean, false)
      and extract(dow from now())::int = coalesce((settings->'weekly'->>'day')::int, 1)
      and (weekly_sent is null or weekly_sent < current_date) loop
    select count(*), coalesce(sum(case when hobbs_in is not null and hobbs_out is not null then hobbs_in - hobbs_out else extract(epoch from ends - starts) / 3600 end), 0)
      into fl, hrs from bookings where school_id = s.id and status = 'done' and kind not in ('ground', 'maintenance') and starts >= now() - interval '7 days';
    select count(*) into cn from bookings where school_id = s.id and status = 'cancelled' and starts >= now() - interval '7 days' and starts < now();
    select count(*) into nw from students where school_id = s.id and created_at >= now() - interval '7 days';
    select count(*) into sq from squawks where school_id = s.id and status <> 'fixed';
    body := fl || ' flights, ' || round(hrs, 1) || ' hours flown, ' || cn || ' cancelled, ' || nw || ' new students, ' || sq || ' open squawks.';
    for u in select m.user_id from members m where m.school_id = s.id and m.active
        and (m.role = 'admin' or (coalesce(s.settings->'weekly'->>'to', 'owner') = 'chief' and m.can_edit_syllabus)) loop
      perform public.notify(s.id, u, 'weekly', 'Your week at ' || s.name, body, jsonb_build_object('page', 'stats'));
      n := n + 1;
    end loop;
    update schools set weekly_sent = current_date where id = s.id;
  end loop;
  return n;
end $$;
revoke all on function public.queue_weekly_summaries() from public, anon, authenticated;

-- parts on hand: maintenance keeps counts; when one drops below its minimum, maintenance (and the owner, if set) hear about it.
-- settings.parts = { on, alert: maint | maint_owner | off }
create table if not exists public.parts (
  id         uuid primary key default gen_random_uuid(),
  school_id  uuid not null references public.schools(id) on delete cascade,
  name       text not null check (char_length(name) between 1 and 80),
  part_no    text not null default '' check (char_length(part_no) <= 40),
  qty        integer not null default 0 check (qty between 0 and 100000),
  min_qty    integer not null default 0 check (min_qty between 0 and 100000),
  place      text not null default '' check (char_length(place) <= 60),
  fits       text not null default '' check (char_length(fits) <= 80),
  updated_by uuid default auth.uid(),
  updated_at timestamptz not null default now()
);
create index if not exists parts_school on public.parts(school_id);
grant select, insert, update, delete on public.parts to authenticated;
alter table public.parts enable row level security;
drop policy if exists parts_select on public.parts;
drop policy if exists parts_write on public.parts;
create policy parts_select on public.parts for select to authenticated using (public.is_maint(school_id) or public.is_admin(school_id) or public.is_office(school_id));
create policy parts_write on public.parts for all to authenticated using (public.is_maint(school_id) or public.is_admin(school_id))
  with check (public.is_maint(school_id) or public.is_admin(school_id));
create or replace function public.parts_low() returns trigger
language plpgsql security definer set search_path = public as $$
declare a text; u uuid;
begin
  new.updated_at := now(); new.updated_by := auth.uid();
  if new.qty < new.min_qty and (tg_op = 'INSERT' or old.qty >= old.min_qty or old.qty <> new.qty) then
    select coalesce(settings->'parts'->>'alert', 'maint') into a from schools where id = new.school_id;
    if a <> 'off' then
      for u in select m.user_id from members m where m.school_id = new.school_id and m.active
          and (m.role = 'maintenance' or 'maintenance' = any(m.also) or (a = 'maint_owner' and m.role = 'admin')) loop
        perform public.notify(new.school_id, u, 'parts', 'Low on ' || new.name, new.qty || ' on hand, minimum ' || new.min_qty || '.', jsonb_build_object('part', new.id));
      end loop;
    end if;
  end if;
  return new;
end $$;
drop trigger if exists parts_low on public.parts;
create trigger parts_low before insert or update on public.parts for each row execute function public.parts_low();

-- discovery times a prospect can pick: settings.discovery = { on, days, hours: [9, 11, 13, 15], len } (hours of the day the
-- school offers). A time shows when fewer airplanes are booked then than the school has. The office still confirms.
create or replace function public.public_discovery_times(p_slug text, p_tz text default 'UTC') returns jsonb
language plpgsql stable security definer set search_path = public as $$
declare s record; d jsonb; days integer; len numeric; hrs jsonb; out jsonb := '[]'::jsonb; dd date; h jsonb; st timestamptz; nac integer; busy integer; tz text;
begin
  select * into s from schools where coalesce((settings->'pub'->>'on')::boolean, false) and settings->'pub'->>'slug' = lower(p_slug) and char_length(p_slug) >= 3;
  if s.id is null then return out; end if;
  d := coalesce(s.settings->'discovery', '{}'::jsonb);
  tz := coalesce(nullif(s.settings->>'tz', ''), p_tz, 'UTC'); if not exists (select 1 from pg_timezone_names where name = tz) then tz := 'UTC'; end if;
  if not coalesce((d->>'on')::boolean, false) then return out; end if;
  days := least(30, greatest(1, coalesce((d->>'days')::int, 14))); len := least(4, greatest(0.5, coalesce((d->>'len')::numeric, 1)));
  hrs := case when jsonb_typeof(d->'hours') = 'array' then d->'hours' else '[9, 11, 13, 15]'::jsonb end;
  select count(*) into nac from aircraft where school_id = s.id and not coalesce(archived, false);
  if nac = 0 then return out; end if;
  for dd in select generate_series((now() at time zone tz)::date + 1, (now() at time zone tz)::date + days, interval '1 day')::date loop
    for h in select * from jsonb_array_elements(hrs) loop
      if jsonb_typeof(h) <> 'number' or (h::text)::numeric < 0 or (h::text)::numeric > 23 then continue; end if;
      st := (dd::timestamp + make_interval(hours => (h::text)::int)) at time zone tz;
      select count(distinct aircraft_id) into busy from bookings where school_id = s.id and status = 'booked' and aircraft_id is not null
        and starts < st + make_interval(mins => (len * 60)::int) and ends > st;
      if busy < nac then out := out || jsonb_build_array(jsonb_build_object('day', dd, 'h', (h::text)::int)); end if;
    end loop;
  end loop;
  return out;
end $$;
revoke all on function public.public_discovery_times(text, text) from public;
grant execute on function public.public_discovery_times(text, text) to anon, authenticated;

-- the public page also carries the gift-certificate link (paid on the school's own payment page) and whether times can be picked
create or replace function public.public_school_page(p_slug text) returns jsonb
language sql stable security definer set search_path = public as $$
  select jsonb_build_object('name', s.name, 'logo', s.logo, 'phone', s.settings->>'officePhone', 'home', s.home_airport,
    'intro', coalesce(s.settings->'pub'->>'intro', ''), 'programs', coalesce(s.settings->'pub'->'programs', '[]'::jsonb),
    'discovery', coalesce(s.settings->'pub'->'discovery', '{}'::jsonb),
    'prospect', coalesce(s.settings->'prospect', '{}'::jsonb) - 'fu',
    'firstFlight', coalesce(s.settings->'firstFlight', '{}'::jsonb) - 'cfi',
    'design', coalesce(s.settings->'pubDesign', '{}'::jsonb),
    'assets', coalesce((select jsonb_object_agg(pa.k, pa.data) from pub_assets pa where pa.school_id = s.id), '{}'::jsonb),
    'counts', jsonb_build_object('aircraft', (select count(*) from aircraft a where a.school_id = s.id and not coalesce(a.archived, false)),
                                 'instructors', (select count(*) from members m where m.school_id = s.id and m.active and (m.role = 'instructor' or 'instructor' = any(m.also)))),
    'pick', coalesce((s.settings->'discovery'->>'on')::boolean, false),
    'gift', case when coalesce((s.settings->'gift'->>'on')::boolean, false) and coalesce(s.settings->'gift'->>'url', '') ~ '^https://'
      then jsonb_build_object('url', s.settings->'gift'->>'url', 'text', left(coalesce(s.settings->'gift'->>'text', ''), 300), 'price', left(coalesce(s.settings->'gift'->>'price', ''), 30)) end,
    'theme', case when jsonb_typeof(s.settings->'theme') = 'object' then jsonb_build_object('preset', s.settings->'theme'->>'preset', 'accent', s.settings->'theme'->>'accent') end)
  from schools s where coalesce((s.settings->'pub'->>'on')::boolean, false) and s.settings->'pub'->>'slug' = lower(p_slug) and char_length(p_slug) >= 3;
$$;
revoke all on function public.public_school_page(text) from public;
grant execute on function public.public_school_page(text) to anon, authenticated;

-- =====================================================================================
-- Part 35 (3.1): instructor hours students can book, office managing instructors' availability
-- =====================================================================================
-- the office (and admins) can set any instructor's availability; instructors still set their own
drop policy if exists av_write on public.availability;
drop policy if exists av_update on public.availability;
create policy av_write on public.availability for insert to authenticated with check ((user_id = auth.uid() and public.is_member(school_id)) or public.is_office(school_id) or public.is_admin(school_id));
create policy av_update on public.availability for update to authenticated using (user_id = auth.uid() or public.is_office(school_id) or public.is_admin(school_id)) with check ((user_id = auth.uid() and public.is_member(school_id)) or public.is_office(school_id) or public.is_admin(school_id));
-- per student, set by the instructor or the office: may this student book the instructor's open hours? off by default
alter table public.students add column if not exists self_book boolean not null default false;
-- the open hours a student may book: inside their instructor's weekly hours, not already booked, at least 2 hours from now
create or replace function public.my_open_hours(p_tz text default 'UTC', p_days int default 14) returns table (instructor text, starts timestamptz, ends timestamptz)
language plpgsql stable security definer set search_path = public as $$
declare s students; ins uuid; nm text; av jsonb; d date; wd text; r jsonb; ws timestamptz; we timestamptz; cur timestamptz; bk record; tz text;
begin
  tz := case when p_tz is not null and exists (select 1 from pg_timezone_names where name = p_tz) then p_tz else 'UTC' end;
  select * into s from students st where st.id = public.my_student();
  if s.id is null or not coalesce(s.self_book, false) or s.created_by is null then return; end if;
  ins := s.created_by;
  select data into av from availability where user_id = ins and school_id = s.school_id;
  if av is null or jsonb_typeof(av->'hours') <> 'object' then return; end if;
  select display_name into nm from members where school_id = s.school_id and user_id = ins limit 1;
  for i in 0..least(greatest(coalesce(p_days, 14), 1), 28) loop
    d := (now() at time zone tz)::date + i; wd := to_char(d, 'Dy');
    for r in select value from jsonb_array_elements(case when jsonb_typeof(av->'hours'->wd) = 'array' then av->'hours'->wd else '[]'::jsonb end) loop
      begin ws := (d + (r->>0)::time) at time zone tz; we := (d + (r->>1)::time) at time zone tz; exception when others then continue; end;
      if we <= ws then continue; end if;
      cur := greatest(ws, now() + interval '2 hours');
      for bk in select b.starts, b.ends from bookings b where b.school_id = s.school_id and b.instructor_id = ins and b.status = 'booked' and b.starts < we and b.ends > cur order by b.starts loop
        if bk.starts - cur >= interval '1 hour' then instructor := nm; starts := cur; ends := bk.starts; return next; end if;
        cur := greatest(cur, bk.ends);
      end loop;
      if we - cur >= interval '1 hour' then instructor := nm; starts := cur; ends := we; return next; end if;
    end loop;
  end loop;
end $$;
revoke all on function public.my_open_hours(text, int) from public, anon;
grant execute on function public.my_open_hours(text, int) to authenticated;
-- a student books one of those open hours as a lesson with their instructor (the airplane is added by the school)
create or replace function public.book_open_hour(p_starts timestamptz, p_ends timestamptz, p_tz text default 'UTC') returns uuid
language plpgsql security definer set search_path = public as $$
declare s students; ok boolean; nid uuid;
begin
  select * into s from students st where st.id = public.my_student();
  if s.id is null or not coalesce(s.self_book, false) then raise exception 'Not allowed'; end if;
  if p_ends <= p_starts or p_ends - p_starts > interval '4 hours' then raise exception 'Pick a time between 1 and 4 hours'; end if;
  select exists (select 1 from public.my_open_hours(p_tz, 28) h where h.starts <= p_starts and h.ends >= p_ends) into ok;
  if not ok then raise exception 'That time is no longer open'; end if;
  insert into bookings (school_id, kind, instructor_id, student_id, who, starts, ends, status, notes)
    values (s.school_id, 'lesson', s.created_by, s.id, left(s.name, 60), p_starts, p_ends, 'booked', 'Booked by the student')
    returning bookings.id into nid;
  return nid;
end $$;
revoke all on function public.book_open_hour(timestamptz, timestamptz, text) from public, anon;
grant execute on function public.book_open_hour(timestamptz, timestamptz, text) to authenticated;

-- =====================================================================================
-- Part 36 (3.2): buying parts. Maintenance (or the owner) asks for a part with a link to it; whoever the school says buys
-- parts (settings.parts.buyer, default the owner) opens the link, buys it, and records how many, the total cost and a receipt
-- (a photo, or a link to a digital receipt). Marking it received adds it to the parts on hand.
-- settings.parts = { on, alert, buyer: ['admin' | 'office' | 'maintenance'], receipt: 'required' | 'optional' }
-- =====================================================================================
create table if not exists public.part_orders (
  id           uuid primary key default gen_random_uuid(),
  school_id    uuid not null references public.schools(id) on delete cascade,
  part_id      uuid references public.parts(id) on delete set null,
  aircraft_id  uuid references public.aircraft(id) on delete set null,
  squawk_id    uuid references public.squawks(id) on delete set null,
  name         text not null check (char_length(name) between 1 and 80),
  part_no      text not null default '' check (char_length(part_no) <= 40),
  link         text not null default '' check (char_length(link) <= 500 and (link = '' or link ~* '^https?://')),
  qty_needed   integer not null default 1 check (qty_needed between 1 and 10000),
  note         text not null default '' check (char_length(note) <= 300),
  status       text not null default 'requested' check (status in ('requested', 'bought', 'received', 'cancelled')),
  requested_by uuid default auth.uid(),
  requested_at timestamptz not null default now(),
  qty_bought   integer check (qty_bought between 1 and 10000),
  total_cost   numeric(10,2) check (total_cost >= 0 and total_cost < 1000000),
  vendor       text not null default '' check (char_length(vendor) <= 80),
  receipt_link text not null default '' check (char_length(receipt_link) <= 500 and (receipt_link = '' or receipt_link ~* '^https?://')),
  bought_by    uuid,
  bought_at    timestamptz,
  received_by  uuid,
  received_at  timestamptz,
  updated_at   timestamptz not null default now()
);
create index if not exists part_orders_school on public.part_orders(school_id, status);
grant select, insert, update, delete on public.part_orders to authenticated;
revoke all on public.part_orders from anon;
alter table public.part_orders enable row level security;
drop policy if exists po_select on public.part_orders;
drop policy if exists po_insert on public.part_orders;
drop policy if exists po_update on public.part_orders;
drop policy if exists po_delete on public.part_orders;
create policy po_select on public.part_orders for select to authenticated using (public.is_maint(school_id) or public.is_admin(school_id) or public.is_office(school_id));
create policy po_insert on public.part_orders for insert to authenticated with check ((public.is_maint(school_id) or public.is_admin(school_id) or public.is_office(school_id)) and requested_by = auth.uid() and status = 'requested');
create policy po_update on public.part_orders for update to authenticated using (public.is_maint(school_id) or public.is_admin(school_id) or public.is_office(school_id))
  with check (public.is_maint(school_id) or public.is_admin(school_id) or public.is_office(school_id));
create policy po_delete on public.part_orders for delete to authenticated using (public.is_admin(school_id) or (requested_by = auth.uid() and status = 'requested'));

-- who did what is stamped here, the buyers hear about a new request, the requester hears when it's bought,
-- and received parts go onto the shelf
create or replace function public.part_orders_flow() returns trigger
language plpgsql security definer set search_path = public as $$
declare b jsonb; u uuid;
begin
  new.updated_at := now();
  if tg_op = 'INSERT' then
    new.requested_by := auth.uid(); new.requested_at := now(); new.status := 'requested';
    new.bought_by := null; new.bought_at := null; new.received_by := null; new.received_at := null;
    select coalesce(settings->'parts'->'buyer', '["admin"]'::jsonb) into b from schools where id = new.school_id;
    if jsonb_typeof(b) = 'string' then b := to_jsonb(string_to_array(b #>> '{}', ',')); end if;
    for u in select m.user_id from members m where m.school_id = new.school_id and m.active
        and ((b ? 'admin' and m.role = 'admin') or (b ? 'office' and (m.role = 'office' or 'office' = any(m.also)))
          or (b ? 'maintenance' and (m.role = 'maintenance' or 'maintenance' = any(m.also)))) loop
      perform public.notify(new.school_id, u, 'parts', 'Part to buy: ' || new.name, new.qty_needed || ' needed' || case when new.link <> '' then ' · link included' else '' end || '.', jsonb_build_object('part_order', new.id));
    end loop;
    return new;
  end if;
  if new.status = 'bought' and old.status = 'requested' then
    if new.qty_bought is null or new.total_cost is null then raise exception 'Enter how many were bought and the total cost'; end if;
    new.bought_by := auth.uid(); new.bought_at := now();
    perform public.notify(new.school_id, new.requested_by, 'parts', 'Bought: ' || new.name, new.qty_bought || ' bought' || case when new.vendor <> '' then ' from ' || new.vendor else '' end || '.', jsonb_build_object('part_order', new.id));
  elsif new.status = 'received' and old.status <> 'received' then
    new.received_by := auth.uid(); new.received_at := now();
    if new.part_id is not null then
      update parts set qty = least(100000, qty + coalesce(new.qty_bought, new.qty_needed)) where id = new.part_id and school_id = new.school_id;
    end if;
  elsif old.status in ('received', 'cancelled') and new.status <> old.status then
    raise exception 'This order is closed';
  end if;
  new.requested_by := old.requested_by; new.requested_at := old.requested_at;
  if new.status = old.status then new.bought_by := old.bought_by; new.bought_at := old.bought_at; new.received_by := old.received_by; new.received_at := old.received_at; end if;
  return new;
end $$;
drop trigger if exists part_orders_flow on public.part_orders;
create trigger part_orders_flow before insert or update on public.part_orders for each row execute function public.part_orders_flow();

-- receipts are photos like any other
alter table public.photos drop constraint if exists photos_kind_check;
alter table public.photos add constraint photos_kind_check check (kind in ('hobbs', 'mxlog', 'squawk', 'checklist', 'inop', 'renter', 'receipt', 'other'));

-- =====================================================================================
-- Part 37 (3.2): deleting an archived syllabus. Allowed only once it's archived and no student's training plan uses it
-- (a plan is a student's record, so a syllabus in use can't be deleted). Syllabus editors and the owner may delete the
-- school's once it's archived; anyone may delete their own personal copy that no student is on.
-- =====================================================================================
create or replace function public.syllabus_in_use(p_id uuid) returns integer
language sql stable security definer set search_path = public as $$
  select count(*)::integer from student_plans where syllabus_id = p_id;
$$;
revoke all on function public.syllabus_in_use(uuid) from public, anon;
grant execute on function public.syllabus_in_use(uuid) to authenticated;
drop policy if exists syllabi_delete on public.syllabi;
create policy syllabi_delete on public.syllabi for delete to authenticated using (
  public.syllabus_in_use(id) = 0
  and (owner = auth.uid() or (archived and ((owner is null and public.can_edit_syllabus(school_id)) or public.is_admin(school_id)))));

-- =====================================================================================
-- Part 38 (3.2): the money the Finances page will use. Built now so the school collects it from today; the Finances page
-- itself is still "coming soon". Owners see and change everything here; office staff with billing access can log
-- expenses; each instructor can see their own pay rate.
-- =====================================================================================
-- every cost the school pays. Parts bought through the app are added here by themselves (one row per purchase).
create table if not exists public.expenses (
  id            uuid primary key default gen_random_uuid(),
  school_id     uuid not null references public.schools(id) on delete cascade,
  day           date not null default current_date,
  category      text not null check (category in ('fuel', 'oil', 'maintenance', 'parts', 'insurance', 'loan_lease', 'hangar', 'instructor_pay', 'facility', 'marketing', 'software', 'fees', 'other')),
  aircraft_id   uuid references public.aircraft(id) on delete set null,
  amount        numeric(10,2) not null check (amount >= 0 and amount < 10000000),
  vendor        text not null default '' check (char_length(vendor) <= 80),
  note          text not null default '' check (char_length(note) <= 300),
  receipt_link  text not null default '' check (char_length(receipt_link) <= 500 and (receipt_link = '' or receipt_link ~* '^https?://')),
  part_order_id uuid unique references public.part_orders(id) on delete set null,
  created_by    uuid default auth.uid(),
  created_at    timestamptz not null default now()
);
create index if not exists expenses_school_day on public.expenses(school_id, day);
grant select, insert, update, delete on public.expenses to authenticated;
revoke all on public.expenses from anon;
alter table public.expenses enable row level security;
drop policy if exists ex_select on public.expenses;
drop policy if exists ex_write on public.expenses;
create policy ex_select on public.expenses for select to authenticated using (public.is_admin(school_id) or public.is_billing(school_id));
create policy ex_write on public.expenses for all to authenticated using (public.is_admin(school_id) or public.is_billing(school_id))
  with check ((public.is_admin(school_id) or public.is_billing(school_id)) and (part_order_id is null or exists (select 1 from part_orders o where o.id = part_order_id and o.school_id = expenses.school_id)));

-- what each airplane costs to own and run, for cost per hour
create table if not exists public.aircraft_costs (
  aircraft_id       uuid primary key references public.aircraft(id) on delete cascade,
  school_id         uuid not null references public.schools(id) on delete cascade,
  fuel_per_hour     numeric(8,2) not null default 0 check (fuel_per_hour >= 0),
  oil_per_hour      numeric(8,2) not null default 0 check (oil_per_hour >= 0),
  reserve_per_hour  numeric(8,2) not null default 0 check (reserve_per_hour >= 0),
  insurance_month   numeric(10,2) not null default 0 check (insurance_month >= 0),
  loan_lease_month  numeric(10,2) not null default 0 check (loan_lease_month >= 0),
  hangar_month      numeric(10,2) not null default 0 check (hangar_month >= 0),
  other_month       numeric(10,2) not null default 0 check (other_month >= 0),
  updated_by        uuid default auth.uid(),
  updated_at        timestamptz not null default now()
);
grant select, insert, update, delete on public.aircraft_costs to authenticated;
revoke all on public.aircraft_costs from anon;
alter table public.aircraft_costs enable row level security;
drop policy if exists ac_cost_all on public.aircraft_costs;
create policy ac_cost_all on public.aircraft_costs for all to authenticated using (public.is_admin(school_id))
  with check (public.is_admin(school_id) and exists (select 1 from aircraft a where a.id = aircraft_id and a.school_id = aircraft_costs.school_id));

-- what each instructor is paid
create table if not exists public.instructor_pay (
  school_id    uuid not null references public.schools(id) on delete cascade,
  user_id      uuid not null,
  pay_type     text not null default 'hourly' check (pay_type in ('hourly', 'salary', 'none')),
  flight_rate  numeric(8,2) not null default 0 check (flight_rate >= 0),
  ground_rate  numeric(8,2) not null default 0 check (ground_rate >= 0),
  salary_month numeric(10,2) not null default 0 check (salary_month >= 0),
  updated_by   uuid default auth.uid(),
  updated_at   timestamptz not null default now(),
  primary key (school_id, user_id)
);
grant select, insert, update, delete on public.instructor_pay to authenticated;
revoke all on public.instructor_pay from anon;
alter table public.instructor_pay enable row level security;
drop policy if exists ip_select on public.instructor_pay;
drop policy if exists ip_write on public.instructor_pay;
create policy ip_select on public.instructor_pay for select to authenticated using (public.is_admin(school_id) or user_id = auth.uid());
create policy ip_write on public.instructor_pay for all to authenticated using (public.is_admin(school_id))
  with check (public.is_admin(school_id) and exists (select 1 from members m where m.school_id = instructor_pay.school_id and m.user_id = instructor_pay.user_id));

-- a monthly budget per expense category
create table if not exists public.budgets (
  school_id  uuid not null references public.schools(id) on delete cascade,
  category   text not null check (category in ('fuel', 'oil', 'maintenance', 'parts', 'insurance', 'loan_lease', 'hangar', 'instructor_pay', 'facility', 'marketing', 'software', 'fees', 'other')),
  monthly    numeric(10,2) not null default 0 check (monthly >= 0),
  updated_at timestamptz not null default now(),
  primary key (school_id, category)
);
grant select, insert, update, delete on public.budgets to authenticated;
revoke all on public.budgets from anon;
alter table public.budgets enable row level security;
drop policy if exists bu_all on public.budgets;
create policy bu_all on public.budgets for all to authenticated using (public.is_admin(school_id)) with check (public.is_admin(school_id));

-- a part marked bought becomes an expense (and follows any later change to what was paid)
create or replace function public.part_orders_expense() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if new.status in ('bought', 'received') and new.total_cost is not null then
    insert into expenses (school_id, day, category, aircraft_id, amount, vendor, note, receipt_link, part_order_id, created_by, source)
    values (new.school_id, coalesce(new.bought_at, now())::date, 'parts', new.aircraft_id, new.total_cost, new.vendor,
            left(new.qty_bought || ' × ' || new.name || case when new.part_no <> '' then ' (' || new.part_no || ')' else '' end, 300), new.receipt_link, new.id, new.bought_by, 'parts')
    on conflict (part_order_id) do update set amount = excluded.amount, vendor = excluded.vendor, note = excluded.note, receipt_link = excluded.receipt_link, aircraft_id = excluded.aircraft_id;
  elsif new.status = 'cancelled' then
    delete from expenses where part_order_id = new.id;
  end if;
  return null;
end $$;
drop trigger if exists part_orders_expense on public.part_orders;
create trigger part_orders_expense after insert or update on public.part_orders for each row execute function public.part_orders_expense();

-- =====================================================================================
-- Part 39 (3.2): getting every cost in. Fuel and oil are logged by whoever bought them (instructor, renter or solo
-- student) right after the flight, tied to the airplane and the booking, with how it was paid and a receipt.
-- Company cards are listed (tied to an airplane or a person) so a card statement can be matched later. Maintenance and
-- the office log shop bills. Fuel bought with someone's own money is tracked until it's reimbursed.
-- =====================================================================================
create table if not exists public.pay_cards (
  id          uuid primary key default gen_random_uuid(),
  school_id   uuid not null references public.schools(id) on delete cascade,
  name        text not null check (char_length(name) between 1 and 60),
  last4       text not null default '' check (last4 ~ '^[0-9]{0,4}$'),
  kind        text not null default 'company_card' check (kind in ('company_card', 'fuel_card', 'fbo_account')),
  aircraft_id uuid references public.aircraft(id) on delete set null,
  holder      uuid,
  active      boolean not null default true,
  created_at  timestamptz not null default now()
);
grant select, insert, update, delete on public.pay_cards to authenticated;
revoke all on public.pay_cards from anon;
alter table public.pay_cards enable row level security;
drop policy if exists pc_all on public.pay_cards;
create policy pc_all on public.pay_cards for all to authenticated using (public.is_admin(school_id) or public.is_billing(school_id))
  with check ((public.is_admin(school_id) or public.is_billing(school_id)) and (aircraft_id is null or exists (select 1 from aircraft a where a.id = aircraft_id and a.school_id = pay_cards.school_id)));

alter table public.expenses add column if not exists paid_with text not null default 'other' check (paid_with in ('company_card', 'fuel_card', 'fbo_account', 'own_money', 'cash', 'check', 'bank', 'other'));
alter table public.expenses add column if not exists card_id uuid references public.pay_cards(id) on delete set null;
alter table public.expenses add column if not exists paid_by uuid;
alter table public.expenses add column if not exists reimbursed_at timestamptz;
alter table public.expenses add column if not exists booking_id uuid references public.bookings(id) on delete set null;
alter table public.expenses add column if not exists qty numeric(8,2) check (qty is null or (qty >= 0 and qty <= 5000));
create index if not exists expenses_booking on public.expenses(booking_id);
alter table public.expenses drop constraint if exists expenses_category_check;
alter table public.expenses add constraint expenses_category_check check (category in ('fuel', 'oil', 'maintenance', 'parts', 'insurance', 'loan_lease', 'hangar', 'instructor_pay', 'facility', 'marketing', 'software', 'fees', 'other'));
alter table public.budgets drop constraint if exists budgets_category_check;
alter table public.budgets add constraint budgets_category_check check (category in ('fuel', 'oil', 'maintenance', 'parts', 'insurance', 'loan_lease', 'hangar', 'instructor_pay', 'facility', 'marketing', 'software', 'fees', 'other'));
alter table public.expenses drop constraint if exists expenses_paid_with_check;
alter table public.expenses add constraint expenses_paid_with_check check (paid_with in ('company_card', 'fuel_card', 'fbo_account', 'school_tank', 'own_money', 'cash', 'check', 'bank', 'other'));
alter table public.expenses add column if not exists source text not null default 'office' check (source in ('office', 'pilot', 'parts', 'shop', 'statement'));
alter table public.expenses add column if not exists receipt_status text not null default 'none' check (receipt_status in ('none', 'photo', 'link', 'paper_awaiting', 'paper_received'));
alter table public.expenses add column if not exists receipt_checked_by uuid;
alter table public.expenses add column if not exists statement_ref text check (statement_ref is null or char_length(statement_ref) <= 200);
alter table public.expenses add column if not exists matched_id uuid;
create unique index if not exists expenses_statement_ref on public.expenses(school_id, statement_ref) where statement_ref is not null;

-- the cards a pilot may pick when logging fuel for this airplane (name and last 4 digits only)
create or replace function public.my_pay_cards(p_aircraft uuid) returns table (id uuid, name text, last4 text, kind text)
language sql stable security definer set search_path = public as $$
  select c.id, c.name, c.last4, c.kind from pay_cards c join aircraft a on a.id = p_aircraft and a.school_id = c.school_id
  where c.active and (c.aircraft_id is null or c.aircraft_id = p_aircraft) and (c.holder is null or c.holder = auth.uid() or public.is_staff(c.school_id))
    and (public.is_member(c.school_id) or c.school_id = public.renter_school()
      or exists (select 1 from student_accounts sa join students s on s.id = sa.student_id where sa.user_id = auth.uid() and s.school_id = c.school_id));
$$;
revoke all on function public.my_pay_cards(uuid) from public, anon;
grant execute on function public.my_pay_cards(uuid) to authenticated;

-- log fuel or oil bought for an airplane (for a booking, or straight on the airplane). settings.fuel decides which ways of
-- paying the school accepts (routes), what receipt it wants, and the price per gallon from the school's own tank.
drop function if exists public.log_fuel(uuid, uuid, text, numeric, numeric, text, uuid, text, text);
create or replace function public.log_fuel(p_booking uuid, p_aircraft uuid, p_kind text, p_qty numeric, p_amount numeric, p_paid text, p_card uuid, p_vendor text, p_receipt text, p_receipt_status text default 'none')
returns uuid language plpgsql security definer set search_path = public as $$
declare b bookings; ac uuid; sc uuid; ok boolean := false; nid uuid; nm text; u uuid; st jsonb; routes jsonb; amt numeric; who text;
begin
  if p_kind not in ('fuel', 'oil') then raise exception 'Pick fuel or oil'; end if;
  if p_qty is null or p_qty <= 0 or p_qty > 500 then raise exception 'Enter how many % you bought', case when p_kind = 'fuel' then 'gallons' else 'quarts' end; end if;
  if p_paid not in ('company_card', 'fuel_card', 'fbo_account', 'school_tank', 'own_money', 'cash', 'other') then raise exception 'Pick how it was paid'; end if;
  if coalesce(p_receipt, '') <> '' and p_receipt !~* '^https?://' then raise exception 'The receipt link should start with https://'; end if;
  if coalesce(p_receipt_status, 'none') not in ('none', 'photo', 'link', 'paper_awaiting') then raise exception 'Bad receipt'; end if;
  if p_booking is not null then
    select * into b from bookings where id = p_booking; if b.id is null or b.aircraft_id is null then raise exception 'That flight has no airplane'; end if;
    ac := b.aircraft_id; sc := b.school_id;
    ok := public.is_staff(sc) or b.instructor_id = auth.uid() or (b.person_id is not null and b.person_id = public.my_person())
      or (b.student_id is not null and exists (select 1 from student_accounts sa where sa.user_id = auth.uid() and sa.student_id = b.student_id));
  else
    ac := p_aircraft; select school_id into sc from aircraft where id = ac; if sc is null then raise exception 'Pick the airplane'; end if;
    ok := public.is_staff(sc) or exists (select 1 from public.renter_fleet() f where f.aircraft_id = ac);
  end if;
  if not ok then raise exception 'Not allowed'; end if;
  select coalesce(settings->'fuel', '{}'::jsonb) into st from schools where id = sc;
  routes := coalesce(st->'routes', '["plane_card","pilot_card","fbo_account","own_money"]'::jsonb);
  -- the way of paying must be one the school uses
  if not ((p_paid in ('company_card', 'fuel_card') and (routes ? 'plane_card' or routes ? 'pilot_card')) or (p_paid = 'fbo_account' and routes ? 'fbo_account')
      or (p_paid = 'school_tank' and routes ? 'school_tank') or (p_paid = 'own_money' and routes ? 'own_money') or p_paid in ('cash', 'other')) then
    raise exception 'The school doesn''t take that way of paying for fuel'; end if;
  if p_paid = 'school_tank' then amt := round(p_qty * coalesce(nullif(st->>(case when p_kind = 'fuel' then 'tankPrice' else 'oilPrice' end), '')::numeric, 0), 2);
  else if p_amount is null or p_amount < 0 or p_amount > 20000 then raise exception 'Enter what you paid'; end if; amt := round(p_amount, 2); end if;
  if p_card is not null and not exists (select 1 from pay_cards c where c.id = p_card and c.school_id = sc and c.active) then raise exception 'That card isn''t one of the school''s'; end if;
  insert into expenses (school_id, day, category, aircraft_id, amount, vendor, note, receipt_link, paid_with, card_id, paid_by, booking_id, qty, source, receipt_status, created_by)
  values (sc, current_date, p_kind, ac, amt, left(coalesce(p_vendor, ''), 80),
          p_qty || case when p_kind = 'fuel' then ' gal fuel' else ' qt oil' end, coalesce(p_receipt, ''),
          case when p_card is not null then coalesce((select kind from pay_cards where id = p_card), 'company_card') else p_paid end, p_card,
          case when p_paid = 'own_money' then auth.uid() end, p_booking, p_qty, 'pilot', coalesce(p_receipt_status, 'none'), auth.uid())
  returning id into nid;
  if p_paid = 'own_money' then
    select coalesce(m.display_name, p.name, 'A pilot') into nm from (select 1) x left join members m on m.school_id = sc and m.user_id = auth.uid() left join people p on p.id = public.my_person();
    who := coalesce(st->>'reimburse', 'admin');
    for u in select m.user_id from members m where m.school_id = sc and m.active and (m.role = 'admin' or (who = 'office' and (m.role = 'office' or 'office' = any(m.also)))) loop
      perform public.notify(sc, u, 'money', 'Reimburse ' || nm, '$' || amt || ' for ' || p_qty || case when p_kind = 'fuel' then ' gal of fuel' else ' qt of oil' end || '.', jsonb_build_object('expense', nid));
    end loop;
  end if;
  return nid;
end $$;
revoke all on function public.log_fuel(uuid, uuid, text, numeric, numeric, text, uuid, text, text, text) from public, anon;
grant execute on function public.log_fuel(uuid, uuid, text, numeric, numeric, text, uuid, text, text, text) to authenticated;

-- a shop bill (labor, an inspection, an outside shop) for an airplane, logged by maintenance, the office or the owner
create or replace function public.log_shop_bill(p_aircraft uuid, p_amount numeric, p_vendor text, p_note text, p_receipt text, p_day date)
returns uuid language plpgsql security definer set search_path = public as $$
declare sc uuid; nid uuid;
begin
  select school_id into sc from aircraft where id = p_aircraft; if sc is null then raise exception 'Pick the airplane'; end if;
  if not (public.is_maint(sc) or public.is_office(sc) or public.is_admin(sc)) then raise exception 'Not allowed'; end if;
  if p_amount is null or p_amount < 0 or p_amount > 500000 then raise exception 'Enter the amount'; end if;
  if coalesce(p_receipt, '') <> '' and p_receipt !~* '^https?://' then raise exception 'The receipt link should start with https://'; end if;
  insert into expenses (school_id, day, category, aircraft_id, amount, vendor, note, receipt_link, paid_with, source, receipt_status, created_by)
  values (sc, coalesce(p_day, current_date), 'maintenance', p_aircraft, round(p_amount, 2), left(coalesce(p_vendor, ''), 80), left(coalesce(p_note, ''), 300), coalesce(p_receipt, ''), 'other', 'shop', case when coalesce(p_receipt, '') <> '' then 'link' else 'none' end, auth.uid())
  returning id into nid;
  return nid;
end $$;
revoke all on function public.log_shop_bill(uuid, numeric, text, text, text, date) from public, anon;
grant execute on function public.log_shop_bill(uuid, numeric, text, text, text, date) to authenticated;

-- receipts: renters and students may add the photo of a receipt they logged
drop policy if exists ph_insert on public.photos;
create policy ph_insert on public.photos for insert to authenticated with check (by_user = auth.uid() and not hidden and (public.is_staff(school_id)
  or (kind in ('hobbs', 'renter', 'squawk', 'receipt') and school_id = public.renter_school())
  or (kind = 'receipt' and exists (select 1 from student_accounts sa join students s on s.id = sa.student_id where sa.user_id = auth.uid() and s.school_id = photos.school_id))
  or (kind = 'renter' and exists (select 1 from signups s where s.user_id = auth.uid() and s.school_id = photos.school_id and s.status = 'pending' and photos.ref like s.id::text || ':%'))));

-- Part 40 (3.2): in-house mechanics log the hours they spend on each job. Each entry becomes a maintenance
-- expense for that airplane, priced at the school's mechanic cost per hour (Set-up -> Money -> Shop labor).
alter table public.expenses drop constraint if exists expenses_source_check;
alter table public.expenses add constraint expenses_source_check check (source in ('office', 'pilot', 'parts', 'shop', 'statement', 'labor'));

create or replace function public.log_mx_hours(p_aircraft uuid, p_hours numeric, p_note text, p_day date, p_booking uuid)
returns uuid language plpgsql security definer set search_path = public as $$
declare sc uuid; nid uuid; rate numeric;
begin
  select school_id into sc from aircraft where id = p_aircraft; if sc is null then raise exception 'Pick the airplane'; end if;
  if not (public.is_maint(sc) or public.is_office(sc) or public.is_admin(sc)) then raise exception 'Not allowed'; end if;
  if p_hours is null or p_hours <= 0 or p_hours > 200 then raise exception 'Enter the hours (up to 200)'; end if;
  if coalesce(p_day, current_date) > current_date + 1 then raise exception 'That date is in the future'; end if;
  if p_booking is not null and not exists (select 1 from bookings b where b.id = p_booking and b.school_id = sc and b.aircraft_id = p_aircraft) then raise exception 'That booking is for another airplane'; end if;
  select case when (s.settings -> 'mxLabor' ->> 'rate') ~ '^[0-9]+(\.[0-9]+)?$' then (s.settings -> 'mxLabor' ->> 'rate')::numeric else 0 end into rate from schools s where s.id = sc;
  insert into expenses (school_id, day, category, aircraft_id, amount, vendor, note, receipt_link, paid_with, paid_by, booking_id, qty, source, receipt_status, created_by)
  values (sc, coalesce(p_day, current_date), 'maintenance', p_aircraft, round(round(p_hours, 2) * least(coalesce(rate, 0), 10000), 2), '', left(coalesce(p_note, ''), 300), '', 'other', auth.uid(), p_booking, round(p_hours, 2), 'labor', 'none', auth.uid())
  returning id into nid;
  return nid;
end $$;
revoke all on function public.log_mx_hours(uuid, numeric, text, date, uuid) from public, anon;
grant execute on function public.log_mx_hours(uuid, numeric, text, date, uuid) to authenticated;

-- maintenance jobs (bookings) that ended recently with no hours logged, so the mechanic sees what's left to log
create or replace function public.mx_jobs_without_hours(p_school uuid, p_days int)
returns uuid[] language plpgsql stable security definer set search_path = public as $$
begin
  if not (public.is_maint(p_school) or public.is_office(p_school) or public.is_admin(p_school)) then raise exception 'Not allowed'; end if;
  return coalesce(array(select b.id from bookings b
    where b.school_id = p_school and b.kind = 'maintenance' and b.status <> 'cancelled' and b.aircraft_id is not null
      and b.ends <= now() and b.ends >= now() - make_interval(days => least(greatest(coalesce(p_days, 14), 1), 90))
      and not exists (select 1 from expenses e where e.booking_id = b.id and e.source = 'labor')
    order by b.ends desc limit 50), '{}'::uuid[]);
end $$;
revoke all on function public.mx_jobs_without_hours(uuid, int) from public, anon;
grant execute on function public.mx_jobs_without_hours(uuid, int) to authenticated;

-- Part 41 (3.0): students likely to quit. The app works out a risk score from signals it already has (gaps, cancellations,
-- pace, grades, balance). This table keeps what happened next: the office reaching out, and why a student left (finished,
-- quit, moved, paused) with the signals at that moment, so the school can see which signals really predicted quitting.
create table if not exists public.retention_events (
  id          uuid primary key default gen_random_uuid(),
  school_id   uuid not null references public.schools(id) on delete cascade,
  student_id  uuid not null references public.students(id) on delete cascade,
  kind        text not null check (kind in ('reached', 'outcome')),
  outcome     text check (outcome is null or outcome in ('finished', 'quit', 'moved', 'paused', 'other')),
  score       int check (score is null or score between 0 and 100),
  signals     jsonb not null default '{}'::jsonb check (length(signals::text) <= 2000),
  note        text not null default '' check (char_length(note) <= 300),
  by_user     uuid not null default auth.uid(),
  at          timestamptz not null default now()
);
create index if not exists retention_events_school_idx on public.retention_events (school_id, at desc);
alter table public.retention_events enable row level security;
revoke all on public.retention_events from anon, authenticated;

create or replace function public.log_retention(p_student uuid, p_kind text, p_outcome text, p_score int, p_signals jsonb, p_note text)
returns uuid language plpgsql security definer set search_path = public as $$
declare sc uuid; nid uuid;
begin
  select school_id into sc from students where id = p_student; if sc is null then raise exception 'Student not found'; end if;
  if not (public.is_admin(sc) or public.is_office(sc) or public.can_see_student(p_student)) then raise exception 'Not allowed'; end if;
  if p_kind not in ('reached', 'outcome') then raise exception 'Unknown kind'; end if;
  if p_kind = 'outcome' and coalesce(p_outcome, '') not in ('finished', 'quit', 'moved', 'paused', 'other') then raise exception 'Pick why they left'; end if;
  if p_kind = 'reached' and not (public.is_admin(sc) or public.is_office(sc)) then raise exception 'Not allowed'; end if;
  if p_signals is not null and jsonb_typeof(p_signals) <> 'object' then raise exception 'Bad signals'; end if;
  insert into retention_events (school_id, student_id, kind, outcome, score, signals, note)
  values (sc, p_student, p_kind, case when p_kind = 'outcome' then p_outcome end, case when p_score between 0 and 100 then p_score end, coalesce(p_signals, '{}'::jsonb), left(coalesce(p_note, ''), 300))
  returning id into nid;
  return nid;
end $$;
revoke all on function public.log_retention(uuid, text, text, int, jsonb, text) from public, anon;
grant execute on function public.log_retention(uuid, text, text, int, jsonb, text) to authenticated;

create or replace function public.retention_list(p_school uuid)
returns setof public.retention_events language plpgsql stable security definer set search_path = public as $$
begin
  if not (public.is_admin(p_school) or public.is_office(p_school)) then raise exception 'Not allowed'; end if;
  return query select * from retention_events where school_id = p_school order by at desc limit 2000;
end $$;
revoke all on function public.retention_list(uuid) from public, anon;
grant execute on function public.retention_list(uuid) to authenticated;

drop function if exists public.retention_inputs(uuid);
-- what the risk score needs about each active student, for the owner and office (who can't open every training plan)
create or replace function public.retention_inputs(p_school uuid)
returns table (student_id uuid, name text, hold jsonb, last_lesson date, g_recent numeric, n_recent int, g_before numeric, n_before int, last_at timestamptz)
language plpgsql stable security definer set search_path = public as $$
begin
  if not (public.is_admin(p_school) or public.is_office(p_school)) then raise exception 'Not allowed'; end if;
  return query
  with p as (
    select s.id sid, s.name sname, s.notes->'hold' shold, s.last_at slast,
      (select sp.data from student_plans sp where sp.student_id = s.id order by sp.updated_at desc limit 1) d
    from students s where s.school_id = p_school and not s.archived
  ), les as (
    select p.sid, e.v
    from p, jsonb_each(case when jsonb_typeof(p.d->'L') = 'object' then p.d->'L' else '{}'::jsonb end) e(k, v)
    where jsonb_typeof(e.v) = 'object' and (e.v->>'date') ~ '^\d{4}-\d{2}-\d{2}$'
  ), g as (
    select les.sid, (les.v->>'date')::date dt, gv.value::int gr
    from les, jsonb_each_text(case when jsonb_typeof(les.v->'g') = 'object' then les.v->'g' else '{}'::jsonb end) gv
    where gv.value ~ '^[1-5]$'
  )
  select p.sid, p.sname, p.shold,
    (select max((les.v->>'date')::date) from les where les.sid = p.sid and les.v->>'st' in ('done', 'credit')),
    (select avg(g.gr) from g where g.sid = p.sid and g.dt >= current_date - 30),
    (select count(*)::int from g where g.sid = p.sid and g.dt >= current_date - 30),
    (select avg(g.gr) from g where g.sid = p.sid and g.dt < current_date - 30),
    (select count(*)::int from g where g.sid = p.sid and g.dt < current_date - 30),
    p.slast
  from p;
end $$;
revoke all on function public.retention_inputs(uuid) from public, anon;
grant execute on function public.retention_inputs(uuid) to authenticated;

-- Part 42 (3.0): a student enters their own knowledge test report (date, score, missed ACS codes). The codes go on the
-- student's homework and on the instructor's training plan; the instructor still ticks each one off.
create or replace function public.student_set_kt(p_date date, p_score int, p_codes text[])
returns jsonb language plpgsql security definer set search_path = public as $$
declare sid uuid; sc uuid; old jsonb; miss jsonb := '[]'::jsonb; c text; prev jsonb; kt jsonb; ins uuid; nm text;
begin
  sid := public.my_student(); if sid is null then raise exception 'Only a student can do this'; end if;
  select school_id, notes->'kt', created_by, name into sc, old, ins, nm from students where id = sid;
  if p_date is null or p_date > current_date or p_date < current_date - 365 * 5 then raise exception 'Check the test date'; end if;
  if p_score is not null and (p_score < 70 or p_score > 100) then raise exception 'The score is 70 to 100'; end if;
  if coalesce(array_length(p_codes, 1), 0) > 60 then raise exception 'Too many codes'; end if;
  foreach c in array coalesce(p_codes, '{}'::text[]) loop
    c := upper(trim(c));
    if c !~ '^[A-Z]{2}\.[IVX]+\.[A-Z]\.[KRS][0-9]+[A-Z]?$' then raise exception 'Not an ACS code: %', left(c, 20); end if;
    select e into prev from jsonb_array_elements(coalesce(old->'missed', '[]'::jsonb)) e where e->>'code' = c limit 1;
    if not exists (select 1 from jsonb_array_elements(miss) m where m->>'code' = c) then
      miss := miss || jsonb_build_array(coalesce(prev, jsonb_build_object('code', c, 'done', false)));
    end if;
  end loop;
  kt := jsonb_build_object('date', p_date, 'score', coalesce(p_score::text, ''), 'missed', miss, 'at', (extract(epoch from now()) * 1000)::bigint, 'by', auth.uid(), 'self', true);
  update students set notes = jsonb_set(coalesce(notes, '{}'::jsonb), '{kt}', kt) where id = sid;
  if ins is not null and jsonb_array_length(miss) > 0 then
    insert into notifications (school_id, user_id, kind, title, body, ref)
    values (sc, ins, 'kt', left(nm || ' entered their knowledge test report', 160), jsonb_array_length(miss) || ' missed area(s) to review before the checkride.', jsonb_build_object('student', sid));
  end if;
  return kt;
end $$;
revoke all on function public.student_set_kt(date, int, text[]) from public, anon;
grant execute on function public.student_set_kt(date, int, text[]) to authenticated;

create or replace function public.student_kt() returns jsonb language sql stable security definer set search_path = public as $$
  select notes->'kt' from students where id = public.my_student();
$$;
revoke all on function public.student_kt() from public, anon;
grant execute on function public.student_kt() to authenticated;

-- Part 43 (3.0): stage checks. An instructor says a student is ready; the people who give stage checks are told.
create or replace function public.request_stage_check(p_student uuid, p_label text, p_to text)
returns int language plpgsql security definer set search_path = public as $$
declare sc uuid; nm text; n int := 0; r record; who text;
begin
  select school_id, name into sc, nm from students where id = p_student; if sc is null then raise exception 'Student not found'; end if;
  if not public.can_see_student(p_student) then raise exception 'Not allowed'; end if;
  select display_name into who from members where school_id = sc and user_id = auth.uid();
  for r in select m.user_id from members m where m.school_id = sc and m.user_id <> auth.uid() and coalesce(m.active, true)
      and (m.role = 'admin' or coalesce(m.can_edit_syllabus, false) or (coalesce(p_to, 'chief') = 'any' and m.role = 'instructor')) loop
    insert into notifications (school_id, user_id, kind, title, body, ref)
    values (sc, r.user_id, 'stage', left(nm || ' is ready for a stage check', 160), left(coalesce(nullif(p_label, ''), 'Stage check') || coalesce(' · asked by ' || nullif(who, ''), ''), 500), jsonb_build_object('student', p_student));
    n := n + 1;
  end loop;
  return n;
end $$;
revoke all on function public.request_stage_check(uuid, text, text) from public, anon;
grant execute on function public.request_stage_check(uuid, text, text) to authenticated;

-- =====================================================================================
-- Part 44 (3.0): plans. Each school is on one plan: Independent CFI, Small school, Full school or Academy (Part 141).
-- What each plan includes is fixed here and checked by the database, so a school can't pay for a smaller plan and
-- use the bigger one's tools. While Clearing Turn is in testing every school is on 'trial', which includes everything.
-- Only Clearing Turn changes a school's plan (from the Supabase dashboard or its own billing); the app cannot.
-- =====================================================================================
alter table public.schools add column if not exists plan text not null default 'trial';
alter table public.schools drop constraint if exists schools_plan_ok;
alter table public.schools add constraint schools_plan_ok check (plan in ('trial', 'cfi', 'small', 'full', 'academy'));

create or replace function public.plan_feats(p text) returns text[]
language sql immutable as $$
  select case p
    when 'cfi' then array[]::text[]
    when 'small' then array['instructors', 'stagechecks', 'renters', 'billing', 'payments', 'flights', 'availability', 'office']
    when 'full' then array['instructors', 'stagechecks', 'renters', 'billing', 'payments', 'flights', 'availability', 'office',
      'officestaff', 'maintenance', 'shop', 'finances', 'retention', 'safety', 'quickbooks']
    when 'academy' then array['instructors', 'stagechecks', 'renters', 'billing', 'payments', 'flights', 'availability', 'office',
      'officestaff', 'maintenance', 'shop', 'finances', 'retention', 'safety', 'quickbooks', 'p141', 'bases']
    else array['*'] end;
$$;
-- how many people who teach (owner included) each plan allows; null means no limit
create or replace function public.plan_max_instructors(p text) returns int
language sql immutable as $$ select case p when 'cfi' then 1 when 'small' then 5 else null end; $$;
create or replace function public.plan_label(p text) returns text
language sql immutable as $$ select case p when 'cfi' then 'Independent CFI' when 'small' then 'Small school' when 'full' then 'Full school' when 'academy' then 'Academy (Part 141)' else 'Free while testing' end; $$;
-- the smallest plan that includes a feature
create or replace function public.plan_min(f text) returns text
language sql immutable as $$ select case when f = any(public.plan_feats('small')) then 'small' when f = any(public.plan_feats('full')) then 'full' else 'academy' end; $$;
create or replace function public.plan_has(p_school uuid, p_feat text) returns boolean
language sql stable security definer set search_path = public as $$
  select coalesce((select s.plan = 'trial' or p_feat = any(public.plan_feats(s.plan)) from schools s where s.id = p_school), false);
$$;
revoke all on function public.plan_has(uuid, text) from public, anon;
grant execute on function public.plan_has(uuid, text) to authenticated, service_role;

-- only Clearing Turn sets the plan: a school admin updating its own school row can't change it
create or replace function public.schools_plan_guard() returns trigger
language plpgsql as $$
begin
  if current_user in ('authenticated', 'anon') then
    if tg_op = 'INSERT' then new.plan := 'trial';
    elsif new.plan is distinct from old.plan then raise exception 'Plans are changed by Clearing Turn, not in the app.'; end if;
  end if;
  -- Part 141 hours and records come with the Academy plan
  if coalesce(new.settings->>'part', '') = '141' and (tg_op = 'INSERT' or coalesce(old.settings->>'part', '') <> '141')
     and not (new.plan = 'trial' or 'p141' = any(public.plan_feats(new.plan))) then
    raise exception 'Part 141 comes with the Academy (Part 141) plan.';
  end if;
  return new;
end $$;
drop trigger if exists schools_plan_guard on public.schools;
create trigger schools_plan_guard before insert or update on public.schools for each row execute function public.schools_plan_guard();

-- staff limits: how many people teach, and whether office or maintenance staff are part of the plan
create or replace function public.members_plan_guard() returns trigger
language plpgsql security definer set search_path = public as $$
declare p text; mx int; n int; teaches boolean;
begin
  if not coalesce(new.active, true) then return new; end if;
  if tg_op = 'UPDATE' and new.role is not distinct from old.role and new.also is not distinct from old.also and new.active is not distinct from old.active then return new; end if;
  select plan into p from schools where id = new.school_id;
  if p is null or p = 'trial' then return new; end if;
  if (new.role = 'office' or 'office' = any(coalesce(new.also, '{}'))) and not ('officestaff' = any(public.plan_feats(p))) then
    raise exception 'Office staff come with the Full school plan. On the % plan the owner runs the desk.', public.plan_label(p);
  end if;
  if (new.role = 'maintenance' or 'maintenance' = any(coalesce(new.also, '{}'))) and not ('maintenance' = any(public.plan_feats(p))) then
    raise exception 'Maintenance staff come with the Full school plan.';
  end if;
  mx := public.plan_max_instructors(p);
  teaches := new.role in ('admin', 'instructor') or 'instructor' = any(coalesce(new.also, '{}'));
  if mx is not null and teaches then
    select count(*) into n from members m where m.school_id = new.school_id and m.active and m.user_id <> new.user_id
      and (m.role in ('admin', 'instructor') or 'instructor' = any(coalesce(m.also, '{}')));
    if n + 1 > mx then
      raise exception 'The % plan allows % instructor%, owner included. A bigger plan allows more.', public.plan_label(p), mx, case when mx = 1 then '' else 's' end;
    end if;
  end if;
  return new;
end $$;
drop trigger if exists members_plan_guard on public.members;
create trigger members_plan_guard before insert or update on public.members for each row execute function public.members_plan_guard();

-- one gate for every table that belongs to a plan feature: tg_argv[0] is the feature, tg_argv[1] what to call it
create or replace function public.plan_gate() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if not public.plan_has(new.school_id, tg_argv[0]) then
    raise exception '% comes with the % plan.', tg_argv[1], public.plan_label(public.plan_min(tg_argv[0]));
  end if;
  return new;
end $$;
do $$ declare r record; begin
  for r in select * from (values
    ('charges', 'billing', 'Billing'), ('payments', 'billing', 'Billing'), ('rates', 'billing', 'Billing'),
    ('renter_accounts', 'renters', 'Renters'), ('renter_invites', 'renters', 'Renters'),
    ('flight_requests', 'flights', 'The open flights board'), ('availability', 'availability', 'Instructor availability'),
    ('parts', 'shop', 'Parts and the shop'), ('part_orders', 'shop', 'Parts and the shop'),
    ('expenses', 'finances', 'Finances'), ('aircraft_costs', 'finances', 'Finances'), ('instructor_pay', 'finances', 'Finances'),
    ('budgets', 'finances', 'Finances'), ('pay_cards', 'finances', 'Finances'),
    ('retention_events', 'retention', 'Students likely to quit')) as t(tbl, feat, label)
  loop
    if to_regclass('public.' || r.tbl) is not null then
      execute format('drop trigger if exists %I on public.%I', r.tbl || '_plan', r.tbl);
      execute format('create trigger %I before insert on public.%I for each row execute function public.plan_gate(%L, %L)', r.tbl || '_plan', r.tbl, r.feat, r.label);
    end if;
  end loop;
end $$;

-- the school a person belongs to, whether staff, student or renter (the one they're asking about)
create or replace function public.belongs_to(p_school uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select coalesce(public.is_member(p_school), false) or coalesce(public.student_school() = p_school, false) or coalesce(public.renter_school() = p_school, false);
$$;
revoke all on function public.belongs_to(uuid) from public, anon;
grant execute on function public.belongs_to(uuid) to authenticated;
-- what the app shows on Set-up -> Your plan
create or replace function public.school_plan(p_school uuid) returns jsonb
language sql stable security definer set search_path = public as $$
  select jsonb_build_object('plan', s.plan, 'label', public.plan_label(s.plan), 'feats', to_jsonb(public.plan_feats(s.plan)),
    'maxInstructors', public.plan_max_instructors(s.plan),
    'instructors', (select count(*) from members m where m.school_id = s.id and m.active and (m.role in ('admin', 'instructor') or 'instructor' = any(coalesce(m.also, '{}')))))
  from schools s where s.id = p_school and public.belongs_to(p_school);
$$;
revoke all on function public.school_plan(uuid) from public, anon;
grant execute on function public.school_plan(uuid) to authenticated;

-- =====================================================================================
-- Part 45 (3.0): how students pay. The school picks every way it takes money (Zelle, Venmo, check, cash, bank transfer,
-- its own payment link, and card or bank payment through its own Stripe account). Stripe money goes straight to the
-- school's Stripe account; Clearing Turn adds no fee and never holds it. The Stripe parts run in the "payments"
-- server function (supabase/functions/payments), which records each finished payment here.
-- =====================================================================================
alter table public.payments drop constraint if exists payments_method_check;
alter table public.payments add constraint payments_method_check check (method in ('cash', 'check', 'zelle', 'venmo', 'paypal', 'bank', 'card', 'stripe', 'stripe_bank', 'other'));
create unique index if not exists payments_stripe_ref on public.payments (school_id, ref) where method in ('stripe', 'stripe_bank');

create table if not exists public.stripe_accounts (
  school_id         uuid primary key references public.schools(id) on delete cascade,
  account_id        text not null unique check (account_id ~ '^acct_[A-Za-z0-9]{6,40}$'),
  charges_enabled   boolean not null default false,
  details_submitted boolean not null default false,
  connected_by      uuid,
  updated_at        timestamptz not null default now()
);
alter table public.stripe_accounts enable row level security;
revoke all on public.stripe_accounts from anon, authenticated;
grant select on public.stripe_accounts to authenticated;
drop policy if exists sa_select on public.stripe_accounts;
create policy sa_select on public.stripe_accounts for select to authenticated using (public.is_admin(school_id) or public.is_billing(school_id));

alter table public.schools drop constraint if exists schools_paymethods_ok;
alter table public.schools add constraint schools_paymethods_ok check (settings->'payMethods' is null or (jsonb_typeof(settings->'payMethods') = 'object' and length((settings->'payMethods')::text) <= 4000));

-- what a student sees on their Account page: the school's ways to pay, and whether paying in the app works
create or replace function public.my_pay_options() returns jsonb
language sql stable security definer set search_path = public as $$
  select jsonb_build_object('methods', coalesce(s.settings->'payMethods', '{}'::jsonb),
    'stripe', coalesce((s.settings->'payMethods'->>'stripe')::boolean, false) and public.plan_has(s.id, 'payments') and coalesce(a.charges_enabled, false),
    'ach', coalesce((s.settings->'payMethods'->>'ach')::boolean, false),
    'fee', coalesce(s.settings->'payMethods'->>'fee', 'school'))
  from schools s left join stripe_accounts a on a.school_id = s.id where s.id = public.student_school();
$$;
revoke all on function public.my_pay_options() from public, anon;
grant execute on function public.my_pay_options() to authenticated;

-- the server function asks this (as the signed-in person) before starting a Stripe payment: may this person pay this
-- student's account, and where does the money go
create or replace function public.pay_start(p_student uuid, p_amount numeric) returns jsonb
language plpgsql stable security definer set search_path = public as $$
declare sc uuid; a stripe_accounts; s schools; nm text; bal numeric;
begin
  select school_id, name into sc, nm from students where id = p_student; if sc is null then raise exception 'No such student'; end if;
  if not (coalesce(public.my_student() = p_student, false) or coalesce(public.is_billing(sc), false)) then raise exception 'Not allowed'; end if;
  if not public.plan_has(sc, 'payments') then raise exception 'Paying in the app comes with the Small school plan.'; end if;
  select * into s from schools where id = sc;
  if not coalesce((s.settings->'payMethods'->>'stripe')::boolean, false) then raise exception 'The school doesn''t take payments in the app.'; end if;
  select * into a from stripe_accounts where school_id = sc;
  if a.account_id is null or not a.charges_enabled then raise exception 'The school hasn''t finished connecting Stripe yet.'; end if;
  if p_amount is null or p_amount < 1 or p_amount > 20000 then raise exception 'Enter an amount from $1 to $20,000.'; end if;
  select coalesce(sum(case when t = 'c' then amt else -amt end), 0) into bal from (
    select 'c' t, amount amt from charges where student_id = p_student and not voided union all
    select 'p', amount from payments where student_id = p_student and not voided) x;
  return jsonb_build_object('school_id', sc, 'school', s.name, 'student', nm, 'account', a.account_id, 'balance', bal,
    'ach', coalesce((s.settings->'payMethods'->>'ach')::boolean, false), 'fee', coalesce(s.settings->'payMethods'->>'fee', 'school'));
end $$;
revoke all on function public.pay_start(uuid, numeric) from public, anon;
grant execute on function public.pay_start(uuid, numeric) to authenticated;

-- may this person connect Stripe for the school (the owner, on a plan with payments)
create or replace function public.stripe_can_connect(p_school uuid) returns jsonb
language plpgsql stable security definer set search_path = public as $$
begin
  if not public.is_admin(p_school) then raise exception 'Only the owner can connect Stripe.'; end if;
  if not public.plan_has(p_school, 'payments') then raise exception 'Paying in the app comes with the Small school plan.'; end if;
  return jsonb_build_object('account', (select account_id from stripe_accounts where school_id = p_school), 'school', (select name from schools where id = p_school));
end $$;
revoke all on function public.stripe_can_connect(uuid) from public, anon;
grant execute on function public.stripe_can_connect(uuid) to authenticated;

-- used only by the payments server function (service role): save the connection, and record a finished payment once
create or replace function public.stripe_save_account(p_school uuid, p_account text, p_enabled boolean, p_submitted boolean, p_by uuid) returns void
language sql security definer set search_path = public as $$
  insert into stripe_accounts (school_id, account_id, charges_enabled, details_submitted, connected_by) values (p_school, p_account, p_enabled, p_submitted, p_by)
  on conflict (school_id) do update set account_id = excluded.account_id, charges_enabled = excluded.charges_enabled, details_submitted = excluded.details_submitted,
    connected_by = coalesce(excluded.connected_by, stripe_accounts.connected_by), updated_at = now();
$$;
create or replace function public.stripe_record_payment(p_school uuid, p_student uuid, p_amount numeric, p_ref text, p_method text, p_fee numeric) returns uuid
language plpgsql security definer set search_path = public as $$
declare nid uuid; m record;
begin
  if p_method not in ('stripe', 'stripe_bank') then raise exception 'Bad method'; end if;
  if not exists (select 1 from students where id = p_student and school_id = p_school) then raise exception 'No such student'; end if;
  select id into nid from payments where school_id = p_school and ref = left(p_ref, 60) and method in ('stripe', 'stripe_bank');
  if nid is not null then return nid; end if;
  insert into payments (school_id, student_id, amount, method, ref, recorded_by) values (p_school, p_student, round(p_amount, 2), p_method, left(p_ref, 60), null) returning id into nid;
  -- a card fee the student paid is income for the school too: it's recorded inside the payment, and noted for the office
  for m in select user_id from members where school_id = p_school and active and (role = 'admin' or role = 'office' or 'office' = any(coalesce(also, '{}'))) loop
    perform public.notify(p_school, m.user_id, 'payment', 'Payment received: $' || to_char(p_amount, 'FM999,990.00'),
      (select name from students where id = p_student) || case when p_method = 'stripe_bank' then ' paid by bank through Stripe' else ' paid by card through Stripe' end
      || case when coalesce(p_fee, 0) > 0 then ' (includes a $' || to_char(p_fee, 'FM990.00') || ' card fee)' else '' end, jsonb_build_object('student', p_student));
  end loop;
  return nid;
end $$;
revoke all on function public.stripe_save_account(uuid, text, boolean, boolean, uuid), public.stripe_record_payment(uuid, uuid, numeric, text, text, numeric) from public, anon, authenticated;
grant execute on function public.stripe_save_account(uuid, text, boolean, boolean, uuid), public.stripe_record_payment(uuid, uuid, numeric, text, text, numeric) to service_role;
-- the owner can unlink Stripe here (it stays a Stripe account the school owns; nothing is deleted at Stripe)
create or replace function public.stripe_disconnect(p_school uuid) returns void
language plpgsql security definer set search_path = public as $$
begin
  if not public.is_admin(p_school) then raise exception 'Only the owner can do that.'; end if;
  delete from stripe_accounts where school_id = p_school;
  insert into audit_log (school_id, action, detail) values (p_school, 'stripe_disconnected', '{}'::jsonb);
end $$;
revoke all on function public.stripe_disconnect(uuid) from public, anon;
grant execute on function public.stripe_disconnect(uuid) to authenticated;

-- =====================================================================================
-- Part 46 (3.0): safety. Anyone at the school (staff, students, renters) files a hazard or incident report, by name or
-- anonymously; the safety officer (owner, chief instructor, or both) reviews it and records what was done. Before a
-- flight the pilot can fill in a short risk check; a high score goes to the safety officer to approve.
-- Settings: settings.safetySys = { officer: owner|chief|both, frat: { on, require: none|solo|all, warn, high, items } }
-- =====================================================================================
create table if not exists public.safety_reports (
  id          uuid primary key default gen_random_uuid(),
  ref_no      bigint generated always as identity,
  school_id   uuid not null references public.schools(id) on delete cascade,
  kind        text not null check (kind in ('hazard', 'incident', 'nearmiss', 'other')),
  happened_on date,
  place       text not null default '' check (char_length(place) <= 120),
  aircraft_id uuid references public.aircraft(id) on delete set null,
  what        text not null check (char_length(what) between 3 and 2000),
  anon        boolean not null default false,
  reported_by uuid,
  status      text not null default 'new' check (status in ('new', 'reviewing', 'action', 'closed')),
  severity    text check (severity is null or severity in ('low', 'medium', 'high')),
  action      text not null default '' check (char_length(action) <= 2000),
  updated_by  uuid,
  updated_at  timestamptz,
  created_at  timestamptz not null default now()
);
create index if not exists safety_reports_school_idx on public.safety_reports (school_id, created_at desc);
alter table public.safety_reports enable row level security;
revoke all on public.safety_reports from anon, authenticated;
grant select on public.safety_reports to authenticated;
drop trigger if exists safety_reports_plan on public.safety_reports;
create trigger safety_reports_plan before insert on public.safety_reports for each row execute function public.plan_gate('safety', 'Safety reports');

alter table public.safety_reports add column if not exists reporter_name text not null default '';
-- the name to show for a person at a school, whether staff, student or renter (used inside the database only)
create or replace function public.person_name(p_school uuid, p_user uuid) returns text
language sql stable security definer set search_path = public as $$
  select left(coalesce((select nullif(display_name, '') from members where school_id = p_school and user_id = p_user),
    (select st.name from student_accounts sa join students st on st.id = sa.student_id where sa.user_id = p_user and sa.school_id = p_school),
    (select pe.name from renter_accounts ra join people pe on pe.id = ra.person_id where ra.user_id = p_user and ra.school_id = p_school), ''), 80);
$$;
revoke all on function public.person_name(uuid, uuid) from public, anon, authenticated;
create or replace function public.safety_officer(p_school uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select public.is_admin(p_school) and coalesce((select settings->'safetySys'->>'officer' from schools where id = p_school), 'both') in ('owner', 'both')
    or public.is_chief(p_school) and coalesce((select settings->'safetySys'->>'officer' from schools where id = p_school), 'both') in ('chief', 'both')
    or public.is_admin(p_school) and not exists (select 1 from members where school_id = p_school and active and can_edit_syllabus);
$$;
revoke all on function public.safety_officer(uuid) from public, anon;
grant execute on function public.safety_officer(uuid) to authenticated;
drop policy if exists sr_select on public.safety_reports;
create policy sr_select on public.safety_reports for select to authenticated using (public.safety_officer(school_id) or (reported_by = auth.uid() and not anon));


create or replace function public.file_safety_report(p_school uuid, p_kind text, p_day date, p_place text, p_aircraft uuid, p_what text, p_anon boolean) returns bigint
language plpgsql security definer set search_path = public as $$
declare r safety_reports; m record;
begin
  if not public.belongs_to(p_school) then raise exception 'Not allowed'; end if;
  if p_aircraft is not null and not exists (select 1 from aircraft where id = p_aircraft and school_id = p_school) then raise exception 'Pick an airplane from this school'; end if;
  if p_day is not null and p_day > current_date + 1 then raise exception 'That date is in the future'; end if;
  insert into safety_reports (school_id, kind, happened_on, place, aircraft_id, what, anon, reported_by, reporter_name)
  values (p_school, p_kind, p_day, left(coalesce(p_place, ''), 120), p_aircraft, trim(p_what), coalesce(p_anon, false), case when coalesce(p_anon, false) then null else auth.uid() end,
    case when coalesce(p_anon, false) then '' else public.person_name(p_school, auth.uid()) end)
  returning * into r;
  for m in select user_id from members where school_id = p_school and active and (role = 'admin' or can_edit_syllabus) loop
    if exists (select 1 where (select coalesce(settings->'safetySys'->>'officer', 'both') from schools where id = p_school) = 'both'
      or ((select settings->'safetySys'->>'officer' from schools where id = p_school) = 'owner' and (select role from members where school_id = p_school and user_id = m.user_id) = 'admin')
      or ((select settings->'safetySys'->>'officer' from schools where id = p_school) = 'chief' and (select can_edit_syllabus from members where school_id = p_school and user_id = m.user_id))) then
      perform public.notify(p_school, m.user_id, 'safety', 'Safety report #' || r.ref_no || ': ' || case r.kind when 'hazard' then 'hazard' when 'incident' then 'incident' when 'nearmiss' then 'near miss' else 'other' end,
        left(r.what, 200), jsonb_build_object('safety', r.id));
    end if;
  end loop;
  return r.ref_no;
end $$;
revoke all on function public.file_safety_report(uuid, text, date, text, uuid, text, boolean) from public, anon;
grant execute on function public.file_safety_report(uuid, text, date, text, uuid, text, boolean) to authenticated;

create or replace function public.update_safety_report(p_id uuid, p_status text, p_severity text, p_action text) returns void
language plpgsql security definer set search_path = public as $$
declare r safety_reports;
begin
  select * into r from safety_reports where id = p_id; if r.id is null then raise exception 'No such report'; end if;
  if not public.safety_officer(r.school_id) then raise exception 'Only the safety officer can update reports.'; end if;
  if p_status not in ('new', 'reviewing', 'action', 'closed') then raise exception 'Bad status'; end if;
  if p_severity is not null and p_severity not in ('low', 'medium', 'high') then raise exception 'Bad severity'; end if;
  update safety_reports set status = p_status, severity = p_severity, action = left(coalesce(p_action, ''), 2000), updated_by = auth.uid(), updated_at = now() where id = p_id;
  if r.reported_by is not null and not r.anon and r.status is distinct from p_status then
    perform public.notify(r.school_id, r.reported_by, 'safety', 'Your safety report #' || r.ref_no || ' is ' || case p_status when 'reviewing' then 'being reviewed' when 'action' then 'being acted on' when 'closed' then 'closed' else 'open' end,
      left(coalesce(p_action, ''), 200), jsonb_build_object('safety', r.id));
  end if;
end $$;
revoke all on function public.update_safety_report(uuid, text, text, text) from public, anon;
grant execute on function public.update_safety_report(uuid, text, text, text) to authenticated;

-- pre-flight risk check
create or replace function public.frat_items(p_school uuid) returns jsonb
language sql stable security definer set search_path = public as $$
  select coalesce(case when jsonb_typeof(s.settings->'safetySys'->'frat'->'items') = 'array' and jsonb_array_length(s.settings->'safetySys'->'frat'->'items') > 0 then s.settings->'safetySys'->'frat'->'items' end,
    '[{"k":"sleep","t":"Less than 7 hours of sleep last night","p":4},{"k":"ill","t":"Feeling ill, stressed, or taking medication","p":5},
      {"k":"recent","t":"Fewer than 3 flights in the last 90 days","p":3},{"k":"type","t":"Less than 10 hours in this make and model","p":3},
      {"k":"night","t":"Any part of the flight at night","p":3},{"k":"wx","t":"Ceiling under 3,000 ft or visibility under 5 miles","p":5},
      {"k":"wind","t":"Crosswind over 10 knots or gusts over 15 knots","p":4},{"k":"new","t":"Airport or airspace you haven''t flown to before","p":2},
      {"k":"sq","t":"Open squawks or deferred items on the airplane","p":3},{"k":"rush","t":"Short on time, or a deadline to be back","p":3}]'::jsonb)
  from schools s where s.id = p_school;
$$;
revoke all on function public.frat_items(uuid) from public, anon;
grant execute on function public.frat_items(uuid) to authenticated;

create table if not exists public.risk_checks (
  id          uuid primary key default gen_random_uuid(),
  school_id   uuid not null references public.schools(id) on delete cascade,
  booking_id  uuid references public.bookings(id) on delete set null,
  aircraft_id uuid references public.aircraft(id) on delete set null,
  pilot       uuid not null default auth.uid(),
  answers     jsonb not null default '{}'::jsonb check (jsonb_typeof(answers) = 'object' and length(answers::text) <= 2000),
  score       int not null check (score between 0 and 500),
  level       text not null check (level in ('low', 'watch', 'high')),
  note        text not null default '' check (char_length(note) <= 500),
  approved_by uuid,
  approved_at timestamptz,
  created_at  timestamptz not null default now()
);
alter table public.risk_checks add column if not exists pilot_name text not null default '';
create index if not exists risk_checks_school_idx on public.risk_checks (school_id, created_at desc);
alter table public.risk_checks enable row level security;
revoke all on public.risk_checks from anon, authenticated;
grant select on public.risk_checks to authenticated;
drop policy if exists rc_select on public.risk_checks;
create policy rc_select on public.risk_checks for select to authenticated using (pilot = auth.uid() or public.is_staff(school_id));
drop trigger if exists risk_checks_plan on public.risk_checks;
create trigger risk_checks_plan before insert on public.risk_checks for each row execute function public.plan_gate('safety', 'The pre-flight risk check');

create or replace function public.save_risk_check(p_school uuid, p_booking uuid, p_aircraft uuid, p_answers jsonb, p_note text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare it jsonb; sc int := 0; warn int; high int; lv text; r risk_checks; m record; fr jsonb;
begin
  if not public.belongs_to(p_school) then raise exception 'Not allowed'; end if;
  if jsonb_typeof(coalesce(p_answers, '{}'::jsonb)) <> 'object' then raise exception 'Bad answers'; end if;
  if p_booking is not null and not exists (select 1 from bookings where id = p_booking and school_id = p_school) then raise exception 'That booking is at another school'; end if;
  for it in select * from jsonb_array_elements(public.frat_items(p_school)) loop
    if coalesce((p_answers->>(it->>'k'))::boolean, false) then sc := sc + least(greatest(coalesce((it->>'p')::int, 0), 0), 50); end if;
  end loop;
  select settings->'safetySys'->'frat' into fr from schools where id = p_school;
  warn := coalesce(nullif(fr->>'warn', '')::int, 10); high := coalesce(nullif(fr->>'high', '')::int, 18);
  lv := case when sc >= high then 'high' when sc >= warn then 'watch' else 'low' end;
  insert into risk_checks (school_id, booking_id, aircraft_id, pilot, pilot_name, answers, score, level, note) values (p_school, p_booking, p_aircraft, auth.uid(), public.person_name(p_school, auth.uid()), p_answers, sc, lv, left(coalesce(p_note, ''), 500)) returning * into r;
  if lv = 'high' then
    for m in select user_id from members where school_id = p_school and active and (role = 'admin' or can_edit_syllabus) loop
      perform public.notify(p_school, m.user_id, 'safety', 'High risk check: score ' || sc, coalesce(nullif(r.pilot_name, ''), 'A pilot') || ' needs approval before flying.' || case when p_note <> '' then ' ' || left(p_note, 150) else '' end, jsonb_build_object('risk', r.id));
    end loop;
  end if;
  return jsonb_build_object('id', r.id, 'score', sc, 'level', lv);
end $$;
revoke all on function public.save_risk_check(uuid, uuid, uuid, jsonb, text) from public, anon;
grant execute on function public.save_risk_check(uuid, uuid, uuid, jsonb, text) to authenticated;
create or replace function public.approve_risk_check(p_id uuid) returns void
language plpgsql security definer set search_path = public as $$
declare r risk_checks;
begin
  select * into r from risk_checks where id = p_id; if r.id is null then raise exception 'No such check'; end if;
  if not public.safety_officer(r.school_id) then raise exception 'Only the safety officer can approve this.'; end if;
  if r.pilot = auth.uid() then raise exception 'Someone else has to approve your own risk check.'; end if;
  update risk_checks set approved_by = auth.uid(), approved_at = now() where id = p_id;
  perform public.notify(r.school_id, r.pilot, 'safety', 'Risk check approved', 'Your flight is cleared to go.', jsonb_build_object('risk', r.id));
end $$;
revoke all on function public.approve_risk_check(uuid) from public, anon;
grant execute on function public.approve_risk_check(uuid) to authenticated;

-- what the student and renter apps need to know about the school's plan and safety settings
create or replace function public.my_school_extras() returns jsonb
language sql stable security definer set search_path = public as $$
  select jsonb_build_object('plan', s.plan, 'safetySys', case when jsonb_typeof(s.settings->'safetySys') = 'object' then s.settings->'safetySys' else '{}'::jsonb end)
  from schools s where s.id = coalesce(public.student_school(), public.renter_school());
$$;
revoke all on function public.my_school_extras() from public, anon;
grant execute on function public.my_school_extras() to authenticated;

-- =====================================================================================
-- Part 47 (3.0): work orders, for schools with their own shop. A work order is one job on one airplane: the squawk it
-- came from, the tasks, the parts used and the mechanic hours, and the sign-off with the logbook entry.
-- =====================================================================================
create table if not exists public.work_orders (
  id          uuid primary key default gen_random_uuid(),
  wo_no       bigint generated always as identity,
  school_id   uuid not null references public.schools(id) on delete cascade,
  aircraft_id uuid not null references public.aircraft(id) on delete cascade,
  squawk_id   uuid references public.squawks(id) on delete set null,
  title       text not null check (char_length(title) between 2 and 120),
  status      text not null default 'open' check (status in ('open', 'working', 'parts', 'done', 'signed')),
  tasks       jsonb not null default '[]'::jsonb check (jsonb_typeof(tasks) = 'array' and length(tasks::text) <= 8000),
  parts_used  jsonb not null default '[]'::jsonb check (jsonb_typeof(parts_used) = 'array' and length(parts_used::text) <= 4000),
  notes       text not null default '' check (char_length(notes) <= 2000),
  signoff     text not null default '' check (char_length(signoff) <= 2000),
  cert_no     text not null default '' check (char_length(cert_no) <= 40),
  signed_by   uuid,
  signed_at   timestamptz,
  opened_by   uuid not null default auth.uid(),
  opened_at   timestamptz not null default now(),
  updated_at  timestamptz not null default now()
);
create index if not exists work_orders_school_idx on public.work_orders (school_id, opened_at desc);
alter table public.work_orders enable row level security;
revoke all on public.work_orders from anon;
grant select, insert, update on public.work_orders to authenticated;
drop policy if exists wo_select on public.work_orders;
drop policy if exists wo_insert on public.work_orders;
drop policy if exists wo_update on public.work_orders;
create policy wo_select on public.work_orders for select to authenticated using (public.is_maint(school_id) or public.is_admin(school_id) or public.is_office(school_id));
create policy wo_insert on public.work_orders for insert to authenticated with check ((public.is_maint(school_id) or public.is_admin(school_id)) and opened_by = auth.uid()
  and status = 'open' and signed_by is null and aircraft_id in (select id from aircraft where school_id = work_orders.school_id));
create policy wo_update on public.work_orders for update to authenticated using (public.is_maint(school_id) or public.is_admin(school_id)) with check (public.is_maint(school_id) or public.is_admin(school_id));
drop trigger if exists work_orders_plan on public.work_orders;
create trigger work_orders_plan before insert on public.work_orders for each row execute function public.plan_gate('shop', 'Work orders');
create or replace function public.work_orders_guard() returns trigger
language plpgsql as $$
begin
  if tg_op = 'UPDATE' then
    if new.school_id <> old.school_id or new.aircraft_id <> old.aircraft_id or new.wo_no <> old.wo_no or new.opened_by <> old.opened_by or new.opened_at <> old.opened_at then raise exception 'That can''t change'; end if;
    if old.status = 'signed' and (new.status <> 'signed' or new.signoff <> old.signoff or new.tasks <> old.tasks or new.parts_used <> old.parts_used) then raise exception 'A signed-off work order can''t be changed. Open a new one.'; end if;
    if new.status = 'signed' and old.status <> 'signed' then
      if char_length(trim(new.signoff)) < 10 then raise exception 'Write the logbook entry before signing off.'; end if;
      if char_length(trim(new.cert_no)) < 3 then raise exception 'Add the mechanic''s certificate number.'; end if;
      new.signed_by := auth.uid(); new.signed_at := now();
    elsif new.status <> 'signed' then new.signed_by := null; new.signed_at := null;
    end if;
    new.updated_at := now();
  end if;
  return new;
end $$;
drop trigger if exists work_orders_guard on public.work_orders;
create trigger work_orders_guard before update on public.work_orders for each row execute function public.work_orders_guard();

alter table public.expenses add column if not exists work_order_id uuid references public.work_orders(id) on delete set null;
alter table public.part_orders add column if not exists work_order_id uuid references public.work_orders(id) on delete set null;
-- mechanic hours logged against a work order (the same maintenance expense as Part 40, linked to the job)
create or replace function public.wo_log_hours(p_wo uuid, p_hours numeric, p_note text) returns uuid
language plpgsql security definer set search_path = public as $$
declare w work_orders; nid uuid;
begin
  select * into w from work_orders where id = p_wo; if w.id is null then raise exception 'No such work order'; end if;
  if w.status = 'signed' then raise exception 'That work order is signed off.'; end if;
  nid := public.log_mx_hours(w.aircraft_id, p_hours, coalesce(nullif(p_note, ''), 'WO ' || w.wo_no || ': ' || w.title), current_date, null);
  update expenses set work_order_id = p_wo where id = nid;
  if w.status = 'open' then update work_orders set status = 'working' where id = p_wo; end if;
  return nid;
end $$;
revoke all on function public.wo_log_hours(uuid, numeric, text) from public, anon;
grant execute on function public.wo_log_hours(uuid, numeric, text) to authenticated;
create or replace function public.wo_hours(p_school uuid) returns table (work_order_id uuid, hours numeric, cost numeric)
language sql stable security definer set search_path = public as $$
  select e.work_order_id, sum(coalesce(e.qty, 0)), sum(e.amount) from expenses e
  where e.school_id = p_school and e.work_order_id is not null and (public.is_maint(p_school) or public.is_admin(p_school) or public.is_office(p_school))
  group by e.work_order_id;
$$;
revoke all on function public.wo_hours(uuid) from public, anon;
grant execute on function public.wo_hours(uuid) to authenticated;

-- =====================================================================================
-- Part 48 (3.0): more than one base. Airplanes and instructors can belong to a base (an airport); the schedule,
-- airplane list and weather follow the base picked at the top. Comes with the Academy plan.
-- =====================================================================================
create table if not exists public.bases (
  id         uuid primary key default gen_random_uuid(),
  school_id  uuid not null references public.schools(id) on delete cascade,
  name       text not null check (char_length(name) between 1 and 60),
  airport    text not null default '' check (airport ~ '^[A-Z0-9]{0,4}$'),
  archived   boolean not null default false,
  created_at timestamptz not null default now()
);
alter table public.bases enable row level security;
revoke all on public.bases from anon;
grant select, insert, update on public.bases to authenticated;
drop policy if exists bs_select on public.bases;
drop policy if exists bs_insert on public.bases;
drop policy if exists bs_update on public.bases;
create policy bs_select on public.bases for select to authenticated using (public.belongs_to(school_id));
create policy bs_insert on public.bases for insert to authenticated with check (public.is_admin(school_id));
create policy bs_update on public.bases for update to authenticated using (public.is_admin(school_id)) with check (public.is_admin(school_id));
drop trigger if exists bases_plan on public.bases;
create trigger bases_plan before insert on public.bases for each row execute function public.plan_gate('bases', 'More than one base');
alter table public.aircraft add column if not exists base_id uuid references public.bases(id) on delete set null;
alter table public.members add column if not exists base_id uuid references public.bases(id) on delete set null;
create or replace function public.set_member_base(p_school uuid, p_user uuid, p_base uuid) returns void
language plpgsql security definer set search_path = public as $$
begin
  if not public.is_admin(p_school) then raise exception 'Only the owner can do that.'; end if;
  if p_base is not null and not exists (select 1 from bases where id = p_base and school_id = p_school) then raise exception 'Pick a base from this school'; end if;
  update members set base_id = p_base where school_id = p_school and user_id = p_user;
end $$;
revoke all on function public.set_member_base(uuid, uuid, uuid) from public, anon;
grant execute on function public.set_member_base(uuid, uuid, uuid) to authenticated;

-- Part 49 (2.3): the school's own oil. The owner, office or maintenance sets a price per quart, or enters each case or
-- pallet bought (how many quarts, total cost) and the app works out the cost of each quart and keeps count of what's
-- on the shelf. Pilots log quarts only, with no cost to type. When the shelf runs low, maintenance and/or the owner hear.
-- A purchase is not an expense by itself: each quart becomes an oil expense on the airplane it went into, so
-- Finances counts it once, against the right airplane.
create table if not exists public.oil_stock (
  school_id uuid primary key references public.schools(id) on delete cascade,
  own boolean not null default false,
  how text not null default 'price' check (how in ('price', 'bulk')),
  price numeric not null default 0 check (price >= 0 and price <= 1000),
  on_hand numeric not null default 0 check (on_hand >= 0 and on_hand <= 100000),
  low numeric not null default 6 check (low >= 0 and low <= 10000),
  alert text not null default 'maint_owner' check (alert in ('maint', 'owner', 'maint_owner', 'off')),
  warned boolean not null default false,
  updated_by uuid, updated_at timestamptz not null default now());
alter table public.oil_stock enable row level security;
create table if not exists public.oil_buys (
  id bigserial primary key,
  school_id uuid not null references public.schools(id) on delete cascade,
  day date not null default current_date,
  quarts numeric not null check (quarts > 0 and quarts <= 100000),
  total numeric not null check (total >= 0 and total <= 1000000),
  note text not null default '',
  created_by uuid, created_at timestamptz not null default now());
alter table public.oil_buys enable row level security;
create index if not exists oil_buys_school on public.oil_buys (school_id, day desc);
create or replace function public.oil_can(p_school uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select coalesce(public.is_admin(p_school), false) or coalesce(public.is_office(p_school), false) or coalesce(public.is_maint(p_school), false); $$;
revoke all on function public.oil_can(uuid) from public, anon;
grant execute on function public.oil_can(uuid) to authenticated;
drop policy if exists oil_stock_read on public.oil_stock;
create policy oil_stock_read on public.oil_stock for select to authenticated using (public.oil_can(school_id));
drop policy if exists oil_buys_read on public.oil_buys;
create policy oil_buys_read on public.oil_buys for select to authenticated using (public.oil_can(school_id));
-- no direct writes: only through the functions below
revoke insert, update, delete on public.oil_stock, public.oil_buys from anon, authenticated;
grant select on public.oil_stock, public.oil_buys to authenticated;

create or replace function public.oil_save(p_school uuid, p_own boolean, p_how text, p_price numeric, p_low numeric, p_alert text) returns void
language plpgsql security definer set search_path = public as $$
begin
  if not public.oil_can(p_school) then raise exception 'Not allowed'; end if;
  if coalesce(p_how, '') not in ('price', 'bulk') then raise exception 'Pick how the oil is priced'; end if;
  if coalesce(p_alert, '') not in ('maint', 'owner', 'maint_owner', 'off') then raise exception 'Pick who hears when oil runs low'; end if;
  if p_low is null or p_low < 0 or p_low > 10000 then raise exception 'Enter when to warn (quarts left)'; end if;
  if p_how = 'price' and coalesce(p_own, false) and (p_price is null or p_price <= 0 or p_price > 1000) then raise exception 'Enter the price per quart'; end if;
  insert into oil_stock (school_id, own, how, price, low, alert, updated_by, updated_at)
  values (p_school, coalesce(p_own, false), p_how, case when p_how = 'price' then coalesce(round(p_price, 4), 0) else 0 end, round(p_low, 1), p_alert, auth.uid(), now())
  on conflict (school_id) do update set own = excluded.own, how = excluded.how,
    price = case when excluded.how = 'price' then excluded.price else oil_stock.price end,
    low = excluded.low, alert = excluded.alert, warned = oil_stock.on_hand <= excluded.low and oil_stock.warned, updated_by = excluded.updated_by, updated_at = now();
end $$;
revoke all on function public.oil_save(uuid, boolean, text, numeric, numeric, text) from public, anon;
grant execute on function public.oil_save(uuid, boolean, text, numeric, numeric, text) to authenticated;

-- a case or pallet bought: adds to the shelf; the cost per quart becomes the average of what's on the shelf
create or replace function public.oil_buy(p_school uuid, p_quarts numeric, p_total numeric, p_note text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare os oil_stock;
begin
  if not public.oil_can(p_school) then raise exception 'Not allowed'; end if;
  if p_quarts is null or p_quarts <= 0 or p_quarts > 100000 then raise exception 'Enter how many quarts were in it'; end if;
  if p_total is null or p_total < 0 or p_total > 1000000 then raise exception 'Enter the total cost'; end if;
  insert into oil_stock (school_id) values (p_school) on conflict (school_id) do nothing;
  select * into os from oil_stock where school_id = p_school for update;
  insert into oil_buys (school_id, quarts, total, note, created_by) values (p_school, round(p_quarts, 1), round(p_total, 2), left(coalesce(p_note, ''), 120), auth.uid());
  update oil_stock set own = true, how = 'bulk',
    price = round(case when os.how = 'bulk' and os.on_hand > 0 then (os.on_hand * os.price + p_total) / (os.on_hand + p_quarts) else p_total / p_quarts end, 4),
    on_hand = least(os.on_hand * (case when os.how = 'bulk' then 1 else 0 end) + round(p_quarts, 1), 100000),
    warned = false, updated_by = auth.uid(), updated_at = now()
  where school_id = p_school returning * into os;
  return jsonb_build_object('price', os.price, 'on_hand', os.on_hand);
end $$;
revoke all on function public.oil_buy(uuid, numeric, numeric, text) from public, anon;
grant execute on function public.oil_buy(uuid, numeric, numeric, text) to authenticated;

-- a shelf count: corrects the number on hand
create or replace function public.oil_count(p_school uuid, p_on_hand numeric) returns void
language plpgsql security definer set search_path = public as $$
begin
  if not public.oil_can(p_school) then raise exception 'Not allowed'; end if;
  if p_on_hand is null or p_on_hand < 0 or p_on_hand > 100000 then raise exception 'Enter how many quarts are on the shelf'; end if;
  update oil_stock set on_hand = round(p_on_hand, 1), warned = round(p_on_hand, 1) <= low and warned, updated_by = auth.uid(), updated_at = now() where school_id = p_school and how = 'bulk';
  if not found then raise exception 'Enter a case or pallet first'; end if;
end $$;
revoke all on function public.oil_count(uuid, numeric) from public, anon;
grant execute on function public.oil_count(uuid, numeric) to authenticated;

-- what a pilot needs to know: whether the school uses its own oil (never the price or the count)
create or replace function public.my_oil(p_school uuid) returns jsonb
language sql stable security definer set search_path = public as $$
  select case when public.belongs_to(p_school) then coalesce((select jsonb_build_object('own', o.own) from oil_stock o where o.school_id = p_school), '{"own": false}'::jsonb) else '{"own": false}'::jsonb end; $$;
revoke all on function public.my_oil(uuid) from public, anon;
grant execute on function public.my_oil(uuid) to authenticated;

alter table public.expenses drop constraint if exists expenses_paid_with_check;
alter table public.expenses add constraint expenses_paid_with_check check (paid_with in ('company_card', 'fuel_card', 'fbo_account', 'school_tank', 'school_oil', 'own_money', 'cash', 'check', 'bank', 'other'));

create or replace function public.log_fuel(p_booking uuid, p_aircraft uuid, p_kind text, p_qty numeric, p_amount numeric, p_paid text, p_card uuid, p_vendor text, p_receipt text, p_receipt_status text default 'none')
returns uuid language plpgsql security definer set search_path = public as $$
declare os oil_stock; b bookings; ac uuid; sc uuid; ok boolean := false; nid uuid; nm text; u uuid; st jsonb; routes jsonb; amt numeric; who text;
begin
  if p_kind not in ('fuel', 'oil') then raise exception 'Pick fuel or oil'; end if;
  if p_qty is null or p_qty <= 0 or p_qty > 500 then raise exception 'Enter how many % you bought', case when p_kind = 'fuel' then 'gallons' else 'quarts' end; end if;
  if p_paid not in ('company_card', 'fuel_card', 'fbo_account', 'school_tank', 'school_oil', 'own_money', 'cash', 'other') then raise exception 'Pick how it was paid'; end if;
  if coalesce(p_receipt, '') <> '' and p_receipt !~* '^https?://' then raise exception 'The receipt link should start with https://'; end if;
  if coalesce(p_receipt_status, 'none') not in ('none', 'photo', 'link', 'paper_awaiting') then raise exception 'Bad receipt'; end if;
  if p_booking is not null then
    select * into b from bookings where id = p_booking; if b.id is null or b.aircraft_id is null then raise exception 'That flight has no airplane'; end if;
    ac := b.aircraft_id; sc := b.school_id;
    ok := public.is_staff(sc) or b.instructor_id = auth.uid() or (b.person_id is not null and b.person_id = public.my_person())
      or (b.student_id is not null and exists (select 1 from student_accounts sa where sa.user_id = auth.uid() and sa.student_id = b.student_id));
  else
    ac := p_aircraft; select school_id into sc from aircraft where id = ac; if sc is null then raise exception 'Pick the airplane'; end if;
    ok := public.is_staff(sc) or exists (select 1 from public.renter_fleet() f where f.aircraft_id = ac);
  end if;
  if not ok then raise exception 'Not allowed'; end if;
  select coalesce(settings->'fuel', '{}'::jsonb) into st from schools where id = sc;
  routes := coalesce(st->'routes', '["plane_card","pilot_card","fbo_account","own_money"]'::jsonb);
  -- the way of paying must be one the school uses
  if p_paid = 'school_oil' and p_kind <> 'oil' then raise exception 'The school''s own oil is for oil only'; end if;
  if not (p_paid = 'school_oil' or (p_paid in ('company_card', 'fuel_card') and (routes ? 'plane_card' or routes ? 'pilot_card')) or (p_paid = 'fbo_account' and routes ? 'fbo_account')
      or (p_paid = 'school_tank' and routes ? 'school_tank') or (p_paid = 'own_money' and routes ? 'own_money') or p_paid in ('cash', 'other')) then
    raise exception 'The school doesn''t take that way of paying for fuel'; end if;
  if p_paid = 'school_oil' then
    -- the school's own oil: the price per quart is set by the owner or maintenance; nobody types a cost
    select * into os from oil_stock where school_id = sc for update;
    if os.school_id is null or not os.own then raise exception 'The school isn''t set up to use its own oil'; end if;
    amt := round(p_qty * os.price, 2);
    if os.how = 'bulk' then
      update oil_stock set on_hand = greatest(on_hand - p_qty, 0) where school_id = sc returning * into os;
      if os.on_hand <= os.low and not os.warned and os.alert <> 'off' then
        for u in select m.user_id from members m where m.school_id = sc and m.active and (
            (os.alert in ('maint', 'maint_owner') and (m.role = 'maintenance' or 'maintenance' = any(coalesce(m.also, '{}'))))
            or (os.alert in ('owner', 'maint_owner') and m.role = 'admin')) loop
          perform public.notify(sc, u, 'aircraft', 'Oil is running low', os.on_hand || ' qt left on the shelf. Time to order more.', jsonb_build_object('oil', true));
        end loop;
        update oil_stock set warned = true where school_id = sc;
      end if;
    end if;
  elsif p_paid = 'school_tank' then amt := round(p_qty * coalesce(nullif(st->>(case when p_kind = 'fuel' then 'tankPrice' else 'oilPrice' end), '')::numeric, 0), 2);
  else if p_amount is null or p_amount < 0 or p_amount > 20000 then raise exception 'Enter what you paid'; end if; amt := round(p_amount, 2); end if;
  if p_card is not null and not exists (select 1 from pay_cards c where c.id = p_card and c.school_id = sc and c.active) then raise exception 'That card isn''t one of the school''s'; end if;
  insert into expenses (school_id, day, category, aircraft_id, amount, vendor, note, receipt_link, paid_with, card_id, paid_by, booking_id, qty, source, receipt_status, created_by)
  values (sc, current_date, p_kind, ac, amt, left(coalesce(p_vendor, ''), 80),
          p_qty || case when p_kind = 'fuel' then ' gal fuel' else ' qt oil' end, coalesce(p_receipt, ''),
          case when p_card is not null then coalesce((select kind from pay_cards where id = p_card), 'company_card') else p_paid end, p_card,
          case when p_paid = 'own_money' then auth.uid() end, p_booking, p_qty, 'pilot', coalesce(p_receipt_status, 'none'), auth.uid())
  returning id into nid;
  if p_paid = 'own_money' then
    select coalesce(m.display_name, p.name, 'A pilot') into nm from (select 1) x left join members m on m.school_id = sc and m.user_id = auth.uid() left join people p on p.id = public.my_person();
    who := coalesce(st->>'reimburse', 'admin');
    for u in select m.user_id from members m where m.school_id = sc and m.active and (m.role = 'admin' or (who = 'office' and (m.role = 'office' or 'office' = any(m.also)))) loop
      perform public.notify(sc, u, 'money', 'Reimburse ' || nm, '$' || amt || ' for ' || p_qty || case when p_kind = 'fuel' then ' gal of fuel' else ' qt of oil' end || '.', jsonb_build_object('expense', nid));
    end loop;
  end if;
  return nid;
end $$;
revoke all on function public.log_fuel(uuid, uuid, text, numeric, numeric, text, uuid, text, text, text) from public, anon;
grant execute on function public.log_fuel(uuid, uuid, text, numeric, numeric, text, uuid, text, text, text) to authenticated;

-- Part 50 (2.3): what's behind a "likely to quit" score. The owner sees the student's holds, remarks, lesson notes
-- (instructors only box) and notes to the office; office staff see holds and notes to the office only, because the
-- office never sees grades or lesson notes.
create or replace function public.retention_detail(p_student uuid) returns jsonb
language plpgsql stable security definer set search_path = public as $$
declare st students; adm boolean; d jsonb; out jsonb;
begin
  select * into st from students where id = p_student; if st.id is null then raise exception 'No such student'; end if;
  adm := coalesce(public.is_admin(st.school_id), false);
  if not (adm or coalesce(public.is_office(st.school_id), false)) then raise exception 'Not allowed'; end if;
  out := jsonb_build_object('name', st.name, 'full', adm,
    'instructor', (select coalesce(m.display_name, '') from members m where m.school_id = st.school_id and m.user_id = st.created_by limit 1),
    'hold', case when jsonb_typeof(st.notes->'hold') = 'object' then st.notes->'hold' end,
    'holds', coalesce((select jsonb_agg(h) from (select h from jsonb_array_elements(case when jsonb_typeof(st.notes->'holds') = 'array' then st.notes->'holds' else '[]'::jsonb end) h
      order by h->>'from' desc nulls last limit 5) x), '[]'::jsonb),
    'office_notes', coalesce((select jsonb_agg(jsonb_build_object('text', o.text, 'at', o.at, 'by', coalesce(m.display_name, '')) order by o.at desc)
      from (select * from office_notes where student_id = st.id order by at desc limit 8) o left join members m on m.school_id = st.school_id and m.user_id = o.by_user), '[]'::jsonb));
  if adm then
    out := out || jsonb_build_object('remarks', coalesce((select jsonb_agg(jsonb_build_object('d', r->>'d', 'c', r->>'c', 'text', left(coalesce(r->>'text', ''), 500), 'tags', r->'tags'))
      from (select r from jsonb_array_elements(case when jsonb_typeof(st.notes->'remarks') = 'array' then st.notes->'remarks' else '[]'::jsonb end) r
        where not coalesce((r->>'del')::boolean, false) order by r->>'d' desc nulls last limit 12) x), '[]'::jsonb));
    select sp.data into d from student_plans sp where sp.student_id = st.id order by sp.updated_at desc limit 1;
    out := out || jsonb_build_object('lesson_notes', coalesce((select jsonb_agg(jsonb_build_object('date', e.v->>'date', 'note', left(e.v->>'n', 600)) order by e.v->>'date' desc)
      from (select v from jsonb_each(case when jsonb_typeof(d->'L') = 'object' then d->'L' else '{}'::jsonb end) e0(k, v)
        where jsonb_typeof(v) = 'object' and coalesce(trim(v->>'n'), '') <> '' and (v->>'date') ~ '^\d{4}-\d{2}-\d{2}$' and (v->>'date')::date >= current_date - 120
        order by v->>'date' desc limit 8) e), '[]'::jsonb));
  end if;
  return out;
end $$;
revoke all on function public.retention_detail(uuid) from public, anon;
grant execute on function public.retention_detail(uuid) to authenticated;

-- Part 51 (2.3): renters have billing accounts. Charges and payments belong to an account; for a renter that account is a
-- student record marked account_only (and archived), linked from the person. It never shows in training lists, an
-- instructor's students or the likely-to-quit score. It's made the first time the renter is charged.
alter table public.students add column if not exists account_only boolean not null default false;
create or replace function public.person_account_int(p_person uuid) returns uuid
language plpgsql security definer set search_path = public as $$
declare p people; sid uuid;
begin
  select * into p from people where id = p_person for update; if p.id is null then return null; end if;
  if p.student_id is not null then return p.student_id; end if;
  insert into students (school_id, name, created_by, archived, account_only) values (p.school_id, left(p.name, 80), auth.uid(), true, true) returning id into sid;
  perform set_config('ckr.people', 'on', true);
  update people set student_id = sid where id = p.id;
  perform set_config('ckr.people', '', true);
  return sid;
end $$;
revoke all on function public.person_account_int(uuid) from public, anon, authenticated;
create or replace function public.person_account(p_person uuid) returns uuid
language plpgsql security definer set search_path = public as $$
declare sc uuid;
begin
  select school_id into sc from people where id = p_person; if sc is null then raise exception 'No such person'; end if;
  if not public.is_billing(sc) then raise exception 'Not allowed'; end if;
  return public.person_account_int(p_person);
end $$;
revoke all on function public.person_account(uuid) from public, anon;
grant execute on function public.person_account(uuid) to authenticated;

create or replace function public.charge_booking(p_id uuid) returns void
language plpgsql security definer set search_path = public as $$
declare b bookings; r rates; hrs numeric; billing boolean; sid uuid;
begin
  select * into b from bookings where id = p_id;
  if exists (select 1 from charges where booking_id = p_id and not coalesce(voided, false)) then return; end if;
  billing := coalesce((select (settings->'features'->>'billing')::boolean from schools where id = b.school_id), coalesce((select settings->>'kind' from schools where id = b.school_id), 'full') in ('school', 'full'));
  if not billing then return; end if;
  -- a renter's flight goes on the renter's billing account (made the first time it's needed)
  sid := coalesce(b.student_id, case when b.person_id is not null then public.person_account_int(b.person_id) end);
  if sid is null then return; end if;
  hrs := coalesce(b.hobbs_in - b.hobbs_out, b.tach_in - b.tach_out);
  if b.aircraft_id is not null and hrs is not null then
    select * into r from rates where school_id = b.school_id and kind = 'aircraft' and ref_id = b.aircraft_id;
    if found then
      insert into charges (school_id, student_id, booking_id, day, description, qty, rate, amount, created_by)
      values (b.school_id, sid, b.id, (b.starts at time zone 'UTC')::date, left(r.name || ' (' || case r.basis when 'tach' then 'tach' else 'Hobbs' end || ')', 120),
        case when r.basis = 'tach' and b.tach_in is not null then b.tach_in - b.tach_out else hrs end, r.per_hour,
        round(r.per_hour * case when r.basis = 'tach' and b.tach_in is not null then b.tach_in - b.tach_out else hrs end, 2), auth.uid());
    end if;
  end if;
  if b.instructor_id is not null and coalesce(b.instr_hours, 0) > 0 then
    select * into r from rates where school_id = b.school_id and kind = 'instructor' and ref_id = b.instructor_id;
    if not found then select * into r from rates where school_id = b.school_id and kind = 'instructor' and ref_id is null; end if;
    if found then
      insert into charges (school_id, student_id, booking_id, day, description, qty, rate, amount, created_by)
      values (b.school_id, sid, b.id, (b.starts at time zone 'UTC')::date, left('Instruction: ' || r.name, 120), b.instr_hours, r.per_hour, round(r.per_hour * b.instr_hours, 2), auth.uid());
    end if;
  end if;
end $$;
revoke all on function public.charge_booking(uuid) from public, anon, authenticated;

-- Part 52 (2.3): renters see their account and pay by card in the app, like students. A card payment lands on the
-- renter's billing account (Part 51) by itself, through the same Stripe webhook.
create or replace function public.my_renter_account() returns uuid
language sql stable security definer set search_path = public as $$
  select p.student_id from renter_accounts r join people p on p.id = r.person_id where r.user_id = auth.uid() limit 1; $$;
revoke all on function public.my_renter_account() from public, anon;
grant execute on function public.my_renter_account() to authenticated;
-- the renter's own account: balance and recent lines (renters can't read the charges table directly)
create or replace function public.my_renter_statement() returns jsonb
language plpgsql stable security definer set search_path = public as $$
declare sid uuid := public.my_renter_account(); sc uuid;
begin
  if public.my_person() is null or (select person_id from renter_accounts where user_id = auth.uid()) is null then raise exception 'Not allowed'; end if;
  if sid is null then return jsonb_build_object('student_id', null, 'balance', 0, 'lines', '[]'::jsonb); end if;
  select school_id into sc from students where id = sid;
  return jsonb_build_object('student_id', sid,
    'balance', coalesce((select sum(amount) from charges where student_id = sid and not voided), 0) - coalesce((select sum(amount) from payments where student_id = sid and not voided), 0),
    'lines', coalesce((select jsonb_agg(x order by x->>'day' desc, x->>'at' desc) from (
      select jsonb_build_object('day', day, 'at', created_at, 'what', description, 'amount', amount, 'booking', booking_id) x from charges where student_id = sid and not voided
      union all select jsonb_build_object('day', day, 'at', created_at, 'what', 'Payment', 'amount', -amount) from payments where student_id = sid and not voided
      order by 1 desc limit 30) z), '[]'::jsonb));
end $$;
revoke all on function public.my_renter_statement() from public, anon;
grant execute on function public.my_renter_statement() to authenticated;
create or replace function public.my_pay_options() returns jsonb
language sql stable security definer set search_path = public as $$
  select jsonb_build_object('methods', coalesce(s.settings->'payMethods', '{}'::jsonb),
    'stripe', coalesce((s.settings->'payMethods'->>'stripe')::boolean, false) and public.plan_has(s.id, 'payments') and coalesce(a.charges_enabled, false),
    'ach', coalesce((s.settings->'payMethods'->>'ach')::boolean, false),
    'fee', coalesce(s.settings->'payMethods'->>'fee', 'school'))
  from schools s left join stripe_accounts a on a.school_id = s.id where s.id = coalesce(public.student_school(), public.renter_school());
$$;
revoke all on function public.my_pay_options() from public, anon;
grant execute on function public.my_pay_options() to authenticated;
create or replace function public.pay_start(p_student uuid, p_amount numeric) returns jsonb
language plpgsql stable security definer set search_path = public as $$
declare sc uuid; a stripe_accounts; s schools; nm text; bal numeric;
begin
  select school_id, name into sc, nm from students where id = p_student; if sc is null then raise exception 'No such student'; end if;
  if not (coalesce(public.my_student() = p_student, false) or coalesce(public.my_renter_account() = p_student, false) or coalesce(public.is_billing(sc), false)) then raise exception 'Not allowed'; end if;
  if not public.plan_has(sc, 'payments') then raise exception 'Paying in the app comes with the Small school plan.'; end if;
  select * into s from schools where id = sc;
  if not coalesce((s.settings->'payMethods'->>'stripe')::boolean, false) then raise exception 'The school doesn''t take payments in the app.'; end if;
  select * into a from stripe_accounts where school_id = sc;
  if a.account_id is null or not a.charges_enabled then raise exception 'The school hasn''t finished connecting Stripe yet.'; end if;
  if p_amount is null or p_amount < 1 or p_amount > 20000 then raise exception 'Enter an amount from $1 to $20,000.'; end if;
  select coalesce(sum(case when t = 'c' then amt else -amt end), 0) into bal from (
    select 'c' t, amount amt from charges where student_id = p_student and not voided union all
    select 'p', amount from payments where student_id = p_student and not voided) x;
  return jsonb_build_object('school_id', sc, 'school', s.name, 'student', nm, 'account', a.account_id, 'balance', bal,
    'ach', coalesce((s.settings->'payMethods'->>'ach')::boolean, false), 'fee', coalesce(s.settings->'payMethods'->>'fee', 'school'));
end $$;
revoke all on function public.pay_start(uuid, numeric) from public, anon;
grant execute on function public.pay_start(uuid, numeric) to authenticated;

-- Part 53 (2.3): aircraft documents (TCDS, KOEL or equipment list, POH pages) for maintenance. Files go in the same
-- private 'docs' storage, under <school id>/ac/, filed as folder 'Aircraft' with the airplane's id. Maintenance and the
-- owner add and remove them; staff can open them. These rules sit alongside the document library's own rules.
drop policy if exists doc_ac_select on public.documents;
create policy doc_ac_select on public.documents for select to authenticated using (
  folder = 'Aircraft' and (public.is_maint(school_id) or public.is_office(school_id) or public.is_member(school_id)));
drop policy if exists doc_ac_insert on public.documents;
create policy doc_ac_insert on public.documents for insert to authenticated with check (
  folder = 'Aircraft' and aircraft <> '' and owner = auth.uid() and split_part(path, '/', 2) = 'ac' and split_part(path, '/', 1) = school_id::text
  and (public.is_maint(school_id) or public.is_admin(school_id)));
drop policy if exists doc_ac_delete on public.documents;
create policy doc_ac_delete on public.documents for delete to authenticated using (
  folder = 'Aircraft' and (public.is_maint(school_id) or public.is_admin(school_id)));
do $$ begin
  if exists (select 1 from information_schema.tables where table_schema = 'storage' and table_name = 'objects') then
    execute 'drop policy if exists docs_ac_read on storage.objects';
    execute $p$create policy docs_ac_read on storage.objects for select to authenticated using (bucket_id = 'docs' and exists (
      select 1 from public.documents d where d.path = objects.name and d.folder = 'Aircraft'
        and (public.is_maint(d.school_id) or public.is_office(d.school_id) or public.is_member(d.school_id))))$p$;
    execute 'drop policy if exists docs_ac_write on storage.objects';
    execute $p$create policy docs_ac_write on storage.objects for insert to authenticated with check (bucket_id = 'docs' and split_part(objects.name, '/', 2) = 'ac'
      and (public.is_maint((split_part(objects.name, '/', 1))::uuid) or public.is_admin((split_part(objects.name, '/', 1))::uuid)))$p$;
    execute 'drop policy if exists docs_ac_delete on storage.objects';
    execute $p$create policy docs_ac_delete on storage.objects for delete to authenticated using (bucket_id = 'docs' and split_part(objects.name, '/', 2) = 'ac' and exists (
      select 1 from public.documents d where d.path = objects.name and d.folder = 'Aircraft' and (public.is_maint(d.school_id) or public.is_admin(d.school_id))))$p$;
  end if;
end $$;
-- maintenance keeps the TCDS number and the equipment list on the airplane (everything else on it stays the owner's)
create or replace function public.aircraft_set_docs(p_id uuid, p_tcds jsonb, p_koel jsonb) returns void
language plpgsql security definer set search_path = public as $$
declare sc uuid;
begin
  select school_id into sc from aircraft where id = p_id; if sc is null then raise exception 'No such airplane'; end if;
  if not (coalesce(public.is_maint(sc), false) or coalesce(public.is_admin(sc), false)) then raise exception 'Not allowed'; end if;
  if p_tcds is not null and (jsonb_typeof(p_tcds) <> 'object' or length(p_tcds::text) > 300) then raise exception 'The TCDS entry is too long'; end if;
  if p_koel is not null and (jsonb_typeof(p_koel) <> 'array' or jsonb_array_length(p_koel) > 300 or length(p_koel::text) > 60000) then raise exception 'The equipment list is too long (300 items at most)'; end if;
  update aircraft set data = data || jsonb_strip_nulls(jsonb_build_object('tcds', p_tcds, 'koel', p_koel)), updated_by = auth.uid(), updated_at = now() where id = p_id;
end $$;
revoke all on function public.aircraft_set_docs(uuid, jsonb, jsonb) from public, anon;
grant execute on function public.aircraft_set_docs(uuid, jsonb, jsonb) to authenticated;

-- Part 54 (2.3): "I paid another way". A student or renter says they paid by Zelle, Venmo, cash and so on; the office
-- confirms it in one tap, which records the payment. Nothing counts as paid until it's confirmed.
create table if not exists public.payment_claims (
  id          uuid primary key default gen_random_uuid(),
  school_id   uuid not null references public.schools(id) on delete cascade,
  student_id  uuid not null references public.students(id) on delete cascade,
  amount      numeric not null check (amount > 0 and amount <= 20000),
  method      text not null check (method in ('cash', 'check', 'zelle', 'venmo', 'paypal', 'bank', 'other')),
  ref         text not null default '' check (char_length(ref) <= 60),
  day         date not null default current_date,
  status      text not null default 'pending' check (status in ('pending', 'confirmed', 'rejected')),
  payment_id  uuid references public.payments(id) on delete set null,
  created_by  uuid default auth.uid(),
  created_at  timestamptz not null default now(),
  decided_by  uuid,
  decided_at  timestamptz
);
alter table public.payment_claims enable row level security;
revoke all on public.payment_claims from anon;
grant select on public.payment_claims to authenticated;
drop policy if exists pc_select on public.payment_claims;
create policy pc_select on public.payment_claims for select to authenticated using (
  public.is_billing(school_id) or coalesce(public.my_student() = student_id, false) or coalesce(public.my_renter_account() = student_id, false));
create or replace function public.payment_claim(p_student uuid, p_amount numeric, p_method text, p_ref text, p_day date) returns uuid
language plpgsql security definer set search_path = public as $$
declare sc uuid; nm text; nid uuid; m record;
begin
  select school_id, name into sc, nm from students where id = p_student; if sc is null then raise exception 'No such account'; end if;
  if not (coalesce(public.my_student() = p_student, false) or coalesce(public.my_renter_account() = p_student, false)) then raise exception 'Not allowed'; end if;
  if p_amount is null or p_amount < 1 or p_amount > 20000 then raise exception 'Enter an amount from $1 to $20,000.'; end if;
  if p_method not in ('cash', 'check', 'zelle', 'venmo', 'paypal', 'bank', 'other') then raise exception 'Pick how you paid.'; end if;
  if (select count(*) from payment_claims where student_id = p_student and status = 'pending') >= 10 then raise exception 'You have 10 payments waiting for the office already.'; end if;
  insert into payment_claims (school_id, student_id, amount, method, ref, day) values (sc, p_student, round(p_amount, 2), p_method, left(coalesce(p_ref, ''), 60),
    least(greatest(coalesce(p_day, current_date), current_date - 60), current_date)) returning id into nid;
  for m in select user_id from members where school_id = sc and role in ('admin', 'office') loop
    perform public.notify(sc, m.user_id, 'payclaim', left(coalesce(nm, 'Someone') || ' says they paid $' || to_char(round(p_amount, 2), 'FM999990.00') || ' by ' || p_method, 160), 'Confirm it under Finances → Payments to confirm.', jsonb_build_object('claim', nid));
  end loop;
  return nid;
end $$;
revoke all on function public.payment_claim(uuid, numeric, text, text, date) from public, anon;
grant execute on function public.payment_claim(uuid, numeric, text, text, date) to authenticated;
create or replace function public.payment_claim_cancel(p_id uuid) returns void
language plpgsql security definer set search_path = public as $$
declare c payment_claims;
begin
  select * into c from payment_claims where id = p_id; if c.id is null or c.status <> 'pending' then raise exception 'That one is already sorted.'; end if;
  if not (c.created_by = auth.uid() or coalesce(public.is_billing(c.school_id), false)) then raise exception 'Not allowed'; end if;
  delete from payment_claims where id = p_id;
end $$;
revoke all on function public.payment_claim_cancel(uuid) from public, anon;
grant execute on function public.payment_claim_cancel(uuid) to authenticated;
-- the office: confirm (records the payment, amount can be corrected) or "not received"
create or replace function public.payment_claim_decide(p_id uuid, p_ok boolean, p_amount numeric) returns uuid
language plpgsql security definer set search_path = public as $$
declare c payment_claims; pid uuid; amt numeric;
begin
  select * into c from payment_claims where id = p_id for update; if c.id is null then raise exception 'No such payment'; end if;
  if not coalesce(public.is_billing(c.school_id), false) then raise exception 'Not allowed'; end if;
  if c.status <> 'pending' then raise exception 'That one is already sorted.'; end if;
  if p_ok then
    amt := round(coalesce(p_amount, c.amount), 2); if amt <= 0 or amt > 20000 then raise exception 'Enter an amount from $0.01 to $20,000.'; end if;
    insert into payments (school_id, student_id, day, amount, method, ref) values (c.school_id, c.student_id, c.day, amt,
      c.method, left(coalesce(nullif(c.ref, ''), 'Confirmed by the office'), 60)) returning id into pid;
    update payment_claims set status = 'confirmed', payment_id = pid, amount = amt, decided_by = auth.uid(), decided_at = now() where id = p_id;
  else
    update payment_claims set status = 'rejected', decided_by = auth.uid(), decided_at = now() where id = p_id;
  end if;
  perform public.notify(c.school_id, coalesce(c.created_by, '00000000-0000-0000-0000-000000000000'::uuid), 'payclaim',
    case when p_ok then 'Your $' || to_char(amt, 'FM999990.00') || ' payment is confirmed' else 'The office couldn''t find your $' || to_char(c.amount, 'FM999990.00') || ' payment' end,
    case when p_ok then 'It''s on your account now.' else 'Check it went through, or talk to the office.' end, jsonb_build_object('claim', p_id));
  return pid;
end $$;
revoke all on function public.payment_claim_decide(uuid, boolean, numeric) from public, anon;
grant execute on function public.payment_claim_decide(uuid, boolean, numeric) to authenticated;

-- Part 55 (2.3): an airplane can be billed as "no airplane charge" (the student's or the owner's own airplane, so only
-- the instructor's time is charged). Everything else about rates is unchanged.
alter table public.rates drop constraint if exists rates_basis_check;
alter table public.rates add constraint rates_basis_check check (basis in ('hobbs', 'tach', 'flat', 'none'));
create or replace function public.charge_booking(p_id uuid) returns void
language plpgsql security definer set search_path = public as $$
declare b bookings; r rates; hrs numeric; billing boolean; sid uuid;
begin
  select * into b from bookings where id = p_id;
  if exists (select 1 from charges where booking_id = p_id and not coalesce(voided, false)) then return; end if;
  billing := coalesce((select (settings->'features'->>'billing')::boolean from schools where id = b.school_id), coalesce((select settings->>'kind' from schools where id = b.school_id), 'full') in ('school', 'full'));
  if not billing then return; end if;
  sid := coalesce(b.student_id, case when b.person_id is not null then public.person_account_int(b.person_id) end);
  if sid is null then return; end if;
  hrs := coalesce(b.hobbs_in - b.hobbs_out, b.tach_in - b.tach_out);
  if b.aircraft_id is not null and hrs is not null then
    select * into r from rates where school_id = b.school_id and kind = 'aircraft' and ref_id = b.aircraft_id;
    if found and r.basis <> 'none' then
      insert into charges (school_id, student_id, booking_id, day, description, qty, rate, amount, created_by)
      values (b.school_id, sid, b.id, (b.starts at time zone 'UTC')::date, left(r.name || ' (' || case r.basis when 'tach' then 'tach' when 'flat' then 'flat' else 'Hobbs' end || ')', 120),
        case when r.basis = 'flat' then 1 when r.basis = 'tach' and b.tach_in is not null then b.tach_in - b.tach_out else hrs end, r.per_hour,
        round(r.per_hour * case when r.basis = 'flat' then 1 when r.basis = 'tach' and b.tach_in is not null then b.tach_in - b.tach_out else hrs end, 2), auth.uid());
    end if;
  end if;
  if b.instructor_id is not null and coalesce(b.instr_hours, 0) > 0 then
    select * into r from rates where school_id = b.school_id and kind = 'instructor' and ref_id = b.instructor_id;
    if not found then select * into r from rates where school_id = b.school_id and kind = 'instructor' and ref_id is null; end if;
    if found then
      insert into charges (school_id, student_id, booking_id, day, description, qty, rate, amount, created_by)
      values (b.school_id, sid, b.id, (b.starts at time zone 'UTC')::date, left('Instruction: ' || r.name, 120), b.instr_hours, r.per_hour, round(r.per_hour * b.instr_hours, 2), auth.uid());
    end if;
  end if;
end $$;
revoke all on function public.charge_booking(uuid) from public, anon, authenticated;
-- how a school handles independent students: billed privately by the instructor, through the school, or either
alter table public.schools drop constraint if exists schools_indepbill_ok;
alter table public.schools add constraint schools_indepbill_ok check (settings->'indepBill' is null or settings->>'indepBill' in ('off', 'own', 'school', 'both'));

-- Part 56 (2.3): students say when they can fly, mark time they're away, and ask for a lesson. Their instructors and
-- the office see it when they book. A lesson request is an ordinary request (kind 'lesson') with the times in meta.
create table if not exists public.student_avail (
  student_id uuid primary key references public.students(id) on delete cascade,
  school_id  uuid not null references public.schools(id) on delete cascade,
  days       jsonb not null default '{}'::jsonb check (jsonb_typeof(days) = 'object' and length(days::text) <= 400),
  note       text not null default '' check (char_length(note) <= 200),
  updated_by uuid default auth.uid(),
  updated_at timestamptz not null default now()
);
create table if not exists public.student_away (
  id         uuid primary key default gen_random_uuid(),
  school_id  uuid not null references public.schools(id) on delete cascade,
  student_id uuid not null references public.students(id) on delete cascade,
  starts     date not null,
  ends       date not null,
  note       text not null default '' check (char_length(note) <= 120),
  created_by uuid default auth.uid(),
  created_at timestamptz not null default now(),
  check (ends >= starts and ends - starts <= 366)
);
create index if not exists student_away_idx on public.student_away (student_id, ends);
alter table public.student_avail enable row level security;
alter table public.student_away enable row level security;
revoke all on public.student_avail, public.student_away from anon;
grant select on public.student_avail, public.student_away to authenticated;
drop policy if exists sav_select on public.student_avail;
create policy sav_select on public.student_avail for select to authenticated using (
  coalesce(public.my_student() = student_id, false) or public.can_see_student(student_id) or public.is_office(school_id));
drop policy if exists saw_select on public.student_away;
create policy saw_select on public.student_away for select to authenticated using (
  coalesce(public.my_student() = student_id, false) or public.can_see_student(student_id) or public.is_office(school_id));
-- the student, their instructors or the office
create or replace function public.student_sched_ok(p_student uuid) returns uuid
language plpgsql stable security definer set search_path = public as $$
declare sc uuid;
begin
  select school_id into sc from students where id = p_student; if sc is null then raise exception 'No such student'; end if;
  if not (coalesce(public.my_student() = p_student, false) or public.can_see_student(p_student) or public.is_office(sc)) then raise exception 'Not allowed'; end if;
  return sc;
end $$;
revoke all on function public.student_sched_ok(uuid) from public, anon, authenticated;
create or replace function public.set_student_avail(p_student uuid, p_days jsonb, p_note text) returns void
language plpgsql security definer set search_path = public as $$
declare sc uuid := public.student_sched_ok(p_student); k text; v jsonb;
begin
  if jsonb_typeof(p_days) <> 'object' then raise exception 'Pick the times'; end if;
  for k, v in select * from jsonb_each(p_days) loop
    if k !~ '^[0-6]$' or jsonb_typeof(v) <> 'array' or exists (select 1 from jsonb_array_elements_text(v) x where x not in ('am', 'pm', 'eve')) then raise exception 'Pick the times'; end if;
  end loop;
  insert into student_avail (student_id, school_id, days, note) values (p_student, sc, p_days, left(trim(coalesce(p_note, '')), 200))
    on conflict (student_id) do update set days = excluded.days, note = excluded.note, updated_by = auth.uid(), updated_at = now();
end $$;
revoke all on function public.set_student_avail(uuid, jsonb, text) from public, anon;
grant execute on function public.set_student_avail(uuid, jsonb, text) to authenticated;
create or replace function public.add_student_away(p_student uuid, p_from date, p_to date, p_note text) returns uuid
language plpgsql security definer set search_path = public as $$
declare sc uuid := public.student_sched_ok(p_student); nid uuid; nm text; ins uuid;
begin
  if p_from is null or p_to is null or p_to < p_from then raise exception 'The last day can''t be before the first.'; end if;
  if p_to - p_from > 366 then raise exception 'A year at most.'; end if;
  if p_to < current_date then raise exception 'Those days have passed.'; end if;
  if (select count(*) from student_away where student_id = p_student and ends >= current_date) >= 20 then raise exception 'Twenty time-off entries at most.'; end if;
  insert into student_away (school_id, student_id, starts, ends, note) values (sc, p_student, p_from, p_to, left(trim(coalesce(p_note, '')), 120)) returning id into nid;
  if coalesce(public.my_student() = p_student, false) then
    select name, created_by into nm, ins from students where id = p_student;
    perform public.notify(sc, ins, 'timeoff', coalesce(nm, 'Your student') || ' is away ' || to_char(p_from, 'Mon DD') || case when p_to > p_from then '–' || to_char(p_to, 'Mon DD') else '' end,
      left(coalesce(p_note, ''), 300), jsonb_build_object('student', p_student));
  end if;
  return nid;
end $$;
revoke all on function public.add_student_away(uuid, date, date, text) from public, anon;
grant execute on function public.add_student_away(uuid, date, date, text) to authenticated;
create or replace function public.remove_student_away(p_id uuid) returns void
language plpgsql security definer set search_path = public as $$
declare a student_away;
begin
  select * into a from student_away where id = p_id; if a.id is null then return; end if;
  perform public.student_sched_ok(a.student_id); delete from student_away where id = p_id;
end $$;
revoke all on function public.remove_student_away(uuid) from public, anon;
grant execute on function public.remove_student_away(uuid) to authenticated;
-- asking for a lesson: up to six preferred times; goes to their instructor and the office
alter table public.requests drop constraint if exists requests_kind_check;
alter table public.requests add constraint requests_kind_check check (kind in ('reschedule', 'cancel', 'instructor', 'records', 'billing', 'question', 'squawk', 'other', 'approval', 'cfi', 'handoff', 'lesson'));
create or replace function public.request_lesson(p_slots jsonb, p_note text) returns uuid
language plpgsql security definer set search_path = public as $$
declare sid uuid := public.my_student(); st students; rid uuid; s jsonb; txt text := ''; m record;
begin
  if sid is null then raise exception 'Not allowed'; end if;
  select * into st from students where id = sid;
  if jsonb_typeof(p_slots) <> 'array' or jsonb_array_length(p_slots) < 1 or jsonb_array_length(p_slots) > 6 then raise exception 'Pick one to six times that work for you.'; end if;
  for s in select * from jsonb_array_elements(p_slots) loop
    if jsonb_typeof(s) <> 'object' or (s->>'day') !~ '^\d{4}-\d{2}-\d{2}$' or coalesce(s->>'part', '') not in ('am', 'pm', 'eve', 'any') then raise exception 'Pick the times again.'; end if;
    if (s->>'day')::date < current_date or (s->>'day')::date > current_date + 120 then raise exception 'Pick days in the next four months.'; end if;
    txt := txt || case when txt = '' then '' else ', ' end || to_char((s->>'day')::date, 'Dy Mon DD') || ' ' || case s->>'part' when 'am' then 'morning' when 'pm' then 'afternoon' when 'eve' then 'evening' else 'any time' end;
  end loop;
  if (select count(*) from requests where from_user = auth.uid() and created_at > now() - interval '1 hour') >= 20 then raise exception 'That''s a lot of requests in an hour. Try again a little later.'; end if;
  insert into requests (school_id, kind, student_id, to_role, to_user, note, meta)
    values (st.school_id, 'lesson', sid, 'instructor', st.created_by, left(trim('Can fly: ' || txt || case when coalesce(trim(p_note), '') <> '' then '. ' || trim(p_note) else '' end), 1000), jsonb_build_object('slots', p_slots))
    returning id into rid;
  for m in select user_id from members where school_id = st.school_id and active and (user_id = st.created_by or role in ('admin', 'office')) loop
    perform public.notify(st.school_id, m.user_id, 'request', st.name || ' asked for a lesson', left(txt, 300), jsonb_build_object('request', rid));
  end loop;
  return rid;
end $$;
revoke all on function public.request_lesson(jsonb, text) from public, anon;
grant execute on function public.request_lesson(jsonb, text) to authenticated;

-- Part 57 (2.3): the owner's settings for student lesson times (settings.stuSched): which parts students use, who gets
-- lesson requests, how far ahead, how many times, who hears about time off and whether it needs approval, whether every
-- instructor sees students' times, and the start time of morning, afternoon and evening.
alter table public.schools drop constraint if exists schools_stusched_ok;
alter table public.schools add constraint schools_stusched_ok check (settings->'stuSched' is null or (jsonb_typeof(settings->'stuSched') = 'object' and length((settings->'stuSched')::text) <= 600
  and coalesce(settings->'stuSched'->>'reqTo', 'both') in ('both', 'instructor', 'office') and coalesce(settings->'stuSched'->>'awayTell', 'instructor') in ('instructor', 'both')));
create or replace function public.sched_rules(p_school uuid) returns jsonb
language sql stable security definer set search_path = public as $$
  select jsonb_build_object('avail', true, 'away', true, 'request', true, 'reqTo', 'both', 'ahead', 120, 'maxTimes', 6, 'awayTell', 'instructor', 'awayApprove', false, 'seeAll', false,
    'parts', jsonb_build_object('am', '08:00', 'pm', '13:00', 'eve', '17:00'))
    || coalesce((select case when jsonb_typeof(settings->'stuSched') = 'object' then settings->'stuSched' end from schools where id = p_school), '{}'::jsonb)
    || case when (select coalesce(settings->>'kind', '') = 'cfi' or coalesce((settings->>'personal')::boolean, false) from schools where id = p_school) then jsonb_build_object('reqTo', 'instructor', 'awayTell', 'instructor', 'seeAll', false) else '{}'::jsonb end;
$$;
revoke all on function public.sched_rules(uuid) from public, anon;
grant execute on function public.sched_rules(uuid) to authenticated;  -- policies call it; it only says how the school runs lesson times
-- the student app reads its school's rules
create or replace function public.my_sched_rules() returns jsonb
language sql stable security definer set search_path = public as $$ select public.sched_rules(public.student_school()); $$;
revoke all on function public.my_sched_rules() from public, anon;
grant execute on function public.my_sched_rules() to authenticated;
alter table public.student_away add column if not exists status text not null default 'approved' check (status in ('approved', 'pending', 'declined'));
alter table public.student_away add column if not exists decided_by uuid;
alter table public.student_away add column if not exists decided_at timestamptz;
drop policy if exists sav_select on public.student_avail;
create policy sav_select on public.student_avail for select to authenticated using (
  coalesce(public.my_student() = student_id, false) or public.can_see_student(student_id) or public.is_office(school_id)
  or (public.is_member(school_id) and coalesce((public.sched_rules(school_id)->>'seeAll')::boolean, false)));
drop policy if exists saw_select on public.student_away;
create policy saw_select on public.student_away for select to authenticated using (
  coalesce(public.my_student() = student_id, false) or public.can_see_student(student_id) or public.is_office(school_id)
  or (public.is_member(school_id) and coalesce((public.sched_rules(school_id)->>'seeAll')::boolean, false)));
create or replace function public.set_student_avail(p_student uuid, p_days jsonb, p_note text) returns void
language plpgsql security definer set search_path = public as $$
declare sc uuid := public.student_sched_ok(p_student); k text; v jsonb;
begin
  if coalesce(public.my_student() = p_student, false) and not coalesce((public.sched_rules(sc)->>'avail')::boolean, true) then raise exception 'Your school doesn''t use this.'; end if;
  if jsonb_typeof(p_days) <> 'object' then raise exception 'Pick the times'; end if;
  for k, v in select * from jsonb_each(p_days) loop
    if k !~ '^[0-6]$' or jsonb_typeof(v) <> 'array' or exists (select 1 from jsonb_array_elements_text(v) x where x not in ('am', 'pm', 'eve')) then raise exception 'Pick the times'; end if;
  end loop;
  insert into student_avail (student_id, school_id, days, note) values (p_student, sc, p_days, left(trim(coalesce(p_note, '')), 200))
    on conflict (student_id) do update set days = excluded.days, note = excluded.note, updated_by = auth.uid(), updated_at = now();
end $$;
create or replace function public.add_student_away(p_student uuid, p_from date, p_to date, p_note text) returns uuid
language plpgsql security definer set search_path = public as $$
declare sc uuid := public.student_sched_ok(p_student); nid uuid; nm text; ins uuid; r jsonb := public.sched_rules(sc); mine boolean := coalesce(public.my_student() = p_student, false);
  pend boolean; ttl text; m record;
begin
  if mine and not coalesce((r->>'away')::boolean, true) then raise exception 'Your school doesn''t use this.'; end if;
  if p_from is null or p_to is null or p_to < p_from then raise exception 'The last day can''t be before the first.'; end if;
  if p_to - p_from > 366 then raise exception 'A year at most.'; end if;
  if p_to < current_date then raise exception 'Those days have passed.'; end if;
  if (select count(*) from student_away where student_id = p_student and ends >= current_date) >= 20 then raise exception 'Twenty time-off entries at most.'; end if;
  pend := mine and coalesce((r->>'awayApprove')::boolean, false);
  insert into student_away (school_id, student_id, starts, ends, note, status) values (sc, p_student, p_from, p_to, left(trim(coalesce(p_note, '')), 120), case when pend then 'pending' else 'approved' end) returning id into nid;
  if mine then
    select name, created_by into nm, ins from students where id = p_student;
    ttl := coalesce(nm, 'Your student') || case when pend then ' asks for time off ' else ' is away ' end || to_char(p_from, 'Mon DD') || case when p_to > p_from then '–' || to_char(p_to, 'Mon DD') else '' end;
    perform public.notify(sc, ins, 'timeoff', ttl, left(coalesce(p_note, ''), 300), jsonb_build_object('student', p_student, 'away', nid));
    if r->>'awayTell' = 'both' then
      for m in select user_id from members where school_id = sc and active and role in ('admin', 'office') and user_id is distinct from ins loop
        perform public.notify(sc, m.user_id, 'timeoff', ttl, left(coalesce(p_note, ''), 300), jsonb_build_object('student', p_student, 'away', nid));
      end loop;
    end if;
  end if;
  return nid;
end $$;
-- their instructor or the office says yes or no to time off that needs approval; the student is told
create or replace function public.decide_student_away(p_id uuid, p_ok boolean) returns void
language plpgsql security definer set search_path = public as $$
declare a student_away; u uuid;
begin
  select * into a from student_away where id = p_id for update; if a.id is null then raise exception 'No such time off'; end if;
  if coalesce(public.my_student() = a.student_id, false) or not (public.can_see_student(a.student_id) or public.is_office(a.school_id)) then raise exception 'Not allowed'; end if;
  if a.status <> 'pending' then raise exception 'That one is already decided.'; end if;
  update student_away set status = case when p_ok then 'approved' else 'declined' end, decided_by = auth.uid(), decided_at = now() where id = p_id;
  select user_id into u from student_accounts where student_id = a.student_id limit 1;
  perform public.notify(a.school_id, u, 'timeoff', case when p_ok then 'Time off approved: ' else 'Time off declined: ' end || to_char(a.starts, 'Mon DD') || case when a.ends > a.starts then '–' || to_char(a.ends, 'Mon DD') else '' end,
    case when p_ok then 'It''s on the schedule.' else 'Talk to your instructor about it.' end, jsonb_build_object('away', p_id));
end $$;
revoke all on function public.decide_student_away(uuid, boolean) from public, anon;
grant execute on function public.decide_student_away(uuid, boolean) to authenticated;
create or replace function public.request_lesson(p_slots jsonb, p_note text) returns uuid
language plpgsql security definer set search_path = public as $$
declare sid uuid := public.my_student(); st students; rid uuid; s jsonb; txt text := ''; m record; r jsonb; ahead int; mx int; dest text;
begin
  if sid is null then raise exception 'Not allowed'; end if;
  select * into st from students where id = sid; r := public.sched_rules(st.school_id);
  if not coalesce((r->>'request')::boolean, true) then raise exception 'Your school doesn''t take lesson requests in the app.'; end if;
  ahead := least(greatest(coalesce((r->>'ahead')::int, 120), 1), 365); mx := least(greatest(coalesce((r->>'maxTimes')::int, 6), 1), 6); dest := coalesce(r->>'reqTo', 'both');
  if jsonb_typeof(p_slots) <> 'array' or jsonb_array_length(p_slots) < 1 or jsonb_array_length(p_slots) > mx then raise exception 'Pick one to % times that work for you.', mx; end if;
  for s in select * from jsonb_array_elements(p_slots) loop
    if jsonb_typeof(s) <> 'object' or (s->>'day') !~ '^\d{4}-\d{2}-\d{2}$' or coalesce(s->>'part', '') not in ('am', 'pm', 'eve', 'any') then raise exception 'Pick the times again.'; end if;
    if (s->>'day')::date < current_date or (s->>'day')::date > current_date + ahead then raise exception 'Pick days in the next % days.', ahead; end if;
    txt := txt || case when txt = '' then '' else ', ' end || to_char((s->>'day')::date, 'Dy Mon DD') || ' ' || case s->>'part' when 'am' then 'morning' when 'pm' then 'afternoon' when 'eve' then 'evening' else 'any time' end;
  end loop;
  if (select count(*) from requests where from_user = auth.uid() and created_at > now() - interval '1 hour') >= 20 then raise exception 'That''s a lot of requests in an hour. Try again a little later.'; end if;
  insert into requests (school_id, kind, student_id, to_role, to_user, note, meta)
    values (st.school_id, 'lesson', sid, case when dest = 'office' then 'office' else 'instructor' end, case when dest = 'office' then null else st.created_by end,
      left(trim('Can fly: ' || txt || case when coalesce(trim(p_note), '') <> '' then '. ' || trim(p_note) else '' end), 1000), jsonb_build_object('slots', p_slots))
    returning id into rid;
  for m in select user_id from members where school_id = st.school_id and active and ((dest <> 'office' and user_id = st.created_by) or (dest <> 'instructor' and role in ('admin', 'office'))) loop
    perform public.notify(st.school_id, m.user_id, 'request', st.name || ' asked for a lesson', left(txt, 300), jsonb_build_object('request', rid));
  end loop;
  if not exists (select 1 from notifications where ref->>'request' = rid::text) then
    for m in select user_id from members where school_id = st.school_id and active and role = 'admin' loop
      perform public.notify(st.school_id, m.user_id, 'request', st.name || ' asked for a lesson', left(txt, 300), jsonb_build_object('request', rid));
    end loop;
  end if;
  return rid;
end $$;

-- Part 58 (2.3): each document has a type, so students can find the POH, checklists, study material and so on
alter table public.documents add column if not exists kind text;
alter table public.documents drop constraint if exists documents_kind_check;
alter table public.documents add constraint documents_kind_check check (kind is null or kind in ('poh', 'checklist', 'study', 'regs', 'chart', 'form', 'other'));


-- Part 59 (2.3): usual flying times can be exact hours ("08:00-16:00"), not just morning, afternoon or evening
create or replace function public.set_student_avail(p_student uuid, p_days jsonb, p_note text) returns void
language plpgsql security definer set search_path = public as $$
declare sc uuid := public.student_sched_ok(p_student); k text; v jsonb;
begin
  if jsonb_typeof(p_days) <> 'object' then raise exception 'Pick the times'; end if;
  for k, v in select * from jsonb_each(p_days) loop
    if k !~ '^[0-6]$' or jsonb_typeof(v) <> 'array' or jsonb_array_length(v) > 6 or exists (select 1 from jsonb_array_elements_text(v) x
        where x not in ('am', 'pm', 'eve') and not (x ~ '^([01][0-9]|2[0-3]):[0-5][0-9]-([01][0-9]|2[0-3]):[0-5][0-9]$' and substr(x, 7) > substr(x, 1, 5))) then
      raise exception 'Pick the times'; end if;
  end loop;
  insert into student_avail (student_id, school_id, days, note) values (p_student, sc, p_days, left(trim(coalesce(p_note, '')), 200))
    on conflict (student_id) do update set days = excluded.days, note = excluded.note, updated_by = auth.uid(), updated_at = now();
end $$;
revoke all on function public.set_student_avail(uuid, jsonb, text) from public, anon;
grant execute on function public.set_student_avail(uuid, jsonb, text) to authenticated;

-- Part 60 (2.3): the owner can let a renter see which instructor is in each airplane (off by default: renters see only "Booked")
alter table public.people add column if not exists see_ins boolean not null default false;
create or replace function public.people_see_ins_guard() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if new.see_ins is distinct from old.see_ins and not public.is_admin(new.school_id) then raise exception 'Only the owner decides who sees instructors on the schedule'; end if;
  return new;
end $$;
drop trigger if exists people_see_ins_guard on public.people;
create trigger people_see_ins_guard before update on public.people for each row execute function public.people_see_ins_guard();
drop function if exists public.renter_busy(date, date);
create or replace function public.renter_busy(p_from date, p_to date) returns table (aircraft_id uuid, starts timestamptz, ends timestamptz, mine boolean, booking_id uuid, hold boolean, ins text)
language plpgsql stable security definer set search_path = public as $$
declare sc uuid := public.renter_school(); me uuid := public.my_person(); see boolean;
begin
  if sc is null then raise exception 'Not allowed'; end if;
  if p_to < p_from or p_to - p_from > 62 then raise exception 'Pick up to two months at a time'; end if;
  select coalesce(p.see_ins, false) into see from people p where p.id = me;
  return query
    select b.aircraft_id, b.starts, b.ends, b.person_id = me and b.kind = 'rental', case when b.person_id = me and b.kind = 'rental' then b.id end, false,
        case when coalesce(see, false) and b.instructor_id is not null and not (b.person_id = me and b.kind = 'rental')
          then (select coalesce(nullif(m.display_name, ''), 'An instructor') from members m where m.school_id = sc and m.user_id = b.instructor_id limit 1) end
      from bookings b where b.school_id = sc and b.aircraft_id is not null and b.status in ('booked', 'done') and b.starts < (p_to + 1)::timestamptz and b.ends > p_from::timestamptz
        and (b.aircraft_id in (select f.aircraft_id from public.renter_fleet() f) or (b.person_id = me and b.kind = 'rental'))
    union all
    select h.aircraft_id, greatest(h.starts, p_from)::timestamptz, (least(coalesce(h.ends, p_to), p_to) + 1)::timestamptz, false, null::uuid, true, null::text
      from aircraft_holds h where h.school_id = sc and not h.lifted and h.starts <= p_to and (h.ends is null or h.ends >= p_from) and h.aircraft_id in (select f.aircraft_id from public.renter_fleet() f);
end $$;
revoke all on function public.renter_busy(date, date) from public, anon;
grant execute on function public.renter_busy(date, date) to authenticated;

-- Part 61 (2.3): renters keep a logbook like students. Flights they log themselves count at once (they're licensed:
-- nobody signs them off). A line can also add landings, night and remarks to one of their rentals (booking_id).
-- Their earlier flight time is kept as totals. And renters read their own bills and payments, like students.
create or replace function public.renter_log_hrs_ok(h jsonb) returns boolean
language plpgsql immutable as $$
declare k text; v numeric; tot numeric;
begin
  if jsonb_typeof(h) <> 'object' then return false; end if;
  for k in select jsonb_object_keys(h) loop
    if k not in ('total', 'pic', 'dual', 'xc', 'night', 'inst', 'act', 'ldg', 'nldg', 'appr', 'hold', 'track') then return false; end if;
    if jsonb_typeof(h->k) <> 'number' then return false; end if;
    v := (h->>k)::numeric;
    if v < 0 or (k in ('ldg', 'nldg', 'appr') and (v > 99 or v <> trunc(v))) or (k in ('hold', 'track') and v not in (0, 1)) or (k not in ('ldg', 'nldg', 'appr', 'hold', 'track') and v > 24) then return false; end if;
  end loop;
  tot := coalesce((h->>'total')::numeric, 0);
  foreach k in array array['pic', 'dual', 'xc', 'night', 'inst', 'act'] loop
    if tot > 0 and coalesce((h->>k)::numeric, 0) > tot + 0.05 then return false; end if;
  end loop;
  return true;
end $$;
create table if not exists public.renter_log (
  id          uuid primary key default gen_random_uuid(),
  person_id   uuid not null references public.people(id) on delete cascade,
  school_id   uuid not null references public.schools(id) on delete cascade,
  booking_id  uuid references public.bookings(id) on delete cascade,
  day         date not null check (day >= date '1950-01-01'),
  aircraft    text not null default '' check (char_length(aircraft) <= 40),
  hrs         jsonb not null default '{}'::jsonb check (length(hrs::text) <= 600 and public.renter_log_hrs_ok(hrs)),
  remarks     text not null default '' check (char_length(remarks) <= 300),
  created_at  timestamptz not null default now(),
  check (booking_id is not null or coalesce((hrs->>'total')::numeric, 0) > 0)
);
create unique index if not exists renter_log_booking_uq on public.renter_log (person_id, booking_id) where booking_id is not null;
create index if not exists renter_log_person_idx on public.renter_log (person_id, day desc);
alter table public.renter_log enable row level security;
revoke all on public.renter_log from anon;
grant select, insert, update, delete on public.renter_log to authenticated;
drop policy if exists rl_select on public.renter_log;
drop policy if exists rl_insert on public.renter_log;
drop policy if exists rl_update on public.renter_log;
drop policy if exists rl_delete on public.renter_log;
create policy rl_select on public.renter_log for select to authenticated using (person_id = public.my_person() or public.is_office(school_id));
create policy rl_insert on public.renter_log for insert to authenticated with check (person_id = public.my_person() and school_id = public.renter_school() and day <= current_date + 1
  and (booking_id is null or exists (select 1 from bookings b where b.id = booking_id and b.person_id = public.my_person() and b.kind = 'rental')));
create policy rl_update on public.renter_log for update to authenticated using (person_id = public.my_person()) with check (person_id = public.my_person() and school_id = public.renter_school() and day <= current_date + 1
  and (booking_id is null or exists (select 1 from bookings b where b.id = booking_id and b.person_id = public.my_person() and b.kind = 'rental')));
create policy rl_delete on public.renter_log for delete to authenticated using (person_id = public.my_person());
create table if not exists public.renter_prior (
  person_id  uuid primary key references public.people(id) on delete cascade,
  school_id  uuid not null references public.schools(id) on delete cascade,
  data       jsonb not null default '{}'::jsonb check (public.prior_ok(data)),
  updated_at timestamptz not null default now()
);
alter table public.renter_prior enable row level security;
revoke all on public.renter_prior from anon;
grant select, insert, update on public.renter_prior to authenticated;
drop policy if exists rp_select on public.renter_prior;
drop policy if exists rp_insert on public.renter_prior;
drop policy if exists rp_update on public.renter_prior;
create policy rp_select on public.renter_prior for select to authenticated using (person_id = public.my_person() or public.is_office(school_id));
create policy rp_insert on public.renter_prior for insert to authenticated with check (person_id = public.my_person() and school_id = public.renter_school());
create policy rp_update on public.renter_prior for update to authenticated using (person_id = public.my_person()) with check (person_id = public.my_person() and school_id = public.renter_school());
drop policy if exists ch_select_renter on public.charges;
drop policy if exists pm_select_renter on public.payments;
create policy ch_select_renter on public.charges for select to authenticated using (student_id = public.my_renter_account());
create policy pm_select_renter on public.payments for select to authenticated using (student_id = public.my_renter_account());

-- Part 62 (2.3): renters ask the office (billing or a question), like students. And renters close out a rental like
-- an instructor: before takeoff they save the Hobbs and tach out (confirm the airplane's last numbers or type new
-- ones), after landing the numbers in. Finishing opens once the rental has started, not only near its end.
create or replace function public.make_request(p_school uuid, p_kind text, p_note text, p_student uuid, p_booking uuid, p_via text, p_name text, p_to text) returns uuid
language plpgsql security definer set search_path = public as $$
declare rid uuid; staff boolean; sid uuid := p_student; who text; dest text := coalesce(nullif(p_to, ''), 'office'); m record; st students;
begin
  if auth.uid() is null then raise exception 'Not allowed'; end if;
  staff := public.is_staff(p_school);
  if not staff and p_school is not null and p_school = public.renter_school() and public.student_school() is distinct from p_school then
    -- a renter: their billing account (if any) on the request, their own name, to the office
    sid := public.my_renter_account();
    if p_kind not in ('billing', 'question', 'other') then raise exception 'Renters can ask about billing or ask a question.'; end if;
    p_via := 'app'; p_name := coalesce((select name from people where id = public.my_person()), ''); dest := 'office';
    if p_booking is not null then raise exception 'Not allowed'; end if;
  elsif not staff then
    if p_school is distinct from public.student_school() then raise exception 'Not allowed'; end if;
    sid := public.my_student();
    if p_kind = 'squawk' then raise exception 'Tell your instructor or the office about a squawk.'; end if;
    p_via := 'app'; p_name := '';
    if p_kind = 'instructor' then dest := 'chief'; elsif dest = 'chief' then dest := 'office'; end if;
  end if;
  if sid is not null and not exists (select 1 from students where id = sid and school_id = p_school) then raise exception 'Not allowed'; end if;
  if p_booking is not null and not exists (select 1 from bookings where id = p_booking and school_id = p_school and (staff or student_id = sid)) then raise exception 'Not allowed'; end if;
  if char_length(trim(coalesce(p_note, ''))) < 2 and p_kind in ('question', 'other', 'billing', 'squawk') then raise exception 'Say what it''s about in a few words.'; end if;
  if (select count(*) from requests where from_user = auth.uid() and created_at > now() - interval '1 hour') >= 20 then raise exception 'That''s a lot of requests in an hour. Try again a little later.'; end if;
  insert into requests (school_id, kind, student_id, booking_id, from_name, via, to_role, note)
    values (p_school, p_kind, sid, p_booking, left(trim(coalesce(p_name, '')), 80), coalesce(nullif(p_via, ''), 'app'), dest, left(trim(coalesce(p_note, '')), 1000))
    returning id into rid;
  select * into st from students where id = sid;
  who := coalesce(nullif(trim(p_name), ''), st.name, (select display_name from members where user_id = auth.uid() and school_id = p_school limit 1), 'Someone');
  for m in select user_id from members where school_id = p_school and active and (
      (dest = 'office' and role in ('admin', 'office')) or (dest = 'chief' and (can_edit_syllabus or role = 'admin')) or (dest = 'instructor' and user_id = st.created_by)) loop
    perform public.notify(p_school, m.user_id, 'request', who || ': ' || case p_kind when 'reschedule' then 'reschedule' when 'cancel' then 'cancel a flight' when 'instructor' then 'change of instructor'
      when 'records' then 'copy of records' when 'billing' then 'billing question' when 'squawk' then 'squawk' when 'question' then 'question' else 'request' end, left(coalesce(p_note, ''), 300), jsonb_build_object('request', rid));
  end loop;
  -- nobody matched (no instructor on file, nobody in the office): the owners get it
  if not exists (select 1 from notifications where ref->>'request' = rid::text) then
    for m in select user_id from members where school_id = p_school and active and role = 'admin' loop
      perform public.notify(p_school, m.user_id, 'request', who || ': request', left(coalesce(p_note, ''), 300), jsonb_build_object('request', rid));
    end loop;
  end if;
  return rid;
end $$;
-- the meters for one of my rentals: what I saved, and where the airplane's last flight ended
create or replace function public.renter_meters(p_id uuid) returns jsonb
language plpgsql stable security definer set search_path = public as $$
declare b bookings; me uuid := public.my_person(); l record;
begin
  select * into b from bookings where id = p_id;
  if not found or me is null or b.person_id is distinct from me or b.kind <> 'rental' or b.school_id is distinct from public.renter_school() then raise exception 'Not allowed'; end if;
  select x.hobbs_in, x.tach_in into l from bookings x where x.aircraft_id = b.aircraft_id and x.id <> b.id and x.status = 'done' and x.starts < b.starts and (x.hobbs_in is not null or x.tach_in is not null) order by x.starts desc limit 1;
  return jsonb_build_object('hobbs_out', b.hobbs_out, 'tach_out', b.tach_out, 'status', b.status, 'last_hobbs', l.hobbs_in, 'last_tach', l.tach_in);
end $$;
revoke all on function public.renter_meters(uuid) from public, anon;
grant execute on function public.renter_meters(uuid) to authenticated;
-- before takeoff: save the out numbers (from 2 hours before the rental)
create or replace function public.renter_start_booking(p_id uuid, p_hobbs_out numeric, p_tach_out numeric) returns void
language plpgsql security definer set search_path = public as $$
declare b bookings; me uuid := public.my_person();
begin
  select * into b from bookings where id = p_id for update;
  if not found or me is null or b.person_id is distinct from me or b.kind <> 'rental' or b.school_id is distinct from public.renter_school() then raise exception 'Not allowed'; end if;
  if b.status <> 'booked' then raise exception 'That rental is already finished.'; end if;
  if b.starts > now() + interval '2 hours' then raise exception 'You can enter the out numbers from 2 hours before your rental.'; end if;
  if p_hobbs_out is null then raise exception 'Enter the Hobbs out.'; end if;
  if p_hobbs_out < 0 or p_hobbs_out > 99999 or (p_tach_out is not null and (p_tach_out < 0 or p_tach_out > 99999)) then raise exception 'Check the numbers.'; end if;
  perform set_config('ckr.hobbs', 'on', true);
  update bookings set hobbs_out = p_hobbs_out, tach_out = p_tach_out where id = p_id;
  perform set_config('ckr.hobbs', '', true);
end $$;
revoke all on function public.renter_start_booking(uuid, numeric, numeric) from public, anon;
grant execute on function public.renter_start_booking(uuid, numeric, numeric) to authenticated;

-- finishing: once the rental has started, with the out numbers saved before takeoff if none are sent
create or replace function public.renter_finish_booking(p_id uuid, p_hobbs_out numeric, p_hobbs_in numeric, p_tach_out numeric, p_tach_in numeric, p_squawk text) returns void
language plpgsql security definer set search_path = public as $$
declare b bookings; me uuid := public.my_person(); m record; nm text;
begin
  select * into b from bookings where id = p_id for update;
  if not found or b.person_id is distinct from me or me is null or b.school_id is distinct from public.renter_school() then raise exception 'Not allowed'; end if;
  if b.status <> 'booked' then raise exception 'That rental is already finished.'; end if;
  if b.starts > now() then raise exception 'Finish it after you land.'; end if;
  p_hobbs_out := coalesce(p_hobbs_out, b.hobbs_out); p_tach_out := coalesce(p_tach_out, case when p_tach_in is not null then b.tach_out end);
  if p_hobbs_out is null or p_hobbs_in is null then raise exception 'Enter the Hobbs out and in.'; end if;
  if (p_tach_out is null) <> (p_tach_in is null) then raise exception 'Enter both tach numbers, or neither.'; end if;
  if p_hobbs_in < p_hobbs_out or p_tach_in < p_tach_out then raise exception 'The "in" number can''t be lower than the "out" number.'; end if;
  if p_hobbs_in - p_hobbs_out > 24 or p_tach_in - p_tach_out > 24 then raise exception 'That''s more than 24 hours. Check the numbers.'; end if;
  perform set_config('ckr.hobbs', 'on', true);
  update bookings set status = 'done', hobbs_out = p_hobbs_out, hobbs_in = p_hobbs_in, tach_out = p_tach_out, tach_in = p_tach_in, instr_hours = 0,
    completed_by = auth.uid(), completed_at = now(), hobbs_checked_at = null, hobbs_checked_by = null where id = p_id;
  perform set_config('ckr.hobbs', '', true);
  select name into nm from people where id = me;
  if char_length(trim(coalesce(p_squawk, ''))) >= 3 and b.aircraft_id is not null then
    insert into squawks (school_id, aircraft_id, text, reported_by) values (b.school_id, b.aircraft_id, left(trim(p_squawk), 500), auth.uid());
  end if;
  for m in select user_id from members where school_id = b.school_id and active and role in ('admin', 'office', 'maintenance') loop
    if char_length(trim(coalesce(p_squawk, ''))) >= 3 or m.user_id is not null then
      perform public.notify(b.school_id, m.user_id, 'hobbs', coalesce(nm, 'A renter') || ' finished a rental', case when char_length(trim(coalesce(p_squawk, ''))) >= 3 then 'Squawk: ' || left(trim(p_squawk), 200) else 'Hobbs ' || p_hobbs_out || '–' || p_hobbs_in || ' to check' end, jsonb_build_object('booking', b.id));
    end if;
  end loop;
end $$;

-- Part 63 (2.3): (1) who each document is for, chosen when it's added: everyone (students and renters: POH, weight and
-- balance), all students, all renters, or staff only; an instructor's own library goes to their students or stays theirs.
-- Renters never see student documents, students never see renter documents. (2) Renters keep their flight review and
-- endorsements (complex, high-performance, tailwheel...). They can type them in, ask an instructor at the school to sign,
-- or an instructor signs them from a flight on their schedule.
alter table public.documents add column if not exists audience text;
alter table public.documents drop constraint if exists documents_audience_ok;
alter table public.documents add constraint documents_audience_ok check (audience is null or audience in ('staff', 'everyone', 'students', 'renters'));
update public.documents set audience = case when shared then 'students' else 'staff' end where audience is null and folder <> 'Aircraft';
create or replace function public.documents_audience_sync() returns trigger
language plpgsql as $$
begin
  if new.audience is not null then
    if coalesce(new.scope, 'school') = 'mine' and new.audience in ('everyone', 'renters') then raise exception 'Your own library goes to your students only.'; end if;
    new.shared := new.audience in ('everyone', 'students');
  end if;
  return new;
end $$;
drop trigger if exists documents_audience_sync on public.documents;
create trigger documents_audience_sync before insert or update on public.documents for each row execute function public.documents_audience_sync();
drop policy if exists doc_select on public.documents;
create policy doc_select on public.documents for select to authenticated using (
  (public.is_member(school_id) and (scope = 'school' or owner = auth.uid() or public.is_admin(school_id)))
  or (shared and school_id = public.student_school() and (scope = 'school' or owner = any(public.my_instructors())))
  or (school_id = public.renter_school() and (public.is_club_pdf(id) or (coalesce(scope, 'school') = 'school' and audience in ('everyone', 'renters')))));
do $$ begin
  if exists (select 1 from information_schema.tables where table_schema = 'storage' and table_name = 'objects') then
    execute 'drop policy if exists docs_read on storage.objects';
    execute $p$create policy docs_read on storage.objects for select to authenticated using (bucket_id = 'docs' and exists (
      select 1 from public.documents d where d.path = objects.name and (
        (public.is_member(d.school_id) and (d.scope = 'school' or d.owner = auth.uid() or public.is_admin(d.school_id)))
        or (d.shared and d.school_id = public.student_school() and (d.scope = 'school' or d.owner = any(public.my_instructors())))
        or (d.school_id = public.renter_school() and (public.is_club_pdf(d.id) or (coalesce(d.scope, 'school') = 'school' and d.audience in ('everyone', 'renters')))))))$p$;
  end if;
exception when insufficient_privilege then null;
end $$;

create table if not exists public.pilot_records (
  id          uuid primary key default gen_random_uuid(),
  person_id   uuid not null references public.people(id) on delete cascade,
  school_id   uuid not null references public.schools(id) on delete cascade,
  kind        text not null check (kind in ('review', 'ipc', 'complex', 'hp', 'tailwheel', 'highalt', 'other')),
  title       text not null default '' check (char_length(title) <= 80),
  day         date not null check (day >= date '1950-01-01'),
  by_name     text not null default '' check (char_length(by_name) <= 80),
  note        text not null default '' check (char_length(note) <= 300),
  entered_by  uuid not null default auth.uid(),
  ask_to      uuid,
  signed_by   uuid,
  signed_at   timestamptz,
  booking_id  uuid references public.bookings(id) on delete set null,
  created_at  timestamptz not null default now()
);
create index if not exists pilot_records_person_idx on public.pilot_records (person_id, day desc);
alter table public.pilot_records enable row level security;
revoke all on public.pilot_records from anon;
grant select, insert, update, delete on public.pilot_records to authenticated;
drop policy if exists pr_select on public.pilot_records;
drop policy if exists pr_insert on public.pilot_records;
drop policy if exists pr_update on public.pilot_records;
drop policy if exists pr_delete on public.pilot_records;
create policy pr_select on public.pilot_records for select to authenticated using (person_id = public.my_person() or public.is_staff(school_id));
create policy pr_insert on public.pilot_records for insert to authenticated with check (person_id = public.my_person() and school_id = public.renter_school()
  and signed_by is null and signed_at is null and ask_to is null and booking_id is null and day <= current_date);
create policy pr_update on public.pilot_records for update to authenticated using (person_id = public.my_person() and signed_by is null)
  with check (person_id = public.my_person() and school_id = public.renter_school() and signed_by is null and signed_at is null and booking_id is null and day <= current_date);
create policy pr_delete on public.pilot_records for delete to authenticated using (person_id = public.my_person() and signed_by is null);
-- the renter asks one of the school's instructors to sign
create or replace function public.pilot_record_ask(p_id uuid, p_instructor uuid) returns void
language plpgsql security definer set search_path = public as $$
declare r pilot_records; nm text;
begin
  select * into r from pilot_records where id = p_id for update;
  if not found or r.person_id is distinct from public.my_person() or r.school_id is distinct from public.renter_school() then raise exception 'Not allowed'; end if;
  if r.signed_by is not null then raise exception 'It''s already signed.'; end if;
  if not exists (select 1 from members m where m.school_id = r.school_id and m.user_id = p_instructor and m.active and (m.role in ('admin', 'instructor') or 'instructor' = any(m.also))) then raise exception 'Pick one of the school''s instructors.'; end if;
  update pilot_records set ask_to = p_instructor where id = p_id;
  select name into nm from people where id = r.person_id;
  perform public.notify(r.school_id, p_instructor, 'request', coalesce(nm, 'A renter') || ' asks you to sign: ' || case r.kind when 'review' then 'flight review' when 'ipc' then 'IPC' when 'complex' then 'complex endorsement' when 'hp' then 'high-performance endorsement' when 'tailwheel' then 'tailwheel endorsement' when 'highalt' then 'high-altitude endorsement' else coalesce(nullif(r.title, ''), 'endorsement') end,
    to_char(r.day, 'Mon DD, YYYY') || case when r.note <> '' then ' · ' || left(r.note, 150) else '' end, jsonb_build_object('precord', p_id));
end $$;
revoke all on function public.pilot_record_ask(uuid, uuid) from public, anon;
grant execute on function public.pilot_record_ask(uuid, uuid) to authenticated;
-- an instructor at the school signs a renter's record (one they were asked to sign, or any as the owner)
create or replace function public.pilot_record_sign(p_id uuid, p_day date, p_note text) returns void
language plpgsql security definer set search_path = public as $$
declare r pilot_records; u uuid;
begin
  select * into r from pilot_records where id = p_id for update;
  if not found or not exists (select 1 from members m where m.school_id = r.school_id and m.user_id = auth.uid() and m.active and (m.role in ('admin', 'instructor') or 'instructor' = any(m.also))) then raise exception 'Not allowed'; end if;
  if r.signed_by is not null then raise exception 'It''s already signed.'; end if;
  if p_day is null or p_day > current_date then raise exception 'Pick the date of the flight.'; end if;
  update pilot_records set signed_by = auth.uid(), signed_at = now(), day = p_day, by_name = coalesce((select display_name from members where school_id = r.school_id and user_id = auth.uid() limit 1), ''),
    note = left(coalesce(nullif(trim(p_note), ''), note), 300) where id = p_id;
  select user_id into u from renter_accounts where person_id = r.person_id limit 1;
  if u is not null then perform public.notify(r.school_id, u, 'request', 'Signed: ' || case r.kind when 'review' then 'your flight review' else 'your endorsement' end, 'Your logbook here shows it now.', jsonb_build_object('precord', p_id)); end if;
end $$;
revoke all on function public.pilot_record_sign(uuid, date, text) from public, anon;
grant execute on function public.pilot_record_sign(uuid, date, text) to authenticated;
-- an instructor signs one off from a flight on their schedule with that renter
create or replace function public.pilot_record_from_booking(p_booking uuid, p_kind text, p_title text, p_day date, p_note text) returns uuid
language plpgsql security definer set search_path = public as $$
declare b bookings; rid uuid; u uuid;
begin
  select * into b from bookings where id = p_booking;
  if not found or b.person_id is null or b.instructor_id is distinct from auth.uid() or not public.is_staff(b.school_id) then raise exception 'Not allowed'; end if;
  if p_kind not in ('review', 'ipc', 'complex', 'hp', 'tailwheel', 'highalt', 'other') then raise exception 'Pick what you''re signing.'; end if;
  if p_day is null or p_day > current_date then raise exception 'Pick the date of the flight.'; end if;
  insert into pilot_records (person_id, school_id, kind, title, day, by_name, note, signed_by, signed_at, booking_id)
    values (b.person_id, b.school_id, p_kind, left(coalesce(p_title, ''), 80), p_day, coalesce((select display_name from members where school_id = b.school_id and user_id = auth.uid() limit 1), ''), left(coalesce(p_note, ''), 300), auth.uid(), now(), b.id) returning id into rid;
  select user_id into u from renter_accounts where person_id = b.person_id limit 1;
  if u is not null then perform public.notify(b.school_id, u, 'request', 'Signed: ' || case p_kind when 'review' then 'your flight review' else 'an endorsement' end, 'Your logbook here shows it now.', jsonb_build_object('precord', rid)); end if;
  return rid;
end $$;
revoke all on function public.pilot_record_from_booking(uuid, text, text, date, text) from public, anon;
grant execute on function public.pilot_record_from_booking(uuid, text, text, date, text) to authenticated;

-- Part 64 (2.3): a student sees the school's document checklist for them (what the office has ticked off), live,
-- in My info. The list itself is the school's (settings.docItems, plus insurance when required).
create or replace function public.my_doc_checklist() returns jsonb
language sql stable security definer set search_path = public as $$
  select jsonb_build_object('items', coalesce(st.notes->'docs'->'items', '[]'::jsonb), 'req', s.settings->'docItems', 'ins', coalesce((s.settings->>'insReq')::boolean, false))
  from students st join schools s on s.id = st.school_id where st.id = public.my_student();
$$;
revoke all on function public.my_doc_checklist() from public, anon;
grant execute on function public.my_doc_checklist() to authenticated;

-- Part 65 (2.3): a renter's pilot certificate carries its level and add-on ratings (private + instrument...), from the
-- join form and from "Send it". An instrument rating turns on instrument currency on their dashboard. When the office
-- approves a renter's sign-up, the documents they sent land on their checklist as sent, waiting for the office.
create or replace function public.cert_extra_ok(x jsonb) returns jsonb
language plpgsql immutable as $$
declare lv text; r jsonb;
begin
  if x is null or jsonb_typeof(x) <> 'object' then return '{}'::jsonb; end if;
  lv := x->>'level'; if lv is not null and lv not in ('student', 'sport', 'recreational', 'private', 'commercial', 'atp') then raise exception 'Pick the certificate level.'; end if;
  r := x->'ratings'; if r is not null and (jsonb_typeof(r) <> 'array' or exists (select 1 from jsonb_array_elements_text(r) z where z not in ('instrument', 'multi', 'sea', 'cfi', 'cfii', 'mei'))) then raise exception 'Pick the ratings from the list.'; end if;
  return jsonb_strip_nulls(jsonb_build_object('level', lv, 'ratings', r));
end $$;
create or replace function public.renter_save_req(p_key text, p_detail text, p_exp date, p_photo uuid, p_extra jsonb) returns void
language plpgsql security definer set search_path = public as $$
declare me uuid := public.my_person(); ex jsonb := public.cert_extra_ok(p_extra);
begin
  perform public.renter_save_req(p_key, p_detail, p_exp, p_photo);
  if ex <> '{}'::jsonb then
    perform set_config('ckr.reqs', 'on', true);
    update people set reqs = jsonb_set(reqs, array[p_key], (reqs->p_key) - 'level' - 'ratings' || ex) where id = me;
    perform set_config('ckr.reqs', '', true);
  end if;
end $$;
revoke all on function public.renter_save_req(text, text, date, uuid, jsonb) from public, anon;
grant execute on function public.renter_save_req(text, text, date, uuid, jsonb) to authenticated;

-- approving a renter's sign-up also puts the documents they sent on their checklist
create or replace function public.decide_signup(p_id uuid, p_ok boolean, p_note text) returns void
language plpgsql security definer set search_path = public as $$
declare s signups; pid uuid; sid uuid;
begin
  select * into s from signups where id = p_id for update;
  if s.id is null or not (public.is_office(s.school_id) or public.is_admin(s.school_id)) then raise exception 'Not allowed'; end if;
  if s.status <> 'pending' then raise exception 'Already decided'; end if;
  if p_ok then
    if s.role = 'student' then
      insert into students (school_id, name, created_by) values (s.school_id, s.name, auth.uid()) returning id into sid;
      insert into student_accounts (user_id, student_id, school_id) values (s.user_id, sid, s.school_id) on conflict do nothing;
      select id into pid from people where student_id = sid;
    else
      insert into people (school_id, name, tags, status, user_id) values (s.school_id, s.name, array['Renter'], 'active', s.user_id) returning id into pid;
      insert into renter_accounts (user_id, person_id, school_id) values (s.user_id, pid, s.school_id) on conflict do nothing;
    end if;
    update people set email = left(lower(coalesce(s.answers->>'email', email)), 120), phone = left(coalesce(s.answers->>'phone', phone), 30) where id = pid;
    if s.role <> 'student' then
      -- the documents a renter sent with their sign-up: on their checklist as sent (the office approves each one)
      update people set reqs = coalesce(reqs, '{}'::jsonb) || coalesce((select jsonb_object_agg(e.key, (e.value - 'ok' - 'by' - 'okAt' - 'level' - 'ratings') || public.cert_extra_ok(e.value) || jsonb_build_object('at', now()))
        from jsonb_each(coalesce(s.answers, '{}'::jsonb)) e where jsonb_typeof(e.value) = 'object' and e.key ~ '^[a-z0-9_]{1,30}$'), '{}'::jsonb) where id = pid;
    end if;
  end if;
  update signups set status = case when p_ok then 'approved' else 'declined' end, note = left(coalesce(p_note, ''), 300), person_id = pid, decided_by = auth.uid(), decided_at = now() where id = p_id;
  perform public.notify(s.school_id, s.user_id, 'request', case when p_ok then 'You''re in! Open the app to get started.' else 'Your sign-up wasn''t approved' end, coalesce(p_note, ''), '{}'::jsonb);
end $$;

-- Part 66 (2.3): (1) a rental with an instructor is a request, not a booking: the renter picks the airplane and time,
-- what it's for and (optionally) the instructor. Nothing goes on the schedule until an instructor accepts; accepting
-- books the airplane with that instructor, if both are still free. The renter can withdraw it while it's waiting.
-- (2) the office asks a renter or student to send a document; the notice takes them to their checklist.
create or replace function public.renter_ask_flight(p_for text, p_instructor uuid, p_aircraft uuid, p_starts timestamptz, p_ends timestamptz, p_note text) returns uuid
language plpgsql security definer set search_path = public as $$
declare sc uuid := public.renter_school(); me uuid := public.my_person(); v uuid; nm text; tl text; miss text[];
begin
  if sc is null or me is null then raise exception 'Your renter access is off. Ask the office.'; end if;
  if p_for not in ('flight review', 'IPC', 'checkout', 'other') then raise exception 'Pick what it''s for'; end if;
  if p_instructor is not null and not exists (select 1 from public.renter_instructors() i where i.user_id = p_instructor) then raise exception 'Pick an instructor'; end if;
  if not exists (select 1 from public.renter_fleet() f where f.aircraft_id = p_aircraft) then raise exception 'Pick one of the rental airplanes'; end if;
  miss := public.renter_reqs_missing(me);
  if array_length(miss, 1) > 0 then raise exception 'Before you can book, the office needs to approve: %', array_to_string(miss, ', '); end if;
  if p_starts is null or p_ends is null or p_ends <= p_starts then raise exception 'The end has to be after the start'; end if;
  if p_starts < now() then raise exception 'That time has already passed'; end if;
  if exists (select 1 from bookings b where b.aircraft_id = p_aircraft and b.status in ('booked', 'done') and b.starts < p_ends and b.ends > p_starts) then raise exception 'That airplane is already booked then. Pick another time.'; end if;
  if (select count(*) from requests where person_id = me and kind = 'cfi' and status = 'open') >= 3 then raise exception 'You already have 3 requests waiting. Withdraw one first.'; end if;
  select name into nm from people where id = me; select data->>'tail' into tl from aircraft where id = p_aircraft;
  insert into requests (school_id, kind, person_id, from_name, to_role, to_user, note, meta)
    values (sc, 'cfi', me, left(coalesce(nm, ''), 80), 'instructor', p_instructor, left(coalesce(p_note, ''), 1000),
      jsonb_build_object('for', p_for, 'any', p_instructor is null, 'aircraft', p_aircraft, 'tail', coalesce(tl, ''), 'starts', p_starts, 'ends', p_ends,
        'times', to_char(p_starts at time zone 'UTC', 'YYYY-MM-DD HH24:MI') || ' UTC, ' || round(extract(epoch from p_ends - p_starts) / 3600.0, 1) || ' h in ' || coalesce(tl, 'the airplane')))
    returning id into v;
  perform public.notify(sc, m.user_id, 'request', coalesce(nm, 'A renter') || ' asks for an instructor: ' || p_for, 'In ' || coalesce(tl, 'an airplane') || '. Nothing is booked until an instructor accepts.', jsonb_build_object('request', v, 'starts', p_starts))
    from members m where m.school_id = sc and m.active and (
      m.role in ('admin', 'office') or 'office' = any(m.also)
      or (p_instructor is null and (m.role = 'instructor' or 'instructor' = any(m.also)))
      or m.user_id = p_instructor);
  return v;
end $$;
revoke all on function public.renter_ask_flight(text, uuid, uuid, timestamptz, timestamptz, text) from public, anon;
grant execute on function public.renter_ask_flight(text, uuid, uuid, timestamptz, timestamptz, text) to authenticated;
create or replace function public.renter_withdraw_request(p_id uuid) returns void
language plpgsql security definer set search_path = public as $$
begin
  update requests set status = 'done', done_at = now(), reply = 'Withdrawn by the renter.' where id = p_id and person_id = public.my_person() and kind = 'cfi' and status = 'open';
  if not found then raise exception 'That request isn''t waiting any more.'; end if;
end $$;
revoke all on function public.renter_withdraw_request(uuid) from public, anon;
grant execute on function public.renter_withdraw_request(uuid) to authenticated;
-- taking a request: one with a time books the airplane with the instructor who takes it
create or replace function public.take_request(p_id uuid) returns void
language plpgsql security definer set search_path = public as $$
declare r requests; nm text; u uuid; bid uuid; pn text;
begin
  select * into r from requests where id = p_id for update;
  if r.id is null or not public.is_member(r.school_id) then raise exception 'Not allowed'; end if;
  if r.kind <> 'cfi' or r.status <> 'open' then raise exception 'Someone already took this one.'; end if;
  if r.to_user is not null and r.to_user <> auth.uid() and coalesce((r.meta->>'any')::boolean, false) = false then raise exception 'This request is for another instructor.'; end if;
  select display_name into nm from members where school_id = r.school_id and user_id = auth.uid();
  if r.meta ? 'starts' and r.person_id is not null then
    if (r.meta->>'starts')::timestamptz < now() then raise exception 'That time has passed. Ask them for a new one.'; end if;
    select name into pn from people where id = r.person_id;
    begin
      insert into bookings (school_id, kind, aircraft_id, person_id, who, instructor_id, starts, ends, status, created_by, notes)
        values (r.school_id, 'rental', (r.meta->>'aircraft')::uuid, r.person_id, left(coalesce(pn, ''), 60), auth.uid(), (r.meta->>'starts')::timestamptz, (r.meta->>'ends')::timestamptz, 'booked', auth.uid(), left('With an instructor: ' || coalesce(r.meta->>'for', ''), 300)) returning id into bid;
    exception when exclusion_violation then raise exception 'The airplane or you are already booked then. Message them about another time.';
    end;
    update requests set to_user = auth.uid(), status = 'done', done_by = auth.uid(), done_at = now(), booking_id = bid, reply = left('Accepted by ' || coalesce(nm, 'an instructor') || '. It''s on the schedule now.', 500) where id = p_id;
  else
    update requests set to_user = auth.uid(), status = 'done', done_by = auth.uid(), done_at = now(), reply = left('Accepted by ' || coalesce(nm, 'an instructor') || '. They will set up a time with you.', 500) where id = p_id;
  end if;
  u := r.from_user;
  if u is null then select coalesce(user_id, (select ra.user_id from renter_accounts ra where ra.person_id = r.person_id limit 1)) into u from people where id = r.person_id; end if;
  perform public.notify(r.school_id, u, 'request', coalesce(nm, 'An instructor') || ' will fly with you', case when bid is not null then 'It''s on the schedule now.' else 'For your ' || coalesce(r.meta->>'for', 'request') || '.' end, jsonb_build_object('request', r.id) || case when bid is not null then jsonb_build_object('starts', r.meta->>'starts') else '{}'::jsonb end);
end $$;
-- the office asks someone to send a document; the notice opens their checklist
create or replace function public.ask_for_document(p_person uuid, p_item text, p_note text) returns void
language plpgsql security definer set search_path = public as $$
declare p people; u uuid;
begin
  select * into p from people where id = p_person;
  if not found or not public.is_office(p.school_id) then raise exception 'Not allowed'; end if;
  if char_length(trim(coalesce(p_item, ''))) < 2 then raise exception 'Say which document.'; end if;
  u := coalesce((select ra.user_id from renter_accounts ra where ra.person_id = p.id limit 1), (select sa.user_id from student_accounts sa where sa.student_id = p.student_id limit 1), p.user_id);
  if u is null then raise exception 'They haven''t joined the app yet. Call or email them instead.'; end if;
  perform public.notify(p.school_id, u, 'request', 'Please send your ' || left(trim(p_item), 80), coalesce(nullif(trim(p_note), ''), 'Open My info to send it. The office checks it, then marks it approved.'), jsonb_build_object('needdoc', left(trim(p_item), 80)));
end $$;
revoke all on function public.ask_for_document(uuid, text, text) from public, anon;
grant execute on function public.ask_for_document(uuid, text, text) to authenticated;

-- Part 67 (2.3): the renter's schedule says which of their own rentals already have their times in (done)
drop function if exists public.renter_busy(date, date);
create or replace function public.renter_busy(p_from date, p_to date) returns table (aircraft_id uuid, starts timestamptz, ends timestamptz, mine boolean, booking_id uuid, hold boolean, ins text, done boolean)
language plpgsql stable security definer set search_path = public as $$
declare sc uuid := public.renter_school(); me uuid := public.my_person(); see boolean;
begin
  if sc is null then raise exception 'Not allowed'; end if;
  if p_to < p_from or p_to - p_from > 62 then raise exception 'Pick up to two months at a time'; end if;
  select coalesce(p.see_ins, false) into see from people p where p.id = me;
  return query
    select b.aircraft_id, b.starts, b.ends, b.person_id = me and b.kind = 'rental', case when b.person_id = me and b.kind = 'rental' then b.id end, false,
        case when coalesce(see, false) and b.instructor_id is not null and not (b.person_id = me and b.kind = 'rental')
          then (select coalesce(nullif(m.display_name, ''), 'An instructor') from members m where m.school_id = sc and m.user_id = b.instructor_id limit 1) end,
        b.person_id = me and b.kind = 'rental' and b.status = 'done'
      from bookings b where b.school_id = sc and b.aircraft_id is not null and b.status in ('booked', 'done') and b.starts < (p_to + 1)::timestamptz and b.ends > p_from::timestamptz
        and (b.aircraft_id in (select f.aircraft_id from public.renter_fleet() f) or (b.person_id = me and b.kind = 'rental'))
    union all
    select h.aircraft_id, greatest(h.starts, p_from)::timestamptz, (least(coalesce(h.ends, p_to), p_to) + 1)::timestamptz, false, null::uuid, true, null::text, false
      from aircraft_holds h where h.school_id = sc and not h.lifted and h.starts <= p_to and (h.ends is null or h.ends >= p_from) and h.aircraft_id in (select f.aircraft_id from public.renter_fleet() f);
end $$;
revoke all on function public.renter_busy(date, date) from public, anon;
grant execute on function public.renter_busy(date, date) to authenticated;

-- Part 68 (2.3): a student endorsed for solo (a 90-day solo endorsement, 61.87(n), in the last 90 days) enters the
-- times for their own solo flights, like a renter: Hobbs and tach out and in, landings, cross-country, anything that
-- didn't work. The flight is closed out for the office to check, and the time lands in their logbook as solo,
-- waiting for their instructor to accept. Students without a current solo endorsement can't.
create or replace function public.student_solo_ok(p_student uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from students s, jsonb_array_elements(case when jsonb_typeof(s.notes->'end') = 'array' then s.notes->'end' else '[]'::jsonb end) e
    where s.id = p_student and e->>'type' = 'solo90' and (e->>'date') ~ '^\d{4}-\d{2}-\d{2}$' and (e->>'date')::date between current_date - 90 and current_date);
$$;
revoke all on function public.student_solo_ok(uuid) from public, anon;
grant execute on function public.student_solo_ok(uuid) to authenticated;
create or replace function public.student_solo_meters(p_id uuid) returns jsonb
language plpgsql stable security definer set search_path = public as $$
declare b bookings; l record; sid uuid := public.my_student();
begin
  select * into b from bookings where id = p_id;
  if not found or sid is null or b.student_id is distinct from sid or b.kind <> 'solo' then raise exception 'Not allowed'; end if;
  select x.hobbs_in, x.tach_in into l from bookings x where x.aircraft_id = b.aircraft_id and x.id <> b.id and x.status = 'done' and x.starts < b.starts and (x.hobbs_in is not null or x.tach_in is not null) order by x.starts desc limit 1;
  return jsonb_build_object('hobbs_out', b.hobbs_out, 'tach_out', b.tach_out, 'status', b.status, 'last_hobbs', l.hobbs_in, 'last_tach', l.tach_in, 'ok', public.student_solo_ok(sid));
end $$;
revoke all on function public.student_solo_meters(uuid) from public, anon;
grant execute on function public.student_solo_meters(uuid) to authenticated;
create or replace function public.student_finish_solo(p_id uuid, p_hobbs_out numeric, p_hobbs_in numeric, p_tach_out numeric, p_tach_in numeric, p_ldg int, p_nldg int, p_xc boolean, p_squawk text) returns void
language plpgsql security definer set search_path = public as $$
declare b bookings; sid uuid := public.my_student(); st students; m record; tl text; h numeric; hrs jsonb;
begin
  select * into b from bookings where id = p_id for update;
  if not found or sid is null or b.student_id is distinct from sid or b.kind <> 'solo' then raise exception 'Not allowed'; end if;
  if not public.student_solo_ok(sid) then raise exception 'You need a current solo endorsement to enter solo times. Ask your instructor.'; end if;
  if b.status <> 'booked' then raise exception 'That flight is already finished.'; end if;
  if b.starts > now() then raise exception 'Enter the times after you land.'; end if;
  if p_hobbs_out is null or p_hobbs_in is null then raise exception 'Enter the Hobbs out and in.'; end if;
  if (p_tach_out is null) <> (p_tach_in is null) then raise exception 'Enter both tach numbers, or neither.'; end if;
  if p_hobbs_in < p_hobbs_out or p_tach_in < p_tach_out then raise exception 'The "in" number can''t be lower than the "out" number.'; end if;
  if p_hobbs_in - p_hobbs_out > 12 then raise exception 'That''s more than 12 hours. Check the numbers.'; end if;
  if coalesce(p_ldg, 0) < 0 or coalesce(p_ldg, 0) > 99 or coalesce(p_nldg, 0) < 0 or coalesce(p_nldg, 0) > 99 then raise exception 'Check the landings.'; end if;
  perform set_config('ckr.hobbs', 'on', true);
  update bookings set status = 'done', hobbs_out = p_hobbs_out, hobbs_in = p_hobbs_in, tach_out = p_tach_out, tach_in = p_tach_in, instr_hours = 0,
    completed_by = auth.uid(), completed_at = now(), hobbs_checked_at = null, hobbs_checked_by = null where id = p_id;
  perform set_config('ckr.hobbs', '', true);
  select * into st from students where id = sid; select data->>'tail' into tl from aircraft where id = b.aircraft_id;
  h := round(p_hobbs_in - p_hobbs_out, 1);
  hrs := jsonb_strip_nulls(jsonb_build_object('total', h, 'solo', h, 'soloxc', case when p_xc then h end, 'ldg', nullif(coalesce(p_ldg, 0), 0), 'nldg', nullif(coalesce(p_nldg, 0), 0)));
  if h > 0 then insert into student_log (student_id, school_id, day, aircraft, hrs, remarks, status) values (sid, b.school_id, b.starts::date, coalesce(tl, ''), hrs, 'Solo flight (times entered from the schedule)', 'pending'); end if;
  if char_length(trim(coalesce(p_squawk, ''))) >= 3 and b.aircraft_id is not null then
    insert into squawks (school_id, aircraft_id, text, reported_by) values (b.school_id, b.aircraft_id, left(trim(p_squawk), 500), auth.uid());
  end if;
  for m in select distinct x.user_id from members x where x.school_id = b.school_id and x.active and (x.role in ('admin', 'office') or 'office' = any(x.also) or x.user_id = st.created_by or x.user_id = b.instructor_id) loop
    perform public.notify(b.school_id, m.user_id, 'hobbs', coalesce(st.name, 'A student') || ' finished a solo flight', case when char_length(trim(coalesce(p_squawk, ''))) >= 3 then 'Squawk: ' || left(trim(p_squawk), 200) else 'Hobbs ' || p_hobbs_out || '–' || p_hobbs_in || '. The solo time is in their logbook for you to accept.' end, jsonb_build_object('booking', b.id));
  end loop;
end $$;
revoke all on function public.student_finish_solo(uuid, numeric, numeric, numeric, numeric, int, int, boolean, text) from public, anon;
grant execute on function public.student_finish_solo(uuid, numeric, numeric, numeric, numeric, int, int, boolean, text) to authenticated;

-- =====================================================================================
-- Part 69 (2.3): receipts. Every payment and every finished bill gets a receipt, saved exactly as the pilot sees it
-- (a frozen copy, so later changes to rates, names or charges never change what was sent). The pilot gets a notice;
-- the office sees the same saved copy on the person's account. Payments make theirs on their own (cash, Zelle, card
-- online, a confirmed "I paid"); a bill's receipt is made when the office finishes billing a flight or a charge.
-- =====================================================================================
create table if not exists public.receipts (
  id          uuid primary key default gen_random_uuid(),
  school_id   uuid not null references public.schools(id) on delete cascade,
  student_id  uuid not null references public.students(id) on delete cascade,
  kind        text not null check (kind in ('bill', 'payment')),
  no          bigint generated always as identity,
  payment_id  uuid unique references public.payments(id) on delete set null,
  booking_id  uuid references public.bookings(id) on delete set null,
  charge_id   uuid references public.charges(id) on delete set null,
  data        jsonb not null check (jsonb_typeof(data) = 'object' and length(data::text) <= 20000),
  voided      boolean not null default false,
  created_by  uuid default auth.uid(),
  created_at  timestamptz not null default now()
);
create index if not exists receipts_student_idx on public.receipts (student_id, created_at desc);
create index if not exists receipts_booking_idx on public.receipts (booking_id);
alter table public.receipts enable row level security;
revoke all on public.receipts from anon, authenticated;
grant select on public.receipts to authenticated;
drop policy if exists rc_select on public.receipts;
create policy rc_select on public.receipts for select to authenticated using (
  public.is_billing(school_id) or student_id = public.my_student()
  or exists (select 1 from people p where p.user_id = auth.uid() and p.student_id = receipts.student_id));

create or replace function public.acct_balance(p_student uuid) returns numeric
language sql stable security definer set search_path = public as $$
  select round(coalesce((select sum(amount) from charges where student_id = p_student and not voided), 0)
             - coalesce((select sum(amount) from payments where student_id = p_student and not voided), 0), 2); $$;
revoke all on function public.acct_balance(uuid) from public, anon, authenticated;

-- tell everyone who logs in to this account (the student, or the renter) that a receipt is ready
create or replace function public.receipt_notify(r receipts) returns void
language plpgsql security definer set search_path = public as $$
declare u uuid; t text;
begin
  t := case when r.kind = 'payment' then 'Receipt: payment of $' || to_char((r.data->>'amount')::numeric, 'FM999G990D00') || ' received'
            when (r.data->>'total')::numeric < 0 then 'Credit on your account: $' || to_char(-(r.data->>'total')::numeric, 'FM999G990D00')
            else 'New bill: $' || to_char((r.data->>'total')::numeric, 'FM999G990D00') || ' for ' || coalesce(r.data->>'title', 'your flight') end;
  for u in select user_id from student_accounts where student_id = r.student_id
           union select user_id from people where student_id = r.student_id and user_id is not null loop
    perform public.notify(r.school_id, u, 'receipt', t, 'Tap to see the receipt. It stays under Finances.', jsonb_build_object('receipt', r.id));
  end loop;
end $$;
revoke all on function public.receipt_notify(receipts) from public, anon, authenticated;

-- what a payment paid for: the account's bills, oldest first, after the payments made before it (credits count as paid).
-- Only charges that existed when the payment came in are counted.
create or replace function public.rc_applied(p_student uuid, p_amount numeric, p_at timestamptz, p_payment uuid) returns jsonb
language plpgsql stable security definer set search_path = public as $$
declare pool numeric; amt numeric := p_amount; out jsonb := '[]'::jsonb; b record; left0 numeric; take numeric;
begin
  select coalesce(sum(amount), 0) into pool from payments where student_id = p_student and not voided and id <> coalesce(p_payment, '00000000-0000-0000-0000-000000000000'::uuid) and created_at <= p_at;
  pool := pool - coalesce((select sum(amount) from charges where student_id = p_student and not voided and amount < 0 and created_at <= p_at), 0);
  for b in select coalesce(c.booking_id::text, 'c:' || c.id::text) k, min(c.day) d, min(c.created_at) at, sum(c.amount) tot,
                  jsonb_agg(jsonb_build_object('d', c.description, 'qty', c.qty, 'rate', c.rate, 'amt', c.amount) order by c.created_at) lines,
                  max(c.booking_id::text) bk
           from charges c where c.student_id = p_student and not c.voided and c.amount > 0 and c.created_at <= p_at
           group by coalesce(c.booking_id::text, 'c:' || c.id::text) order by min(c.day), min(c.created_at) loop
    take := least(pool, b.tot); pool := pool - take; left0 := b.tot - take;
    if left0 > 0.005 and amt > 0.005 then
      take := least(amt, left0); amt := amt - take;
      out := out || jsonb_build_object('day', b.d, 'title', coalesce((select case k.kind when 'rental' then 'Rental' when 'ground' then 'Ground lesson' when 'discovery' then 'Discovery flight' when 'solo' then 'Solo flight' when 'checkride' then 'Checkride' else 'Flight lesson' end from bookings k where k.id::text = b.bk), (b.lines->0->>'d')),
        'tail', coalesce((select a.data->>'tail' from bookings k join aircraft a on a.id = k.aircraft_id where k.id::text = b.bk), ''),
        'instructor', coalesce((select m.display_name from bookings k join members m on m.user_id = k.instructor_id and m.school_id = k.school_id where k.id::text = b.bk limit 1), ''),
        'bill_no', (select r.no from receipts r where r.kind = 'bill' and not r.voided and r.booking_id::text = b.bk order by r.created_at desc limit 1),
        'lines', b.lines, 'total', round(b.tot, 2), 'before', round(left0, 2), 'applied', round(take, 2), 'left', round(left0 - take, 2));
    end if;
  end loop;
  return jsonb_build_object('applied', out, 'credit', round(greatest(amt, 0), 2));
end $$;
revoke all on function public.rc_applied(uuid, numeric, timestamptz, uuid) from public, anon, authenticated;

-- payments: a receipt on every new payment, however it came in
create or replace function public.payments_receipt() returns trigger
language plpgsql security definer set search_path = public as $$
declare r receipts; nm text; sc text;
begin
  select name into nm from students where id = new.student_id; select name into sc from schools where id = new.school_id;
  insert into receipts (school_id, student_id, kind, payment_id, data, created_by)
  values (new.school_id, new.student_id, 'payment', new.id, jsonb_build_object(
    'school', coalesce(sc, ''), 'name', coalesce(nm, ''), 'day', new.day, 'amount', new.amount, 'method', new.method, 'ref', new.ref,
    'receipt_no', new.receipt_no, 'balance', public.acct_balance(new.student_id),
    'by', coalesce((select display_name from members where school_id = new.school_id and user_id = auth.uid() limit 1), ''))
    || public.rc_applied(new.student_id, new.amount, new.created_at, new.id), auth.uid())
  returning * into r;
  perform public.receipt_notify(r);
  return new;
end $$;
drop trigger if exists payments_receipt on public.payments;
create trigger payments_receipt after insert on public.payments for each row execute function public.payments_receipt();

-- a voided payment or charge voids its receipt (the copy stays, marked voided)
create or replace function public.receipts_void() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if new.voided and not old.voided then
    if tg_table_name = 'payments' then update receipts set voided = true where payment_id = new.id;
    else update receipts set voided = true where (charge_id = new.id) or (kind = 'bill' and new.booking_id is not null and booking_id = new.booking_id and voided = false and data->'lines' @> jsonb_build_array(jsonb_build_object('id', new.id))); end if;
  end if;
  return new;
end $$;
drop trigger if exists payments_rcvoid on public.payments;
create trigger payments_rcvoid after update of voided on public.payments for each row execute function public.receipts_void();
drop trigger if exists charges_rcvoid on public.charges;
create trigger charges_rcvoid after update of voided on public.charges for each row execute function public.receipts_void();

-- the office finished billing a flight (p_booking) or made a single charge (p_charge): save the bill as sent
create or replace function public.issue_bill_receipt(p_booking uuid, p_charge uuid) returns uuid
language plpgsql security definer set search_path = public as $$
declare b bookings; c charges; sid uuid; sch uuid; lines jsonb; tot numeric; nm text; sc text; title text; flight jsonb := null; r receipts; prev receipts;
begin
  if p_booking is not null then
    select * into b from bookings where id = p_booking; if not found then raise exception 'No such flight'; end if;
    if not public.is_billing(b.school_id) then raise exception 'Not allowed'; end if;
    select student_id into sid from charges where booking_id = b.id and not voided order by created_at limit 1;
    if sid is null then return null; end if; sch := b.school_id;
    select coalesce(jsonb_agg(jsonb_build_object('id', z.id, 'd', z.description, 'qty', z.qty, 'rate', z.rate, 'amt', z.amount) order by z.created_at), '[]'::jsonb), coalesce(sum(z.amount), 0)
      into lines, tot from charges z where z.booking_id = b.id and not z.voided;
    title := case b.kind when 'rental' then 'Rental' when 'ground' then 'Ground lesson' when 'discovery' then 'Discovery flight' when 'solo' then 'Solo flight' when 'checkride' then 'Checkride' else 'Flight lesson' end;
    flight := jsonb_build_object('starts', b.starts, 'ends', b.ends, 'tail', coalesce((select data->>'tail' from aircraft where id = b.aircraft_id), ''),
      'instructor', coalesce((select display_name from members where school_id = b.school_id and user_id = b.instructor_id limit 1), ''),
      'hobbs_out', b.hobbs_out, 'hobbs_in', b.hobbs_in, 'kind', b.kind);
    -- billed twice with nothing changed: keep the one already sent
    select * into prev from receipts where booking_id = b.id and kind = 'bill' and not voided order by created_at desc limit 1;
    if found and prev.data->'lines' = lines then return prev.id; end if;
    update receipts set voided = true where booking_id = b.id and kind = 'bill' and not voided;
  else
    select * into c from charges where id = p_charge; if not found then raise exception 'No such charge'; end if;
    if not public.is_billing(c.school_id) then raise exception 'Not allowed'; end if;
    if c.voided then return null; end if;
    if exists (select 1 from receipts where charge_id = c.id) then return (select id from receipts where charge_id = c.id limit 1); end if;
    sid := c.student_id; sch := c.school_id; tot := c.amount; title := c.description;
    lines := jsonb_build_array(jsonb_build_object('id', c.id, 'd', c.description, 'qty', c.qty, 'rate', c.rate, 'amt', c.amount));
  end if;
  select name into nm from students where id = sid; select name into sc from schools where id = sch;
  insert into receipts (school_id, student_id, kind, booking_id, charge_id, data, created_by)
  values (sch, sid, 'bill', p_booking, case when p_booking is null then p_charge end, jsonb_build_object(
    'school', coalesce(sc, ''), 'name', coalesce(nm, ''), 'day', coalesce(case when p_booking is not null then (select min(z.day) from charges z where z.booking_id = p_booking and not z.voided) else c.day end, current_date), 'title', title, 'flight', flight,
    'lines', lines, 'total', round(tot, 2), 'balance', public.acct_balance(sid),
    'by', coalesce((select display_name from members where school_id = sch and user_id = auth.uid() limit 1), '')), auth.uid())
  returning * into r;
  perform public.receipt_notify(r);
  return r.id;
end $$;
revoke all on function public.issue_bill_receipt(uuid, uuid) from public, anon;
grant execute on function public.issue_bill_receipt(uuid, uuid) to authenticated;
-- payments made before receipts existed get theirs once, quietly (no notice; the balance at the time isn't known)
insert into receipts (school_id, student_id, kind, payment_id, data, voided, created_by, created_at)
select p.school_id, p.student_id, 'payment', p.id, jsonb_build_object('school', coalesce(s.name, ''), 'name', coalesce(st.name, ''), 'day', p.day, 'amount', p.amount, 'method', p.method,
  'ref', p.ref, 'receipt_no', p.receipt_no, 'balance', null, 'by', coalesce((select display_name from members m where m.school_id = p.school_id and m.user_id = p.recorded_by limit 1), ''))
  || public.rc_applied(p.student_id, p.amount, p.created_at, p.id),
  p.voided, p.recorded_by, p.created_at
from payments p join schools s on s.id = p.school_id join students st on st.id = p.student_id
where not exists (select 1 from receipts r where r.payment_id = p.id) order by p.created_at;

-- =====================================================================================
-- Part 70 (2.3): a posted flight carries two notes: one for the instructors (only staff see it, as before) and one for
-- the student. When an instructor accepts it, a student with the app gets a notice with who, when, and that note.
-- It can also list several days and times that work (options); the instructor who accepts picks one.
-- =====================================================================================
alter table public.flight_requests add column if not exists student_note text not null default '' check (char_length(student_note) <= 300);
alter table public.flight_requests add column if not exists options jsonb not null default '[]'::jsonb check (jsonb_typeof(options) = 'array' and jsonb_array_length(options) <= 8);
comment on column public.flight_requests.options is 'Other days and times that work for them: [{day, start_time}]. day/start_time hold the earliest; the instructor who accepts picks one.';
drop function if exists public.accept_flight(uuid);
create or replace function public.accept_flight(p_id uuid, p_option int default null) returns public.flight_requests
language plpgsql security definer set search_path = public as $$
declare f flight_requests; nm text; u uuid; o jsonb;
begin
  select * into f from flight_requests where id = p_id for update;
  if not found or not public.is_member(f.school_id) then raise exception 'Not allowed'; end if;
  if f.status <> 'open' then raise exception 'Someone already took that flight.'; end if;
  if p_option is not null and jsonb_array_length(f.options) > 0 then
    if p_option < 0 or p_option >= jsonb_array_length(f.options) then raise exception 'Pick one of the times offered.'; end if;
    o := f.options->p_option;
    if (o->>'day')::date < current_date then raise exception 'That day has passed. Pick another time.'; end if;
    update flight_requests set day = (o->>'day')::date, start_time = coalesce(o->>'start_time', '') where id = p_id;
  end if;
  update flight_requests set status = 'taken', taken_by = auth.uid(), taken_at = now() where id = p_id returning * into f;
  if f.student_id is not null then
    select display_name into nm from members where school_id = f.school_id and user_id = auth.uid();
    select user_id into u from student_accounts where student_id = f.student_id;
    perform public.notify(f.school_id, u, 'booked', coalesce(nm, 'An instructor') || ' will fly with you ' || to_char(f.day, 'Mon FMDD') || case when f.start_time <> '' then ' at ' || to_char(f.start_time::time, 'FMHH12:MI AM') else '' end,
      coalesce(nullif(trim(f.student_note), ''), 'Your ' || case f.kind when 'discovery' then 'discovery flight' when 'stage' then 'stage check' else f.kind end || ' is set.'), jsonb_build_object('flight', f.id));
  end if;
  return f;
end $$;
revoke all on function public.accept_flight(uuid, int) from public, anon;
grant execute on function public.accept_flight(uuid, int) to authenticated;

-- =====================================================================================
-- Part 71 (2.3): an instructor's own records and currency (CFI certificate and ratings, medical, flight review,
-- landings and instrument currency dates, other dated items like TSA training). The instructor keeps them;
-- the office and the owner can see and fix them.
-- =====================================================================================
create table if not exists public.instructor_quals (
  school_id  uuid not null references public.schools(id) on delete cascade,
  user_id    uuid not null references auth.users(id) on delete cascade,
  data       jsonb not null default '{}'::jsonb check (jsonb_typeof(data) = 'object' and length(data::text) <= 20000),
  updated_at timestamptz not null default now(),
  updated_by uuid default auth.uid(),
  primary key (school_id, user_id)
);
alter table public.instructor_quals enable row level security;
revoke all on public.instructor_quals from anon;
grant select, insert, update on public.instructor_quals to authenticated;
drop policy if exists iq_select on public.instructor_quals;
drop policy if exists iq_insert on public.instructor_quals;
drop policy if exists iq_update on public.instructor_quals;
create policy iq_select on public.instructor_quals for select to authenticated using ((user_id = auth.uid() and public.is_member(school_id)) or public.is_office(school_id) or public.is_admin(school_id));
create policy iq_insert on public.instructor_quals for insert to authenticated with check (((user_id = auth.uid() and public.is_member(school_id)) or public.is_office(school_id) or public.is_admin(school_id))
  and exists (select 1 from members m where m.school_id = instructor_quals.school_id and m.user_id = instructor_quals.user_id));
create policy iq_update on public.instructor_quals for update to authenticated using ((user_id = auth.uid() and public.is_member(school_id)) or public.is_office(school_id) or public.is_admin(school_id))
  with check ((user_id = auth.uid() and public.is_member(school_id)) or public.is_office(school_id) or public.is_admin(school_id));

-- =====================================================================================
-- Part 72 (2.3): (1) the owner can let the office see instructor pay (settings.payroll.officePay), for schools where
-- the office runs payroll. (2) Students and renters who buy fuel or oil with their own money ask to be paid back
-- from Finances; the owner decides if that's allowed (settings.fuel.pilotPay: 'credit' default, 'cash', or 'off'
-- for dry-rate schools). The office credits their account, pays them back, or declines, and the pilot sees which.
-- =====================================================================================
drop policy if exists ip_select on public.instructor_pay;
create policy ip_select on public.instructor_pay for select to authenticated using (public.is_admin(school_id) or user_id = auth.uid()
  or (public.is_billing(school_id) and coalesce((select (s.settings->'payroll'->>'officePay')::boolean from schools s where s.id = instructor_pay.school_id), false)));

alter table public.expenses add column if not exists refund text not null default '' check (refund in ('', 'credit', 'cash', 'declined'));

-- pilots who aren't staff can only ask to be paid back if the school allows it
create or replace function public.expenses_pilot_pay() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if new.source = 'pilot' and new.paid_with = 'own_money' and not public.is_staff(new.school_id)
     and coalesce((select s.settings->'fuel'->>'pilotPay' from schools s where s.id = new.school_id), 'credit') = 'off' then
    raise exception 'This school doesn''t pay pilots back for fuel or oil. Ask the office if you''re not sure.';
  end if;
  -- students don't ask to be paid back (they don't rent on their own); renters and staff do
  if new.source = 'pilot' and new.paid_with = 'own_money' and not public.is_staff(new.school_id) and public.my_student() is not null
     and not exists (select 1 from people p where p.school_id = new.school_id and p.id = public.my_person() and exists (select 1 from unnest(coalesce(p.tags, '{}')) t where lower(trim(t)) = 'renter')) then
    raise exception 'Students don''t pay for fuel themselves. Ask your instructor or the office.';
  end if;
  -- a pay-back request always comes with a copy of the receipt: a photo, or a link to the emailed one
  if new.source = 'pilot' and new.paid_with = 'own_money' and not public.is_staff(new.school_id) and coalesce(new.receipt_status, 'none') not in ('photo', 'link') then
    raise exception 'Add a photo of the receipt, or a link to the emailed receipt.';
  end if;
  return new;
end $$;
drop trigger if exists expenses_pilot_pay on public.expenses;
create trigger expenses_pilot_pay before insert on public.expenses for each row execute function public.expenses_pilot_pay();

-- the pilot's own fuel and oil they asked to be paid back for, and what happened
create or replace function public.my_fuel_claims() returns table (id uuid, day date, kind text, note text, vendor text, amount numeric, aircraft text, refund text, reimbursed_at timestamptz, created_at timestamptz)
language sql stable security definer set search_path = public as $$
  select e.id, e.day, e.category, e.note, e.vendor, e.amount, coalesce(a.data->>'tail', ''), e.refund, e.reimbursed_at, e.created_at
  from expenses e left join aircraft a on a.id = e.aircraft_id
  where e.paid_by = auth.uid() and e.paid_with = 'own_money' and e.source = 'pilot'
  order by e.created_at desc limit 100; $$;
revoke all on function public.my_fuel_claims() from public, anon;
grant execute on function public.my_fuel_claims() to authenticated;

-- the office decides: credit their account (a credit line, with a receipt), paid back directly, or declined
create or replace function public.settle_fuel_claim(p_expense uuid, p_how text) returns uuid
language plpgsql security definer set search_path = public as $$
declare e expenses; sid uuid; pid uuid; cid uuid;
begin
  select * into e from expenses where id = p_expense for update;
  if not found or not (public.is_billing(e.school_id) or public.is_admin(e.school_id)) then raise exception 'Not allowed'; end if;
  if e.paid_with <> 'own_money' or e.reimbursed_at is not null then raise exception 'That one is already sorted.'; end if;
  if p_how not in ('credit', 'cash', 'declined') then raise exception 'Pick credit, paid back or decline'; end if;
  if p_how = 'credit' then
    select student_id into sid from student_accounts where user_id = e.paid_by and school_id = e.school_id;
    if sid is null then
      select p.id, p.student_id into pid, sid from people p where p.school_id = e.school_id and (p.user_id = e.paid_by or p.id in (select ra.person_id from renter_accounts ra where ra.user_id = e.paid_by)) limit 1;
      if sid is null and pid is not null then sid := public.person_account_int(pid); end if;
    end if;
    if sid is null then raise exception 'They have no account here to credit. Pay them back directly instead.'; end if;
    insert into charges (school_id, student_id, booking_id, day, description, qty, rate, amount, part)
      values (e.school_id, sid, null, current_date, left('Credit: ' || e.category || ' you paid for (' || e.note || case when e.vendor <> '' then ', ' || e.vendor else '' end || ')', 120), 1, -e.amount, -e.amount, 'other')
      returning id into cid;
    perform public.issue_bill_receipt(null, cid);
  elsif p_how = 'declined' then
    perform public.notify(e.school_id, e.paid_by, 'money', 'Your ' || e.category || ' pay-back was declined', 'For $' || e.amount || ' (' || e.note || '). Ask the office if you have questions.', jsonb_build_object('fuelclaim', e.id));
  else
    perform public.notify(e.school_id, e.paid_by, 'money', 'Paid back: $' || e.amount || ' for ' || e.category, e.note || case when e.vendor <> '' then ' at ' || e.vendor else '' end || '.', jsonb_build_object('fuelclaim', e.id));
  end if;
  update expenses set reimbursed_at = now(), refund = p_how where id = e.id;
  return cid;
end $$;
revoke all on function public.settle_fuel_claim(uuid, text) from public, anon;
grant execute on function public.settle_fuel_claim(uuid, text) to authenticated;
-- what a student or renter needs to know before asking: is pay-back allowed here, how it's paid, and the receipt rule
create or replace function public.my_fuel_rules() returns jsonb
language sql stable security definer set search_path = public as $$
  select jsonb_build_object('pilotPay', case when not coalesce(s.settings->'fuel'->'routes', '["own_money"]'::jsonb) ? 'own_money' then 'off' else coalesce(s.settings->'fuel'->>'pilotPay', 'credit') end,
                            'receipt', coalesce(s.settings->'fuel'->>'receipt', 'photo'))
  from schools s where s.id = coalesce(public.student_school(), (select p.school_id from people p where p.id = public.my_person())); $$;
revoke all on function public.my_fuel_rules() from public, anon;
grant execute on function public.my_fuel_rules() to authenticated;

-- =====================================================================================
-- Part 73 (2.3): the office can read every student's training records, view only, so it can print one
-- student's training report from Reports. These are extra SELECT policies; nothing here lets the office
-- insert, change or delete training records (those policies still use can_see_student).
-- =====================================================================================
create or replace function public.office_sees_student(p_student uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from students s where s.id = p_student and public.is_office(s.school_id)); $$;
revoke all on function public.office_sees_student(uuid) from public, anon;
grant execute on function public.office_sees_student(uuid) to authenticated;

drop policy if exists students_select_office on public.students;
create policy students_select_office on public.students for select to authenticated using (public.is_office(school_id));
drop policy if exists progress_select_office on public.progress;
create policy progress_select_office on public.progress for select to authenticated using (public.office_sees_student(student_id));
drop policy if exists plans_select_office on public.student_plans;
create policy plans_select_office on public.student_plans for select to authenticated using (public.office_sees_student(student_id));
drop policy if exists slog_select_office on public.student_log;
create policy slog_select_office on public.student_log for select to authenticated using (public.office_sees_student(student_id));
drop policy if exists sp_select_office on public.student_prior;
create policy sp_select_office on public.student_prior for select to authenticated using (public.office_sees_student(student_id));
drop policy if exists pr_select_office on public.practice_results;
create policy pr_select_office on public.practice_results for select to authenticated using (public.office_sees_student(student_id));
drop policy if exists hd_select_office on public.homework_done;
create policy hd_select_office on public.homework_done for select to authenticated using (public.office_sees_student(student_id));
-- the office also reads the school's syllabi and checkride question sets (to match grades to lessons in that report)
drop policy if exists syllabi_select_office on public.syllabi;
create policy syllabi_select_office on public.syllabi for select to authenticated using (public.is_office(school_id));
drop policy if exists ck_select_office on public.checkrides;
create policy ck_select_office on public.checkrides for select to authenticated using (public.is_office(school_id));
drop policy if exists tq_select_office on public.topic_questions;
create policy tq_select_office on public.topic_questions for select to authenticated using (public.is_office(school_id));

-- =====================================================================================
-- Part 74 (2.3): import a student from a training report. Instructors can now import students too (one at a time,
-- from the Students page); the student is theirs unless they pick another instructor. Opening balances stay owner-only.
-- =====================================================================================
create or replace function public.import_students(p_school uuid, p_rows jsonb) returns integer
language plpgsql security definer set search_path = public as $$
declare r jsonb; sid uuid; ins uuid; n integer := 0; hrs jsonb; k text; bal numeric; billing boolean := public.billing_on(p_school);
begin
  -- Part 74: instructors may import too (one student from a training report); opening balances stay owner-only
  if not (public.is_admin(p_school) or exists (select 1 from members m where m.school_id = p_school and m.user_id = auth.uid() and m.active and (m.role = 'instructor' or 'instructor' = any(coalesce(m.also, '{}'))))) then raise exception 'Only an owner or an instructor can import.'; end if;
  if jsonb_typeof(p_rows) <> 'array' or jsonb_array_length(p_rows) > 500 then raise exception 'Import up to 500 students at a time.'; end if;
  for r in select * from jsonb_array_elements(p_rows) loop
    if char_length(btrim(coalesce(r->>'name', ''))) < 2 then raise exception 'Row %: every student needs a name.', n + 1; end if;
    select m.user_id into ins from members m where m.school_id = p_school and m.active and (lower(m.display_name) = lower(btrim(coalesce(r->>'instructor', ''))) or m.user_id::text = coalesce(r->>'instructor_id', '')) limit 1;
    insert into students (school_id, name, goal, created_by) values (p_school, left(btrim(r->>'name'), 80), left(coalesce(r->>'goal', ''), 80), coalesce(ins, auth.uid())) returning id into sid;
    update people set email = left(lower(btrim(coalesce(r->>'email', ''))), 120), phone = left(regexp_replace(coalesce(r->>'phone', ''), '[^0-9+()\-. x]', '', 'g'), 30)
      where student_id = sid and (coalesce(r->>'email', '') <> '' or coalesce(r->>'phone', '') <> '');
    hrs := '{}'::jsonb;
    foreach k in array array['total', 'pic', 'dual', 'solo', 'xcDual', 'xcSolo', 'xcPic', 'inst', 'nightDual', 'nightLdg', 'nightPic', 'flights'] loop
      if coalesce(r->>k, '') ~ '^\d+(\.\d+)?$' and (r->>k)::numeric > 0 then hrs := hrs || jsonb_build_object(k, least((r->>k)::numeric, 30000)); end if;
    end loop;
    if coalesce(r->>'note', '') <> '' then hrs := hrs || jsonb_build_object('note', left(r->>'note', 300)); end if;
    if hrs <> '{}'::jsonb then insert into student_prior (student_id, school_id, data) values (sid, p_school, hrs) on conflict (student_id) do update set data = excluded.data, updated_at = now(); end if;
    bal := case when coalesce(r->>'balance', '') ~ '^-?\d+(\.\d{1,2})?$' then (r->>'balance')::numeric end;
    if billing and public.is_admin(p_school) and bal is not null and bal > 0 then
      insert into charges (school_id, student_id, day, description, qty, rate, amount, created_by) values (p_school, sid, current_date, 'Opening balance (imported)', 1, bal, bal, auth.uid());
    end if;
    n := n + 1;
  end loop;
  insert into audit_log (school_id, action, target, detail) values (p_school, 'students_imported', null, jsonb_build_object('count', n));
  return n;
end $$;
revoke all on function public.import_students(uuid, jsonb) from public, anon;
grant execute on function public.import_students(uuid, jsonb) to authenticated;

-- =====================================================================================
-- Part 75 (2.3): parts sorted into categories with a counting unit (quarts, cans, boxes), and a shipment log:
-- when a pallet of oil or a case of filters comes in, maintenance counts it in and the cost is kept.
-- =====================================================================================
alter table public.parts add column if not exists category text not null default '' check (char_length(category) <= 40);
alter table public.parts add column if not exists unit text not null default 'each' check (char_length(unit) <= 20);
create table if not exists public.part_buys (
  id         bigserial primary key,
  school_id  uuid not null references public.schools(id) on delete cascade,
  part_id    uuid references public.parts(id) on delete set null,
  day        date not null default current_date,
  qty        numeric not null check (qty > 0 and qty <= 100000),
  packs      integer not null default 1 check (packs between 1 and 10000),
  pack_size  numeric not null default 1 check (pack_size > 0 and pack_size <= 100000),
  total      numeric not null default 0 check (total >= 0 and total <= 1000000),
  vendor     text not null default '' check (char_length(vendor) <= 60),
  created_by uuid default auth.uid(),
  created_at timestamptz not null default now()
);
create index if not exists part_buys_school on public.part_buys (school_id, day desc);
alter table public.part_buys enable row level security;
grant select, insert, delete on public.part_buys to authenticated;
grant usage, select on sequence public.part_buys_id_seq to authenticated;
revoke all on public.part_buys from anon;
drop policy if exists part_buys_select on public.part_buys;
drop policy if exists part_buys_insert on public.part_buys;
drop policy if exists part_buys_delete on public.part_buys;
create policy part_buys_select on public.part_buys for select to authenticated using (public.is_maint(school_id) or public.is_admin(school_id) or public.is_office(school_id));
create policy part_buys_insert on public.part_buys for insert to authenticated with check ((public.is_maint(school_id) or public.is_admin(school_id)) and created_by = auth.uid());
create policy part_buys_delete on public.part_buys for delete to authenticated using (public.is_maint(school_id) or public.is_admin(school_id));

-- =====================================================================================
-- Part 76 (2.3): payroll for everyone on staff, not only instructors. An hourly rate for work that isn't flying or ground
-- teaching (the office, maintenance, a front desk), and a timesheet: the owner enters hours for anyone, and each person
-- can log their own. The owner can also add extra pay: a bonus or lump sum, or hours on a special task at their own rate.
-- Payroll, Finances and the owner's School stats count all of it.
-- =====================================================================================
alter table public.instructor_pay add column if not exists hourly_rate numeric(8,2) not null default 0 check (hourly_rate >= 0);
create table if not exists public.staff_hours (
  id         bigserial primary key,
  school_id  uuid not null references public.schools(id) on delete cascade,
  user_id    uuid not null,
  day        date not null default current_date,
  hours      numeric(5,2) not null check (hours > 0 and hours <= 24),
  note       text not null default '' check (char_length(note) <= 200),
  entered_by uuid default auth.uid(),
  created_at timestamptz not null default now()
);
create index if not exists staff_hours_school on public.staff_hours (school_id, day desc);
-- extra pay on the same list: a bonus or lump sum (amount), or hours on a special task at their own rate (rate)
alter table public.staff_hours add column if not exists amount numeric(10,2) not null default 0;
alter table public.staff_hours add column if not exists rate numeric(8,2);
alter table public.staff_hours add column if not exists kind text not null default 'hours';
alter table public.staff_hours drop constraint if exists staff_hours_hours_check;
alter table public.staff_hours drop constraint if exists staff_hours_pay_check;
alter table public.staff_hours add constraint staff_hours_pay_check check (hours >= 0 and hours <= 24 and amount >= 0 and amount <= 100000
  and (rate is null or (rate >= 0 and rate <= 10000)) and kind in ('hours', 'task', 'bonus') and (hours > 0 or amount > 0));
alter table public.staff_hours enable row level security;
grant select, insert, delete on public.staff_hours to authenticated;
grant usage, select on sequence public.staff_hours_id_seq to authenticated;
revoke all on public.staff_hours from anon;
drop policy if exists sh_select on public.staff_hours;
drop policy if exists sh_insert on public.staff_hours;
drop policy if exists sh_delete on public.staff_hours;
create policy sh_select on public.staff_hours for select to authenticated using (public.is_admin(school_id) or user_id = auth.uid()
  or (public.is_office(school_id) and coalesce((select (settings->'payroll'->>'officePay')::boolean from schools where id = staff_hours.school_id), false)));
create policy sh_insert on public.staff_hours for insert to authenticated with check (entered_by = auth.uid()
  and exists (select 1 from members m where m.school_id = staff_hours.school_id and m.user_id = staff_hours.user_id and m.active)
  and (public.is_admin(school_id) or (user_id = auth.uid() and kind = 'hours' and amount = 0 and rate is null and day <= current_date and day >= current_date - 31)));
create policy sh_delete on public.staff_hours for delete to authenticated using (public.is_admin(school_id) or (user_id = auth.uid() and created_at >= now() - interval '14 days'));

-- =====================================================================================
-- Part 77: the school decides who does what.
--  * Time off can be approved by the office, or by the owner, chief instructor or office (settings.timeOff.approver:
--    owner | chief | either | office | any). The office approvers are told about each request. The owner can always
--    step in when the office approves.
--  * Instructor and staff pay can be handled by the office even when the owner does the billing, and the other way round:
--    the office reads pay rates when settings.payroll.officePay is on, whether or not it bills students.
-- =====================================================================================
create or replace function public.time_off_approver(p_school uuid) returns boolean
language sql stable security definer set search_path = public as $$
  with w as (select coalesce((select settings->'timeOff'->>'approver' from schools where id = p_school), 'owner') as who)
  select (public.is_admin(p_school) and (select who from w) in ('owner', 'either', 'any', 'office'))
      or (public.is_chief(p_school) and (select who from w) in ('chief', 'either', 'any'))
      or (public.is_admin(p_school) and (select who from w) = 'chief'
          and not exists (select 1 from members where school_id = p_school and active and can_edit_syllabus))
      or (public.is_office(p_school) and (select who from w) in ('office', 'any'));
$$;
-- the existing trigger tells the owner and chief instructors; this one tells whoever else the setting names
create or replace function public.time_off_notify_more() returns trigger
language plpgsql security definer set search_path = public as $$
declare who text; nm text; chiefs boolean;
begin
  if new.status <> 'pending' then return new; end if;
  select coalesce(settings->'timeOff'->>'approver', 'owner') into who from schools where id = new.school_id;
  if who not in ('office', 'any') then return new; end if;
  select display_name into nm from members where school_id = new.school_id and user_id = new.user_id;
  chiefs := exists (select 1 from members c where c.school_id = new.school_id and c.active and c.can_edit_syllabus);
  perform public.notify(new.school_id, m.user_id, 'timeoff', coalesce(nm, 'Someone') || ' asks for time off',
    to_char(new.starts, 'Mon DD') || case when new.ends > new.starts then ' – ' || to_char(new.ends, 'Mon DD') else '' end || case when new.note <> '' then ' · ' || new.note else '' end,
    jsonb_build_object('timeoff', new.id))
  from members m join schools s on s.id = m.school_id
  where m.school_id = new.school_id and m.active and m.user_id <> new.user_id
    and ((m.role <> 'admin' and not m.can_edit_syllabus and exists (select 1 from unnest(array[m.role] || coalesce(m.also, '{}'::text[])) r where r <> 'admin' and public.role_can(r, 'office', s.settings)))
      or (who = 'any' and m.role = 'admin' and chiefs)
      or (who = 'any' and m.can_edit_syllabus and m.role <> 'admin'));
  return new;
end $$;
drop trigger if exists time_off_notify_more on public.time_off;
create trigger time_off_notify_more after insert on public.time_off for each row execute function public.time_off_notify_more();
revoke all on function public.time_off_notify_more() from public, anon;

drop policy if exists ip_select on public.instructor_pay;
create policy ip_select on public.instructor_pay for select to authenticated using (public.is_admin(school_id) or user_id = auth.uid()
  or (public.is_office(school_id) and coalesce((select (s.settings->'payroll'->>'officePay')::boolean from schools s where s.id = instructor_pay.school_id), false)));
-- open hours and late-cancel / no-show fees are scheduling settings
create or replace function public.setting_group(k text) returns text
language sql immutable as $$
  select case
    when k in ('durations', 'cancelHours', 'dutyBuffer', 'dutyWarn', 'fillSlots', 'openFlights', 'rebook', 'openHours', 'fees') then 'schedule'
    when k in ('msgTemplates', 'msgGroups') then 'messages'
    when k in ('mxTimes') then 'mxtimes'
    when k in ('fuel', 'mxLabor', 'payMethods', 'qb', 'priceList') then 'money'
    when k in ('mxMode', 'mxChecklists', 'mxQr', 'parts', 'workOrders') then 'maintenance'
    when k in ('clubRules', 'clubPdf', 'renterRules', 'renterReqs', 'renterTools') then 'renters'
    when k in ('pub', 'prospect', 'firstFlight', 'pubDesign', 'discovery', 'gift') then 'prospects'
    when k in ('mins', 'rules', 'safetySys') then 'safety'
    when k in ('signupForm', 'hobbsCheck', 'docItems', 'reminders', 'licenseScan') then 'office'
    when k in ('part', 'reqs141', 'instrTools', 'readiness', 'stageChecks') then 'training'
    else null end;
$$;


-- =====================================================================================
-- Part 78: more ways for a school to set itself up.
--  * Renters cancel their own rentals up to settings.renterCancelHours before (0 or empty = any time before it starts).
--  * The billing hold can cover students and renters, students only or renters only (settings.holdFor: '' | students | renters).
--  * Reimbursement notices can go to the office only (settings.fuel.reimburse: admin | office | officeonly).
--  * The weekly summary can go to the office too (settings.weekly.to: owner | chief | office | all).
--  * Student time-off notices can go to the office only (settings.stuSched.awayTell: instructor | both | office).
--  * Stage checks can go to instructors the school picks (settings.stageChecks: { who: chief | any | list, givers: [user ids] }).
-- =====================================================================================
create or replace function public.renter_cancel(p_booking uuid) returns void
language plpgsql security definer set search_path = public as $$
declare h numeric;
begin
  h := coalesce((select nullif(settings->>'renterCancelHours', '')::numeric from schools where id = public.renter_school()), 0);
  update bookings set status = 'cancelled' where id = p_booking and person_id = public.my_person() and kind = 'rental' and status = 'booked'
    and starts > now() + make_interval(mins => (h * 60)::int) and school_id = public.renter_school();
  if not found then
    if h > 0 then raise exception 'Rentals can be cancelled here up to % hours before. Call the office.', h; end if;
    raise exception 'That booking can''t be cancelled here. Call the office.';
  end if;
end $$;
alter table public.schools drop constraint if exists schools_rentercancel_ok;
alter table public.schools add constraint schools_rentercancel_ok check (settings->'renterCancelHours' is null or jsonb_typeof(settings->'renterCancelHours') = 'null'
  or (jsonb_typeof(settings->'renterCancelHours') = 'number' and (settings->>'renterCancelHours')::numeric between 0 and 168));

create or replace function public.bookings_unpaid_hold() returns trigger
language plpgsql security definer set search_path = public as $$
declare lim int; n int; hf text;
begin
  if new.student_id is null or new.status <> 'booked' or new.kind = 'maintenance' then return new; end if;
  if tg_op = 'UPDATE' and old.status = 'booked' and old.student_id is not distinct from new.student_id then return new; end if;
  select nullif(settings->>'holdAfter', '')::int, coalesce(settings->>'holdFor', '') into lim, hf from schools where id = new.school_id;
  if lim is null or lim < 1 or public.is_billing(new.school_id) then return new; end if;
  if (hf = 'students' and new.kind = 'rental') or (hf = 'renters' and new.kind <> 'rental') then return new; end if;
  n := public.unpaid_flights(new.student_id);
  if n >= lim then raise exception 'Billing hold: % unpaid flight(s). They need to pay before booking more (the office can still book).', n; end if;
  return new;
end $$;

create or replace function public.log_fuel(p_booking uuid, p_aircraft uuid, p_kind text, p_qty numeric, p_amount numeric, p_paid text, p_card uuid, p_vendor text, p_receipt text, p_receipt_status text default 'none')
returns uuid language plpgsql security definer set search_path = public as $$
declare os oil_stock; b bookings; ac uuid; sc uuid; ok boolean := false; nid uuid; nm text; u uuid; st jsonb; routes jsonb; amt numeric; who text;
begin
  if p_kind not in ('fuel', 'oil') then raise exception 'Pick fuel or oil'; end if;
  if p_qty is null or p_qty <= 0 or p_qty > 500 then raise exception 'Enter how many % you bought', case when p_kind = 'fuel' then 'gallons' else 'quarts' end; end if;
  if p_paid not in ('company_card', 'fuel_card', 'fbo_account', 'school_tank', 'school_oil', 'own_money', 'cash', 'other') then raise exception 'Pick how it was paid'; end if;
  if coalesce(p_receipt, '') <> '' and p_receipt !~* '^https?://' then raise exception 'The receipt link should start with https://'; end if;
  if coalesce(p_receipt_status, 'none') not in ('none', 'photo', 'link', 'paper_awaiting') then raise exception 'Bad receipt'; end if;
  if p_booking is not null then
    select * into b from bookings where id = p_booking; if b.id is null or b.aircraft_id is null then raise exception 'That flight has no airplane'; end if;
    ac := b.aircraft_id; sc := b.school_id;
    ok := public.is_staff(sc) or b.instructor_id = auth.uid() or (b.person_id is not null and b.person_id = public.my_person())
      or (b.student_id is not null and exists (select 1 from student_accounts sa where sa.user_id = auth.uid() and sa.student_id = b.student_id));
  else
    ac := p_aircraft; select school_id into sc from aircraft where id = ac; if sc is null then raise exception 'Pick the airplane'; end if;
    ok := public.is_staff(sc) or exists (select 1 from public.renter_fleet() f where f.aircraft_id = ac);
  end if;
  if not ok then raise exception 'Not allowed'; end if;
  select coalesce(settings->'fuel', '{}'::jsonb) into st from schools where id = sc;
  routes := coalesce(st->'routes', '["plane_card","pilot_card","fbo_account","own_money"]'::jsonb);
  -- the way of paying must be one the school uses
  if p_paid = 'school_oil' and p_kind <> 'oil' then raise exception 'The school''s own oil is for oil only'; end if;
  if not (p_paid = 'school_oil' or (p_paid in ('company_card', 'fuel_card') and (routes ? 'plane_card' or routes ? 'pilot_card')) or (p_paid = 'fbo_account' and routes ? 'fbo_account')
      or (p_paid = 'school_tank' and routes ? 'school_tank') or (p_paid = 'own_money' and routes ? 'own_money') or p_paid in ('cash', 'other')) then
    raise exception 'The school doesn''t take that way of paying for fuel'; end if;
  if p_paid = 'school_oil' then
    -- the school's own oil: the price per quart is set by the owner or maintenance; nobody types a cost
    select * into os from oil_stock where school_id = sc for update;
    if os.school_id is null or not os.own then raise exception 'The school isn''t set up to use its own oil'; end if;
    amt := round(p_qty * os.price, 2);
    if os.how = 'bulk' then
      update oil_stock set on_hand = greatest(on_hand - p_qty, 0) where school_id = sc returning * into os;
      if os.on_hand <= os.low and not os.warned and os.alert <> 'off' then
        for u in select m.user_id from members m where m.school_id = sc and m.active and (
            (os.alert in ('maint', 'maint_owner') and (m.role = 'maintenance' or 'maintenance' = any(coalesce(m.also, '{}'))))
            or (os.alert in ('owner', 'maint_owner') and m.role = 'admin')) loop
          perform public.notify(sc, u, 'aircraft', 'Oil is running low', os.on_hand || ' qt left on the shelf. Time to order more.', jsonb_build_object('oil', true));
        end loop;
        update oil_stock set warned = true where school_id = sc;
      end if;
    end if;
  elsif p_paid = 'school_tank' then amt := round(p_qty * coalesce(nullif(st->>(case when p_kind = 'fuel' then 'tankPrice' else 'oilPrice' end), '')::numeric, 0), 2);
  else if p_amount is null or p_amount < 0 or p_amount > 20000 then raise exception 'Enter what you paid'; end if; amt := round(p_amount, 2); end if;
  if p_card is not null and not exists (select 1 from pay_cards c where c.id = p_card and c.school_id = sc and c.active) then raise exception 'That card isn''t one of the school''s'; end if;
  insert into expenses (school_id, day, category, aircraft_id, amount, vendor, note, receipt_link, paid_with, card_id, paid_by, booking_id, qty, source, receipt_status, created_by)
  values (sc, current_date, p_kind, ac, amt, left(coalesce(p_vendor, ''), 80),
          p_qty || case when p_kind = 'fuel' then ' gal fuel' else ' qt oil' end, coalesce(p_receipt, ''),
          case when p_card is not null then coalesce((select kind from pay_cards where id = p_card), 'company_card') else p_paid end, p_card,
          case when p_paid = 'own_money' then auth.uid() end, p_booking, p_qty, 'pilot', coalesce(p_receipt_status, 'none'), auth.uid())
  returning id into nid;
  if p_paid = 'own_money' then
    select coalesce(m.display_name, p.name, 'A pilot') into nm from (select 1) x left join members m on m.school_id = sc and m.user_id = auth.uid() left join people p on p.id = public.my_person();
    who := coalesce(st->>'reimburse', 'admin');
    for u in select m.user_id from members m where m.school_id = sc and m.active and ((m.role = 'admin' and who <> 'officeonly') or (who in ('office', 'officeonly') and m.role <> 'admin' and (m.role = 'office' or 'office' = any(m.also)))) loop
      perform public.notify(sc, u, 'money', 'Reimburse ' || nm, '$' || amt || ' for ' || p_qty || case when p_kind = 'fuel' then ' gal of fuel' else ' qt of oil' end || '.', jsonb_build_object('expense', nid));
    end loop;
  end if;
  return nid;
end $$;

create or replace function public.queue_weekly_summaries() returns integer
language plpgsql security definer set search_path = public as $$
declare s record; n integer := 0; body text; fl integer; hrs numeric; cn integer; nw integer; sq integer; u uuid;
begin
  for s in select * from schools where coalesce((settings->'weekly'->>'on')::boolean, false)
      and extract(dow from now())::int = coalesce((settings->'weekly'->>'day')::int, 1)
      and (weekly_sent is null or weekly_sent < current_date) loop
    select count(*), coalesce(sum(case when hobbs_in is not null and hobbs_out is not null then hobbs_in - hobbs_out else extract(epoch from ends - starts) / 3600 end), 0)
      into fl, hrs from bookings where school_id = s.id and status = 'done' and kind not in ('ground', 'maintenance') and starts >= now() - interval '7 days';
    select count(*) into cn from bookings where school_id = s.id and status = 'cancelled' and starts >= now() - interval '7 days' and starts < now();
    select count(*) into nw from students where school_id = s.id and created_at >= now() - interval '7 days';
    select count(*) into sq from squawks where school_id = s.id and status <> 'fixed';
    body := fl || ' flights, ' || round(hrs, 1) || ' hours flown, ' || cn || ' cancelled, ' || nw || ' new students, ' || sq || ' open squawks.';
    for u in select m.user_id from members m where m.school_id = s.id and m.active
        and (m.role = 'admin' or (coalesce(s.settings->'weekly'->>'to', 'owner') in ('chief', 'all') and m.can_edit_syllabus)
          or (coalesce(s.settings->'weekly'->>'to', 'owner') in ('office', 'all') and (m.role = 'office' or 'office' = any(m.also)))) loop
      perform public.notify(s.id, u, 'weekly', 'Your week at ' || s.name, body, jsonb_build_object('page', 'stats'));
      n := n + 1;
    end loop;
    update schools set weekly_sent = current_date where id = s.id;
  end loop;
  return n;
end $$;

create or replace function public.add_student_away(p_student uuid, p_from date, p_to date, p_note text) returns uuid
language plpgsql security definer set search_path = public as $$
declare sc uuid := public.student_sched_ok(p_student); nid uuid; nm text; ins uuid; r jsonb := public.sched_rules(sc); mine boolean := coalesce(public.my_student() = p_student, false);
  pend boolean; ttl text; m record;
begin
  if mine and not coalesce((r->>'away')::boolean, true) then raise exception 'Your school doesn''t use this.'; end if;
  if p_from is null or p_to is null or p_to < p_from then raise exception 'The last day can''t be before the first.'; end if;
  if p_to - p_from > 366 then raise exception 'A year at most.'; end if;
  if p_to < current_date then raise exception 'Those days have passed.'; end if;
  if (select count(*) from student_away where student_id = p_student and ends >= current_date) >= 20 then raise exception 'Twenty time-off entries at most.'; end if;
  pend := mine and coalesce((r->>'awayApprove')::boolean, false);
  insert into student_away (school_id, student_id, starts, ends, note, status) values (sc, p_student, p_from, p_to, left(trim(coalesce(p_note, '')), 120), case when pend then 'pending' else 'approved' end) returning id into nid;
  if mine then
    select name, created_by into nm, ins from students where id = p_student;
    ttl := coalesce(nm, 'Your student') || case when pend then ' asks for time off ' else ' is away ' end || to_char(p_from, 'Mon DD') || case when p_to > p_from then '–' || to_char(p_to, 'Mon DD') else '' end;
    if coalesce(r->>'awayTell', 'instructor') <> 'office' then perform public.notify(sc, ins, 'timeoff', ttl, left(coalesce(p_note, ''), 300), jsonb_build_object('student', p_student, 'away', nid)); end if;
    if r->>'awayTell' in ('both', 'office') then
      for m in select user_id from members where school_id = sc and active and role in ('admin', 'office') and user_id is distinct from ins loop
        perform public.notify(sc, m.user_id, 'timeoff', ttl, left(coalesce(p_note, ''), 300), jsonb_build_object('student', p_student, 'away', nid));
      end loop;
    end if;
  end if;
  return nid;
end $$;

create or replace function public.request_stage_check(p_student uuid, p_label text, p_to text)
returns int language plpgsql security definer set search_path = public as $$
declare sc uuid; nm text; n int := 0; r record; who text; mode text; givers jsonb;
begin
  select school_id, name into sc, nm from students where id = p_student; if sc is null then raise exception 'Student not found'; end if;
  if not public.can_see_student(p_student) then raise exception 'Not allowed'; end if;
  select display_name into who from members where school_id = sc and user_id = auth.uid();
  select coalesce(settings->'stageChecks'->>'who', p_to, 'chief'), coalesce(settings->'stageChecks'->'givers', '[]'::jsonb) into mode, givers from schools where id = sc;
  if mode = 'list' and jsonb_array_length(givers) = 0 then mode := 'chief'; end if;
  for r in select m.user_id from members m where m.school_id = sc and m.user_id <> auth.uid() and coalesce(m.active, true)
      and (case when mode = 'list' then givers ? m.user_id::text
           else (m.role = 'admin' or coalesce(m.can_edit_syllabus, false) or (mode = 'any' and m.role = 'instructor')) end) loop
    insert into notifications (school_id, user_id, kind, title, body, ref)
    values (sc, r.user_id, 'stage', left(nm || ' is ready for a stage check', 160), left(coalesce(nullif(p_label, ''), 'Stage check') || coalesce(' · asked by ' || nullif(who, ''), ''), 500), jsonb_build_object('student', p_student));
    n := n + 1;
  end loop;
  return n;
end $$;

alter table public.schools drop constraint if exists schools_stusched_ok;
alter table public.schools add constraint schools_stusched_ok check (settings->'stuSched' is null or (jsonb_typeof(settings->'stuSched') = 'object' and length((settings->'stuSched')::text) <= 600
  and coalesce(settings->'stuSched'->>'reqTo', 'both') in ('both', 'instructor', 'office') and coalesce(settings->'stuSched'->>'awayTell', 'instructor') in ('instructor', 'both', 'office')));
-- these settings are scheduling, money and training settings for whoever may change those groups
create or replace function public.setting_group(k text) returns text
language sql immutable as $$
  select case
    when k in ('durations', 'cancelHours', 'renterCancelHours', 'dutyBuffer', 'dutyWarn', 'fillSlots', 'openFlights', 'rebook', 'openHours', 'fees', 'stuBook') then 'schedule'
    when k in ('msgTemplates', 'msgGroups', 'notices') then 'messages'
    when k in ('mxTimes') then 'mxtimes'
    when k in ('fuel', 'mxLabor', 'payMethods', 'qb', 'priceList') then 'money'
    when k in ('mxMode', 'mxChecklists', 'mxQr', 'parts', 'workOrders') then 'maintenance'
    when k in ('clubRules', 'clubPdf', 'renterRules', 'renterReqs', 'renterTools', 'renter') then 'renters'
    when k in ('pub', 'prospect', 'firstFlight', 'pubDesign', 'discovery', 'gift') then 'prospects'
    when k in ('mins', 'rules', 'safetySys') then 'safety'
    when k in ('signupForm', 'hobbsCheck', 'docItems', 'reminders', 'licenseScan') then 'office'
    when k in ('part', 'reqs141', 'instrTools', 'readiness', 'stageChecks') then 'training'
    else null end;
$$;

-- who gets which notices: the school can stop a staff role getting a kind of notice
-- (settings.notices = { group: ["owner" | "chief" | "instructor" | "office" | "maintenance", ...] } lists the roles turned off).
-- Students and renters always get their own notices. A person with several roles still gets it if any of their roles is on.
create or replace function public.notice_group(k text) returns text
language sql immutable as $$
  select case
    when k in ('booking', 'booked', 'changed', 'cancelled', 'swap') then 'bookings'
    when k in ('request', 'answer') then 'requests'
    when k = 'timeoff' then 'timeoff'
    when k = 'slot' then 'slots'
    when k in ('squawk', 'aircraft') then 'airplanes'
    when k = 'parts' then 'parts'
    when k in ('money', 'payment', 'payclaim', 'receipt') then 'money'
    when k = 'hobbs' then 'hobbs'
    when k = 'safety' then 'safety'
    when k in ('prospect', 'renter') then 'signups'
    when k = 'stage' then 'stage'
    else null end;
$$;
create or replace function public.notify(p_school uuid, p_user uuid, p_kind text, p_title text, p_body text, p_ref jsonb) returns void
language plpgsql security definer set search_path = public as $$
declare g text := public.notice_group(p_kind); off jsonb; m members;
begin
  if p_user is null or p_user = auth.uid() then return; end if;
  if g is not null then
    select settings->'notices'->g into off from schools where id = p_school;
    if jsonb_typeof(off) = 'array' and jsonb_array_length(off) > 0 then
      select * into m from members where school_id = p_school and user_id = p_user and active limit 1;
      if m.user_id is not null and not (
           (m.role = 'admin' and not off ? 'owner')
        or (coalesce(m.can_edit_syllabus, false) and not off ? 'chief')
        or ((m.role = 'instructor' or 'instructor' = any(coalesce(m.also, '{}'))) and not off ? 'instructor')
        or ((m.role = 'office' or 'office' = any(coalesce(m.also, '{}'))) and not off ? 'office')
        or ((m.role = 'maintenance' or 'maintenance' = any(coalesce(m.also, '{}'))) and not off ? 'maintenance')
        or m.role not in ('admin', 'instructor', 'office', 'maintenance')) then return; end if;
    end if;
  end if;
  insert into notifications (school_id, user_id, kind, title, body, ref) values (p_school, p_user, left(p_kind, 30), left(p_title, 160), left(coalesce(p_body, ''), 500), coalesce(p_ref, '{}'::jsonb));
end $$;
revoke all on function public.notify(uuid, uuid, text, text, text, jsonb) from public, anon, authenticated;
alter table public.schools drop constraint if exists schools_notices_ok;
alter table public.schools add constraint schools_notices_ok check (settings->'notices' is null or (jsonb_typeof(settings->'notices') = 'object' and length((settings->'notices')::text) <= 2000));

-- renters: the school can cap how many rentals one renter has booked at once (settings.renter.maxActive; 0 = no cap)
create or replace function public.renter_book(p_aircraft uuid, p_starts timestamptz, p_ends timestamptz) returns uuid
language plpgsql security definer set search_path = public as $$
declare sc uuid := public.renter_school(); me uuid := public.my_person(); v_id uuid; maxh numeric; ahead int; miss text[];
begin
  if sc is null then raise exception 'Your renter access is off. Ask the office.'; end if;
  miss := public.renter_reqs_missing(me);
  if array_length(miss, 1) > 0 then raise exception 'Before you can book, the office needs to approve: %', array_to_string(miss, ', '); end if;
  if not exists (select 1 from public.renter_fleet() f where f.aircraft_id = p_aircraft) then raise exception 'Pick one of the rental airplanes'; end if;
  -- the club's currency rule, only if the school set one (settings.renterRules.days)
  if coalesce(nullif((select settings->'renterRules'->>'days' from schools where id = sc), '')::int, 0) > 0
     and exists (select 1 from bookings where person_id = me and status = 'done')
     and (select max(starts)::date from bookings where person_id = me and status = 'done') < current_date - (select (settings->'renterRules'->>'days')::int from schools where id = sc) then
    raise exception 'It''s been more than % days since you flew here. Book a checkout with an instructor first.', (select settings->'renterRules'->>'days' from schools where id = sc);
  end if;
  select coalesce(nullif(settings->'renter'->>'maxH', '')::numeric, 8), coalesce(nullif(settings->'renter'->>'days', '')::int, 60) into maxh, ahead from schools where id = sc;
  if p_starts is null or p_ends is null or p_ends <= p_starts then raise exception 'The end has to be after the start'; end if;
  if p_starts < now() then raise exception 'That time has already passed'; end if;
  if p_ends - p_starts > make_interval(mins => (maxh * 60)::int) then raise exception 'Rentals here are up to % hours. Call the office for longer trips.', maxh; end if;
  if p_starts > now() + make_interval(days => ahead) then raise exception 'You can book up to % days ahead.', ahead; end if;
  if coalesce(nullif((select settings->'renter'->>'maxActive' from schools where id = sc), '')::int, 0) > 0
     and (select count(*) from bookings where person_id = me and school_id = sc and kind = 'rental' and status = 'booked' and starts > now())
         >= (select (settings->'renter'->>'maxActive')::int from schools where id = sc) then
    raise exception 'You can have % rentals booked at a time. Fly or cancel one first.', (select settings->'renter'->>'maxActive' from schools where id = sc);
  end if;
  -- weekend limit (settings.renter.maxWeekend): rentals that start on a Saturday or Sunday, in the school's time zone
  if coalesce(nullif((select settings->'renter'->>'maxWeekend' from schools where id = sc), '')::int, 0) > 0
     and extract(isodow from p_starts at time zone coalesce((select nullif(settings->>'tz', '') from schools where id = sc), 'UTC')) in (6, 7)
     and (select count(*) from bookings b where b.person_id = me and b.school_id = sc and b.kind = 'rental' and b.status = 'booked' and b.starts > now()
            and extract(isodow from b.starts at time zone coalesce((select nullif(settings->>'tz', '') from schools where id = sc), 'UTC')) in (6, 7))
         >= (select (settings->'renter'->>'maxWeekend')::int from schools where id = sc) then
    raise exception 'You can have % weekend rental(s) booked at a time, so everyone gets a turn. Fly or cancel one first, or pick a weekday.', (select settings->'renter'->>'maxWeekend' from schools where id = sc);
  end if;
  begin
    insert into bookings (school_id, kind, aircraft_id, person_id, who, starts, ends, status, created_by)
      values (sc, 'rental', p_aircraft, me, left((select name from people where id = me), 60), p_starts, p_ends, 'booked', auth.uid()) returning id into v_id;
  exception when exclusion_violation then raise exception 'That airplane is already booked then. Pick another time.';
  end;
  return v_id;
end $$;

-- =====================================================================================
-- Part 79: students book lessons themselves, the school's way.
-- settings.stuBook = { who: 'all' (every student sees open times, the default) | 'allowed' (only students their instructor or the office allows),
--                      with: 'own' (their own instructor, the default) | 'any' (any instructor who teaches),
--                      direct: false (picking a time sends a request the instructor or office confirms, the default) | true (it's booked) }
-- A student sees open times (inside each instructor's weekly hours, not booked, 2+ hours from now), sooner first,
-- with one instructor or with everyone they may book, and books one as a lesson.
-- =====================================================================================
create or replace function public.student_open_hours(p_tz text default 'UTC', p_days int default 14, p_instructor uuid default null)
returns table (instructor_id uuid, instructor text, starts timestamptz, ends timestamptz)
language plpgsql stable security definer set search_path = public as $$
declare s students; st jsonb; ok boolean; mode text; ins record; av jsonb; d date; wd text; r jsonb; ws timestamptz; we timestamptz; cur timestamptz; bk record; tz text;
  arr jsonb; pa text; pp text; pe text; pz text;
begin
  tz := case when p_tz is not null and exists (select 1 from pg_timezone_names where name = p_tz) then p_tz else 'UTC' end;
  select * into s from students x where x.id = public.my_student();
  if s.id is null then return; end if;
  select coalesce(settings->'stuBook', '{}'::jsonb) into st from schools where id = s.school_id;
  ok := coalesce(s.self_book, false) or coalesce(st->>'who', 'all') = 'all';
  if not ok then return; end if;
  mode := coalesce(st->>'with', 'own');
  -- an instructor without exact open hours: their usual mornings, afternoons and evenings count, using the school's part-of-day times
  select coalesce(settings->'stuSched'->'parts'->>'am', '08:00'), coalesce(settings->'stuSched'->'parts'->>'pm', '13:00'), coalesce(settings->'stuSched'->'parts'->>'eve', '17:00') into pa, pp, pe from schools where id = s.school_id;
  begin pz := to_char(least(pe::time + interval '3 hours', '22:00'::time), 'HH24:MI'); exception when others then pa := '08:00'; pp := '13:00'; pe := '17:00'; pz := '20:00'; end;
  for ins in select m.user_id, m.display_name from members m
      where m.school_id = s.school_id and m.active
        and ((m.role = 'admin' and m.also is null) or m.role = 'instructor' or 'instructor' = any(coalesce(m.also, '{}')))
        and (case when mode = 'any' then true else m.user_id = s.created_by end)
        and (p_instructor is null or m.user_id = p_instructor) loop
    select data into av from availability where user_id = ins.user_id and school_id = s.school_id;
    if av is null or (jsonb_typeof(av->'hours') <> 'object' and jsonb_typeof(av->'blocks') <> 'object') then continue; end if;
    for i in 0..least(greatest(coalesce(p_days, 14), 1), 28) loop
      d := (now() at time zone tz)::date + i; wd := to_char(d, 'Dy');
      if jsonb_typeof(av->'hours') = 'object' then arr := case when jsonb_typeof(av->'hours'->wd) = 'array' then av->'hours'->wd else '[]'::jsonb end;
      else arr := '[]'::jsonb;
        if av->'blocks'->wd->>'am' in ('pref', 'ok') then arr := arr || jsonb_build_array(jsonb_build_array(pa, pp)); end if;
        if av->'blocks'->wd->>'pm' in ('pref', 'ok') then arr := arr || jsonb_build_array(jsonb_build_array(pp, pe)); end if;
        if av->'blocks'->wd->>'eve' in ('pref', 'ok') then arr := arr || jsonb_build_array(jsonb_build_array(pe, pz)); end if;
      end if;
      for r in select value from jsonb_array_elements(arr) loop
        begin ws := (d + (r->>0)::time) at time zone tz; we := (d + (r->>1)::time) at time zone tz; exception when others then continue; end;
        if we <= ws then continue; end if;
        cur := greatest(ws, now() + interval '2 hours');
        for bk in select b.starts, b.ends from bookings b where b.school_id = s.school_id and b.instructor_id = ins.user_id and b.status = 'booked' and b.starts < we and b.ends > cur order by b.starts loop
          if bk.starts - cur >= interval '1 hour' then instructor_id := ins.user_id; instructor := ins.display_name; starts := cur; ends := bk.starts; return next; end if;
          cur := greatest(cur, bk.ends);
        end loop;
        if we - cur >= interval '1 hour' then instructor_id := ins.user_id; instructor := ins.display_name; starts := cur; ends := we; return next; end if;
      end loop;
    end loop;
  end loop;
end $$;
revoke all on function public.student_open_hours(text, int, uuid) from public, anon;
grant execute on function public.student_open_hours(text, int, uuid) to authenticated;
-- the student's own list of instructors they may book (names only)
create or replace function public.student_book_rules() returns jsonb
language sql stable security definer set search_path = public as $$
  select jsonb_build_object('who', coalesce(sc.settings->'stuBook'->>'who', 'all'), 'with', coalesce(sc.settings->'stuBook'->>'with', 'own'),
    'allowed', coalesce(s.self_book, false) or coalesce(sc.settings->'stuBook'->>'who', 'all') = 'all', 'mine', s.created_by, 'goal', coalesce(s.goal, ''), 'direct', coalesce((sc.settings->'stuBook'->>'direct')::boolean, false),
    'instructors', coalesce((select jsonb_agg(jsonb_build_object('id', m.user_id, 'name', m.display_name) order by m.display_name) from members m
       where m.school_id = s.school_id and m.active and ((m.role = 'admin' and m.also is null) or m.role = 'instructor' or 'instructor' = any(coalesce(m.also, '{}')))
         and (coalesce(sc.settings->'stuBook'->>'with', 'own') = 'any' or m.user_id = s.created_by)), '[]'::jsonb))
  from students s join schools sc on sc.id = s.school_id where s.id = public.my_student();
$$;
revoke all on function public.student_book_rules() from public, anon;
grant execute on function public.student_book_rules() to authenticated;
create or replace function public.student_book_hour(p_starts timestamptz, p_ends timestamptz, p_tz text default 'UTC', p_instructor uuid default null)
returns uuid language plpgsql security definer set search_path = public as $$
declare s students; ok boolean; nid uuid; ins uuid;
begin
  select * into s from students x where x.id = public.my_student();
  if s.id is null then raise exception 'Not allowed'; end if;
  if not coalesce((select (settings->'stuBook'->>'direct')::boolean from schools where id = s.school_id), false) then raise exception 'Your school confirms lessons. Send it as a request.'; end if;
  ins := coalesce(p_instructor, s.created_by);
  if p_ends <= p_starts or p_ends - p_starts > interval '4 hours' then raise exception 'Pick a time between 1 and 4 hours'; end if;
  select exists (select 1 from public.student_open_hours(p_tz, 28, ins) h where h.starts <= p_starts and h.ends >= p_ends) into ok;
  if not ok then raise exception 'That time is no longer open'; end if;
  insert into bookings (school_id, kind, instructor_id, student_id, who, starts, ends, status, notes, lesson_title)
    values (s.school_id, 'lesson', ins, s.id, left(s.name, 60), p_starts, p_ends, 'booked', 'Booked by the student', left(coalesce(nullif(trim(s.goal), '') || ' lesson', ''), 80))
    returning bookings.id into nid;
  perform public.notify(s.school_id, ins, 'booked', s.name || ' booked a lesson with you', to_char(p_starts at time zone coalesce(nullif(p_tz, ''), 'UTC'), 'Dy Mon DD HH24:MI'), jsonb_build_object('booking', nid));
  return nid;
end $$;
revoke all on function public.student_book_hour(timestamptz, timestamptz, text, uuid) from public, anon;
grant execute on function public.student_book_hour(timestamptz, timestamptz, text, uuid) to authenticated;
alter table public.schools drop constraint if exists schools_stubook_ok;
alter table public.schools add constraint schools_stubook_ok check (settings->'stuBook' is null or (jsonb_typeof(settings->'stuBook') = 'object'
  and coalesce(settings->'stuBook'->>'who', 'allowed') in ('allowed', 'all') and coalesce(settings->'stuBook'->>'with', 'own') in ('own', 'any')));
-- picking an open time sends a request for that exact time and instructor; they (and the office, if the school's lesson
-- requests go there) are told, and booking it from the request fills in the time, length and instructor
create or replace function public.request_open_hour(p_starts timestamptz, p_ends timestamptz, p_tz text default 'UTC', p_instructor uuid default null, p_note text default '', p_until date default null)
returns uuid language plpgsql security definer set search_path = public as $$
declare s students; ok boolean; ins uuid; rid uuid; r jsonb; dest text; txt text; tz text; m record; nm text;
begin
  select * into s from students x where x.id = public.my_student();
  if s.id is null then raise exception 'Not allowed'; end if;
  r := public.sched_rules(s.school_id);
  if not coalesce((r->>'request')::boolean, true) then raise exception 'Your school doesn''t take lesson requests in the app.'; end if;
  ins := coalesce(p_instructor, s.created_by);
  if p_ends <= p_starts or p_ends - p_starts > interval '4 hours' then raise exception 'Pick a time between 1 and 4 hours'; end if;
  select exists (select 1 from public.student_open_hours(p_tz, 28, ins) h where h.starts <= p_starts and h.ends >= p_ends) into ok;
  if not ok then raise exception 'That time is no longer open'; end if;
  if (select count(*) from requests where from_user = auth.uid() and created_at > now() - interval '1 hour') >= 20 then raise exception 'That''s a lot of requests in an hour. Try again a little later.'; end if;
  tz := case when p_tz is not null and exists (select 1 from pg_timezone_names where name = p_tz) then p_tz else 'UTC' end;
  select display_name into nm from members where school_id = s.school_id and user_id = ins limit 1;
  dest := coalesce(r->>'reqTo', 'both');
  if p_until is not null and (p_until <= (p_starts at time zone tz)::date or p_until > (p_starts at time zone tz)::date + 366) then raise exception 'The last date has to be after the first, and within a year.'; end if;
  txt := coalesce(nullif(trim(s.goal), '') || ' lesson', 'Lesson') || ', ' || to_char(p_starts at time zone tz, 'Dy Mon DD HH24:MI') || ' for '
    || trim(to_char(extract(epoch from p_ends - p_starts) / 3600, 'FM990.0')) || ' h with ' || coalesce(nm, 'an instructor')
    || case when p_until is not null then ', every week until ' || to_char(p_until, 'Mon DD') else '' end;
  insert into requests (school_id, kind, student_id, to_role, to_user, note, meta)
    values (s.school_id, 'lesson', s.id, case when dest = 'office' then 'office' else 'instructor' end, case when dest = 'office' then null else ins end,
      left(trim('Asks for ' || txt || case when coalesce(trim(p_note), '') <> '' then '. ' || trim(p_note) else '' end), 1000),
      jsonb_build_object('slots', jsonb_build_array(jsonb_build_object('day', to_char(p_starts at time zone tz, 'YYYY-MM-DD'), 'part', 'any')),
        'at', to_char(p_starts at time zone tz, 'YYYY-MM-DD"T"HH24:MI'), 'hours', round(extract(epoch from p_ends - p_starts) / 3600, 1), 'instructor', ins,
        'until', case when p_until is not null then to_char(p_until, 'YYYY-MM-DD') end))
    returning id into rid;
  for m in select user_id from members where school_id = s.school_id and active and ((dest <> 'office' and user_id = ins) or (dest <> 'instructor' and (role in ('admin', 'office') or 'office' = any(coalesce(also, '{}'))))) loop
    perform public.notify(s.school_id, m.user_id, 'request', s.name || ' asked for a lesson', left(txt, 300), jsonb_build_object('request', rid));
  end loop;
  return rid;
end $$;
drop function if exists public.request_open_hour(timestamptz, timestamptz, text, uuid, text);
revoke all on function public.request_open_hour(timestamptz, timestamptz, text, uuid, text, date) from public, anon;
grant execute on function public.request_open_hour(timestamptz, timestamptz, text, uuid, text, date) to authenticated;


-- =====================================================================================
-- Part 80: the ratings each instructor teaches (private, instrument, commercial, multi-engine, CFI, sport).
-- Set by the owner or office, or by the instructor themselves. When students may fly with any instructor, they only see
-- instructors who teach the rating they're working toward; their own instructor always shows, and an instructor with
-- no ratings ticked isn't filtered out.
-- =====================================================================================
alter table public.members add column if not exists ratings text[] not null default '{}';
alter table public.members drop constraint if exists members_ratings_ok;
alter table public.members add constraint members_ratings_ok check (ratings <@ array['ppl', 'ir', 'cpl', 'me', 'cfi', 'sport']::text[]);
create or replace function public.goal_rating(p_goal text) returns text
language sql immutable as $$
  select case
    when coalesce(p_goal, '') ~* 'multi' then 'me'
    when coalesce(p_goal, '') ~* '(flight instructor|\mcfi)' then 'cfi'
    when coalesce(p_goal, '') ~* 'instrument' then 'ir'
    when coalesce(p_goal, '') ~* 'commercial' then 'cpl'
    when coalesce(p_goal, '') ~* 'sport' then 'sport'
    when coalesce(p_goal, '') ~* '(private|recreational)' then 'ppl'
    else null end;
$$;
create or replace function public.teaches_goal(p_ratings text[], p_goal text) returns boolean
language sql immutable as $$
  select coalesce(cardinality(p_ratings), 0) = 0 or public.goal_rating(p_goal) is null or public.goal_rating(p_goal) = any(p_ratings);
$$;
create or replace function public.set_member_ratings(p_school uuid, p_user uuid, p_ratings text[]) returns void
language plpgsql security definer set search_path = public as $$
begin
  if not (p_user = auth.uid() or public.is_admin(p_school) or public.is_office(p_school)) then raise exception 'Not allowed'; end if;
  update members set ratings = (select coalesce(array_agg(distinct r order by r), '{}') from unnest(coalesce(p_ratings, '{}')) r where r = any(array['ppl', 'ir', 'cpl', 'me', 'cfi', 'sport']))
    where school_id = p_school and user_id = p_user;
  if not found then raise exception 'Not found'; end if;
end $$;
revoke all on function public.set_member_ratings(uuid, uuid, text[]) from public, anon;
grant execute on function public.set_member_ratings(uuid, uuid, text[]) to authenticated;
create or replace function public.student_open_hours(p_tz text default 'UTC', p_days int default 14, p_instructor uuid default null)
returns table (instructor_id uuid, instructor text, starts timestamptz, ends timestamptz)
language plpgsql stable security definer set search_path = public as $$
declare s students; st jsonb; ok boolean; mode text; ins record; av jsonb; d date; wd text; r jsonb; ws timestamptz; we timestamptz; cur timestamptz; bk record; tz text;
  arr jsonb; pa text; pp text; pe text; pz text;
begin
  tz := case when p_tz is not null and exists (select 1 from pg_timezone_names where name = p_tz) then p_tz else 'UTC' end;
  select * into s from students x where x.id = public.my_student();
  if s.id is null then return; end if;
  select coalesce(settings->'stuBook', '{}'::jsonb) into st from schools where id = s.school_id;
  ok := coalesce(s.self_book, false) or coalesce(st->>'who', 'all') = 'all';
  if not ok then return; end if;
  mode := coalesce(st->>'with', 'own');
  -- an instructor without exact open hours: their usual mornings, afternoons and evenings count, using the school's part-of-day times
  select coalesce(settings->'stuSched'->'parts'->>'am', '08:00'), coalesce(settings->'stuSched'->'parts'->>'pm', '13:00'), coalesce(settings->'stuSched'->'parts'->>'eve', '17:00') into pa, pp, pe from schools where id = s.school_id;
  begin pz := to_char(least(pe::time + interval '3 hours', '22:00'::time), 'HH24:MI'); exception when others then pa := '08:00'; pp := '13:00'; pe := '17:00'; pz := '20:00'; end;
  for ins in select m.user_id, m.display_name from members m
      where m.school_id = s.school_id and m.active
        and ((m.role = 'admin' and m.also is null) or m.role = 'instructor' or 'instructor' = any(coalesce(m.also, '{}')))
        and (case when mode = 'any' then (m.user_id = s.created_by or public.teaches_goal(m.ratings, s.goal)) else m.user_id = s.created_by end)
        and (p_instructor is null or m.user_id = p_instructor) loop
    select data into av from availability where user_id = ins.user_id and school_id = s.school_id;
    if av is null or (jsonb_typeof(av->'hours') <> 'object' and jsonb_typeof(av->'blocks') <> 'object') then continue; end if;
    for i in 0..least(greatest(coalesce(p_days, 14), 1), 28) loop
      d := (now() at time zone tz)::date + i; wd := to_char(d, 'Dy');
      if jsonb_typeof(av->'hours') = 'object' then arr := case when jsonb_typeof(av->'hours'->wd) = 'array' then av->'hours'->wd else '[]'::jsonb end;
      else arr := '[]'::jsonb;
        if av->'blocks'->wd->>'am' in ('pref', 'ok') then arr := arr || jsonb_build_array(jsonb_build_array(pa, pp)); end if;
        if av->'blocks'->wd->>'pm' in ('pref', 'ok') then arr := arr || jsonb_build_array(jsonb_build_array(pp, pe)); end if;
        if av->'blocks'->wd->>'eve' in ('pref', 'ok') then arr := arr || jsonb_build_array(jsonb_build_array(pe, pz)); end if;
      end if;
      for r in select value from jsonb_array_elements(arr) loop
        begin ws := (d + (r->>0)::time) at time zone tz; we := (d + (r->>1)::time) at time zone tz; exception when others then continue; end;
        if we <= ws then continue; end if;
        cur := greatest(ws, now() + interval '2 hours');
        for bk in select b.starts, b.ends from bookings b where b.school_id = s.school_id and b.instructor_id = ins.user_id and b.status = 'booked' and b.starts < we and b.ends > cur order by b.starts loop
          if bk.starts - cur >= interval '1 hour' then instructor_id := ins.user_id; instructor := ins.display_name; starts := cur; ends := bk.starts; return next; end if;
          cur := greatest(cur, bk.ends);
        end loop;
        if we - cur >= interval '1 hour' then instructor_id := ins.user_id; instructor := ins.display_name; starts := cur; ends := we; return next; end if;
      end loop;
    end loop;
  end loop;
end $$;
create or replace function public.student_book_rules() returns jsonb
language sql stable security definer set search_path = public as $$
  select jsonb_build_object('who', coalesce(sc.settings->'stuBook'->>'who', 'all'), 'with', coalesce(sc.settings->'stuBook'->>'with', 'own'),
    'allowed', coalesce(s.self_book, false) or coalesce(sc.settings->'stuBook'->>'who', 'all') = 'all', 'mine', s.created_by, 'goal', coalesce(s.goal, ''), 'direct', coalesce((sc.settings->'stuBook'->>'direct')::boolean, false),
    'instructors', coalesce((select jsonb_agg(jsonb_build_object('id', m.user_id, 'name', m.display_name) order by m.display_name) from members m
       where m.school_id = s.school_id and m.active and ((m.role = 'admin' and m.also is null) or m.role = 'instructor' or 'instructor' = any(coalesce(m.also, '{}')))
         and ((coalesce(sc.settings->'stuBook'->>'with', 'own') = 'any' and public.teaches_goal(m.ratings, s.goal)) or m.user_id = s.created_by)), '[]'::jsonb))
  from students s join schools sc on sc.id = s.school_id where s.id = public.my_student();
$$;
-- what a lesson costs, for the student's estimate: airplane rates and instructor rates (no other money data).
-- The school can hide it (settings.showPrices = false).
create or replace function public.student_prices() returns jsonb
language sql stable security definer set search_path = public as $$
  select case when coalesce((sc.settings->>'showPrices')::boolean, true) then jsonb_build_object(
    'aircraft', coalesce((select jsonb_agg(jsonb_build_object('name', r.name, 'per_hour', r.per_hour, 'basis', r.basis) order by r.name) from rates r where r.school_id = s.school_id and r.kind = 'aircraft'), '[]'::jsonb),
    'instr', (select r.per_hour from rates r where r.school_id = s.school_id and r.kind = 'instructor' and r.ref_id is null limit 1),
    'instrBy', coalesce((select jsonb_object_agg(r.ref_id::text, r.per_hour) from rates r where r.school_id = s.school_id and r.kind = 'instructor' and r.ref_id is not null), '{}'::jsonb),
    'ground', (select r.per_hour from rates r where r.school_id = s.school_id and r.kind = 'ground' and r.ref_id is null limit 1))
  else null end
  from students s join schools sc on sc.id = s.school_id where s.id = public.my_student();
$$;
revoke all on function public.student_prices() from public, anon;
grant execute on function public.student_prices() to authenticated;

-- =====================================================================================
-- Part 81: holds people can see and clear, and one set of counts.
-- Every hold has a type (billing, training, documents, manual), a reason, who set it and how to clear it.
-- Billing and document holds are worked out live; training and manual ones come from staff (students: the student's
-- notes.hold, kept as before; renters and anyone else: person_holds). holds_of() is the one place that decides.
create table if not exists public.person_holds (
  id         uuid primary key default gen_random_uuid(),
  school_id  uuid not null references public.schools(id) on delete cascade,
  person_id  uuid not null references public.people(id) on delete cascade,
  type       text not null default 'manual' check (type in ('billing', 'training', 'documents', 'manual')),
  reason     text not null check (char_length(reason) between 1 and 200),
  set_by     uuid default auth.uid(),
  set_at     timestamptz not null default now(),
  until      date,
  lifted_by  uuid,
  lifted_at  timestamptz
);
create index if not exists person_holds_person_idx on public.person_holds (person_id) where lifted_at is null;
alter table public.person_holds enable row level security;
drop policy if exists person_holds_read on public.person_holds;
create policy person_holds_read on public.person_holds for select to authenticated using (public.is_office(school_id));
revoke all on public.person_holds from anon;
grant select on public.person_holds to authenticated;

create or replace function public.holds_of(p_student uuid, p_person uuid) returns jsonb
language plpgsql stable security definer set search_path = public as $$
declare pp people; st students; S jsonb; out jsonb := '[]'::jsonb; nh jsonb; ty text; why text; is_rent boolean; is_stu boolean; showamt boolean;
  lim int; hf text; n int; bal numeric; oldest date; left_ numeric; r record; miss text[]; od int; dm text; amt text;
begin
  if p_person is not null then select * into pp from people where id = p_person;
  elsif p_student is not null then select * into pp from people where student_id = p_student limit 1; end if;
  select * into st from students where id = coalesce(p_student, pp.student_id);
  S := coalesce((select settings from schools where id = coalesce(st.school_id, pp.school_id)), '{}'::jsonb);
  is_rent := pp.id is not null and exists (select 1 from renter_accounts ra where ra.person_id = pp.id);
  is_stu := st.id is not null and not coalesce(st.archived, false);
  -- a hold staff set on a student
  nh := st.notes->'hold';
  if nh is not null and coalesce((nh->>'on')::boolean, false) and (coalesce(nh->>'until', '') !~ '^\d{4}-\d{2}-\d{2}$' or (nh->>'until')::date >= current_date) then
    why := coalesce(nullif(nh->>'reason', ''), 'On hold') || case when coalesce(nh->>'note', '') <> '' then ' (' || (nh->>'note') || ')' else '' end;
    ty := coalesce(nullif(nh->>'type', ''), case when nh->>'reason' ~* 'financial' then 'billing' when nh->>'reason' ~* 'medical certificate|paperwork' then 'documents'
      when nh->>'reason' ~* 'illness|travel|work or school|personal|break|weather' then 'training' else 'manual' end);
    out := out || jsonb_build_array(jsonb_build_object('src', 'student', 'type', ty, 'reason', why, 'since', nh->>'from',
      'until', coalesce(nullif(nh->>'until', ''), nullif(nh->>'back', '')), 'by', nh->>'by',
      'by_name', (select display_name from members where school_id = st.school_id and user_id::text = nh->>'by' limit 1), 'applies', 'all',
      'sentence', 'You''re on hold: ' || why || '.', 'clear', case when ty = 'billing' then 'Pay what you owe or talk to the office to book again.' else 'Ask the office or your instructor when you''re ready to fly again.' end));
  end if;
  -- holds staff set on a person (renters and anyone without a student record)
  if pp.id is not null then
    for r in select * from person_holds h where h.person_id = pp.id and h.lifted_at is null and (h.until is null or h.until >= current_date) order by h.set_at loop
      out := out || jsonb_build_array(jsonb_build_object('id', r.id, 'src', 'person', 'type', r.type, 'reason', r.reason, 'since', r.set_at::date, 'until', r.until,
        'by', r.set_by, 'by_name', (select display_name from members where school_id = r.school_id and user_id = r.set_by limit 1), 'applies', 'all',
        'sentence', 'You''re on hold: ' || r.reason || '.', 'clear', 'Ask the office to lift it.'));
    end loop;
  end if;
  -- billing: unpaid flights (settings.holdAfter, holdFor) or a balance older than settings.holdOld.days
  lim := coalesce(nullif(S->>'holdAfter', '')::int, 0); hf := coalesce(S->>'holdFor', ''); od := coalesce(nullif(S->'holdOld'->>'days', '')::int, 0);
  if st.id is not null and ((hf = 'students' and is_stu) or (hf = 'renters' and is_rent) or (hf not in ('students', 'renters') and (is_stu or is_rent))) and (lim > 0 or od > 0) then
    bal := greatest(0, coalesce((select sum(amount) from charges where student_id = st.id and not voided), 0) - coalesce((select sum(amount) from payments where student_id = st.id and not voided), 0));
    amt := '$' || to_char(bal, 'FM999999990.00'); showamt := coalesce(S->'holdShow'->>'amt', 'on') <> 'off';
    n := case when lim > 0 then public.unpaid_flights(st.id) else 0 end;
    if lim > 0 and n >= lim then
      out := out || jsonb_build_array(jsonb_build_object('src', 'auto', 'type', 'billing', 'reason', n || ' unpaid flight' || case when n = 1 then '' else 's' end, 'amount', round(bal, 2), 'n', n, 'applies', 'all',
        'sentence', 'You''re on hold: ' || n || ' unpaid flight' || case when n = 1 then '' else 's' end || case when showamt then ' (' || amt || ')' else '' end || '.', 'clear', 'Pay it to book again.'));
    elsif od > 0 and bal > 0.005 then
      left_ := bal; oldest := null;
      for r in select c.day, c.amount from charges c where c.student_id = st.id and not c.voided order by c.day desc loop
        exit when left_ <= 0.005; oldest := r.day; left_ := left_ - r.amount;
      end loop;
      if oldest is not null and current_date - oldest > od then
        out := out || jsonb_build_array(jsonb_build_object('src', 'auto', 'type', 'billing', 'reason', 'a balance older than ' || od || ' days', 'amount', round(bal, 2), 'applies', 'all',
          'sentence', 'You''re on hold: ' || case when showamt then amt else 'a balance' end || ' has been owed for more than ' || od || ' days.', 'clear', 'Pay it to book again.'));
      end if;
    end if;
  end if;
  -- documents (settings.holdDocs.mode: solo = solo flights and rentals only, all = every booking)
  dm := coalesce(S->'holdDocs'->>'mode', 'off');
  if dm in ('solo', 'all') and is_stu then
    miss := array(select d->>'name' from jsonb_array_elements(coalesce(st.notes->'docs'->'items', '[]'::jsonb)) d
                  where not coalesce((d->>'have')::boolean, false) and coalesce(d->>'name', '') !~* '\(if any\)');
    if array_length(miss, 1) > 0 then
      out := out || jsonb_build_array(jsonb_build_object('src', 'auto', 'type', 'documents', 'reason', 'missing ' || array_to_string(miss, ', '), 'applies', dm,
        'sentence', 'You''re on hold: the office still needs your ' || lower(array_to_string(miss, ', ')) || '.', 'clear', 'Bring it to the office to book again.'));
    end if;
  end if;
  if dm in ('solo', 'all') and is_rent then
    miss := public.renter_reqs_missing(pp.id);
    if array_length(miss, 1) > 0 then
      out := out || jsonb_build_array(jsonb_build_object('src', 'auto', 'type', 'documents', 'reason', 'waiting on ' || array_to_string(miss, ', '), 'applies', dm,
        'sentence', 'You''re on hold: the office still needs to approve your ' || lower(array_to_string(miss, ', ')) || '.', 'clear', 'Send it to the office to book again.'));
    end if;
  end if;
  return out;
end $$;
revoke all on function public.holds_of(uuid, uuid) from public, anon, authenticated;

-- the sentence that stops a booking, or null. p_kind: 'lesson' (with an instructor), 'solo' or 'rental'
create or replace function public.hold_stop(p_student uuid, p_person uuid, p_kind text) returns text
language sql stable security definer set search_path = public as $$
  select h->>'sentence' || ' ' || coalesce(h->>'clear', '') from jsonb_array_elements(public.holds_of(p_student, p_person)) h
  where h->>'applies' = 'all' or (h->>'applies' = 'solo' and p_kind <> 'lesson') limit 1;
$$;
revoke all on function public.hold_stop(uuid, uuid, text) from public, anon, authenticated;

-- the signed-in student's or renter's own holds
create or replace function public.my_holds() returns jsonb
language sql stable security definer set search_path = public as $$
  select coalesce((select jsonb_agg(h - 'by') from jsonb_array_elements(
    case when public.my_student() is not null then public.holds_of(public.my_student(), null)
         when public.my_person() is not null then public.holds_of(null, public.my_person()) else '[]'::jsonb end) h), '[]'::jsonb);
$$;
revoke all on function public.my_holds() from public, anon;
grant execute on function public.my_holds() to authenticated;

-- staff: a person's holds. Instructors see their students' holds without amounts unless they have billing access.
create or replace function public.holds_for(p_person uuid default null, p_student uuid default null) returns jsonb
language plpgsql stable security definer set search_path = public as $$
declare sc uuid; sid uuid; v_full boolean;
begin
  select school_id, student_id into sc, sid from people where id = p_person;
  sid := coalesce(p_student, sid);
  if sc is null then select school_id into sc from students where id = sid; end if;
  if sc is null then return '[]'::jsonb; end if;
  if not (public.is_office(sc) or (sid is not null and public.can_see_student(sid))) then return '[]'::jsonb; end if;
  v_full := public.is_office(sc) or public.is_billing(sc) or public.can_do(sc, 'billview');
  return coalesce((select jsonb_agg(case when v_full or not (h->>'type' = 'billing' and h->>'src' = 'auto') then h
      else (h - 'amount') || jsonb_build_object('reason', 'billing', 'sentence', 'On hold: billing.') end)
    from jsonb_array_elements(public.holds_of(sid, p_person)) h), '[]'::jsonb);
end $$;
revoke all on function public.holds_for(uuid, uuid) from public, anon;
grant execute on function public.holds_for(uuid, uuid) to authenticated;

-- who may put someone on hold or lift it: settings.holdWho.who = office (default) | chief | all
create or replace function public.can_hold(p_school uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select public.is_admin(p_school) or public.is_office(p_school)
    or (coalesce((select settings->'holdWho'->>'who' from schools where id = p_school), 'office') = 'chief'
        and exists (select 1 from members where school_id = p_school and user_id = auth.uid() and active and can_edit_syllabus))
    or (coalesce((select settings->'holdWho'->>'who' from schools where id = p_school), 'office') = 'all' and public.is_member(p_school));
$$;
revoke all on function public.can_hold(uuid) from public, anon;
grant execute on function public.can_hold(uuid) to authenticated;

create or replace function public.put_on_hold(p_person uuid, p_type text, p_reason text, p_until date default null) returns void
language plpgsql security definer set search_path = public as $$
declare pp people; st students; why text := left(trim(coalesce(p_reason, '')), 200); ty text; n jsonb; to_user uuid; m record;
begin
  select * into pp from people where id = p_person;
  if pp.id is null or not public.can_hold(pp.school_id) then raise exception 'Not allowed: ask the office or the owner.'; end if;
  if why = '' then raise exception 'Add a reason. The person sees it.'; end if;
  if p_until is not null and p_until <= current_date then raise exception 'The end date has to be after today.'; end if;
  ty := case when p_type in ('training', 'manual', 'billing', 'documents') then p_type else 'manual' end;
  select * into st from students where id = pp.student_id and not coalesce(archived, false);
  if st.id is not null then
    n := coalesce(st.notes, '{}'::jsonb);
    if coalesce((n->'hold'->>'on')::boolean, false) then
      n := jsonb_set(n, '{holds}', coalesce(n->'holds', '[]'::jsonb) || jsonb_build_array((n->'hold') || jsonb_build_object('on', false, 'to', current_date)));
    end if;
    n := jsonb_set(n, '{hold}', jsonb_strip_nulls(jsonb_build_object('on', true, 'id', gen_random_uuid(), 'type', ty, 'reason', why, 'note', '', 'from', current_date,
      'until', p_until, 'back', coalesce(p_until::text, ''), 'by', auth.uid(), 'at', (extract(epoch from now()) * 1000)::bigint)));
    update students set notes = n where id = st.id;
  else
    insert into person_holds (school_id, person_id, type, reason, until) values (pp.school_id, pp.id, ty, why, p_until);
  end if;
  insert into audit_log (school_id, action, target, detail) values (pp.school_id, 'hold.start', pp.id, jsonb_strip_nulls(jsonb_build_object('type', ty, 'reason', why, 'until', p_until)));
  select user_id into to_user from student_accounts where student_id = pp.student_id;
  if to_user is null then select user_id into to_user from renter_accounts where person_id = pp.id limit 1; end if;
  if to_user is not null then
    perform public.notify(pp.school_id, to_user, 'hold', 'You''re on hold', why || case when p_until is not null then '. Until ' || to_char(p_until, 'Mon DD') else '' end || '. Ask the office if you have questions.', jsonb_build_object('person', pp.id));
  end if;
  for m in select user_id from members where school_id = pp.school_id and active and user_id <> auth.uid() and (role in ('admin', 'office') or 'office' = any(coalesce(also, '{}'))) loop
    perform public.notify(pp.school_id, m.user_id, 'request', pp.name || ' is on hold', why, jsonb_build_object('person', pp.id));
  end loop;
end $$;
revoke all on function public.put_on_hold(uuid, text, text, date) from public, anon;
grant execute on function public.put_on_hold(uuid, text, text, date) to authenticated;

create or replace function public.lift_hold(p_person uuid) returns void
language plpgsql security definer set search_path = public as $$
declare pp people; st students; n jsonb; k int := 0; c int; to_user uuid;
begin
  select * into pp from people where id = p_person;
  if pp.id is null or not public.can_hold(pp.school_id) then raise exception 'Not allowed: ask the office or the owner.'; end if;
  select * into st from students where id = pp.student_id;
  if st.id is not null and coalesce((st.notes->'hold'->>'on')::boolean, false) then
    n := st.notes;
    n := jsonb_set(n, '{holds}', coalesce(n->'holds', '[]'::jsonb) || jsonb_build_array((n->'hold') || jsonb_build_object('on', false, 'to', current_date, 'endedBy', auth.uid())));
    n := jsonb_set(n, '{hold}', jsonb_build_object('on', false, 'at', (extract(epoch from now()) * 1000)::bigint, 'by', auth.uid()));
    update students set notes = n where id = st.id; k := 1;
  end if;
  update person_holds set lifted_at = now(), lifted_by = auth.uid() where person_id = pp.id and lifted_at is null;
  get diagnostics c = row_count; k := k + c;
  if k = 0 then raise exception 'Nothing to lift. Billing and document holds lift by themselves once they''re cleared.'; end if;
  insert into audit_log (school_id, action, target, detail) values (pp.school_id, 'hold.lift', pp.id, '{}'::jsonb);
  select user_id into to_user from student_accounts where student_id = pp.student_id;
  if to_user is null then select user_id into to_user from renter_accounts where person_id = pp.id limit 1; end if;
  if to_user is not null then perform public.notify(pp.school_id, to_user, 'hold', 'Your hold is lifted', 'You can book again.', jsonb_build_object('person', pp.id)); end if;
end $$;
revoke all on function public.lift_hold(uuid) from public, anon;
grant execute on function public.lift_hold(uuid) to authenticated;

-- the office's On hold list
create or replace function public.school_holds(p_school uuid) returns table (person_id uuid, name text, holds jsonb)
language plpgsql stable security definer set search_path = public as $$
begin
  if not public.is_office(p_school) then return; end if;
  return query select p.id, p.name, public.holds_of(case when exists (select 1 from students s where s.id = p.student_id) then p.student_id end, p.id)
    from people p where p.school_id = p_school and p.status = 'active' and jsonb_array_length(public.holds_of(case when exists (select 1 from students s where s.id = p.student_id) then p.student_id end, p.id)) > 0
    order by p.name;
end $$;
revoke all on function public.school_holds(uuid) from public, anon;
grant execute on function public.school_holds(uuid) to authenticated;

-- a student or renter booking or asking for their own time is stopped by a hold, with the same sentence they see.
-- Staff booking for them is unchanged (the billing hold already stops instructors without billing access).
create or replace function public.bookings_hold_check() returns trigger
language plpgsql security definer set search_path = public as $$
declare msg text;
begin
  if new.status <> 'booked' or new.kind = 'maintenance' then return new; end if;
  if exists (select 1 from members where school_id = new.school_id and user_id = auth.uid() and active) then return new; end if;
  if new.student_id is not null and new.student_id = public.my_student() then
    msg := public.hold_stop(new.student_id, null, case when new.instructor_id is null then 'solo' else 'lesson' end);
  elsif new.person_id is not null and new.person_id = public.my_person() then
    msg := public.hold_stop(null, new.person_id, 'rental');
  end if;
  if msg is not null then raise exception '%', msg; end if;
  return new;
end $$;
drop trigger if exists bookings_hold_check on public.bookings;
create trigger bookings_hold_check before insert on public.bookings for each row execute function public.bookings_hold_check();
create or replace function public.requests_hold_check() returns trigger
language plpgsql security definer set search_path = public as $$
declare msg text;
begin
  if new.kind <> 'lesson' or new.student_id is null or new.student_id is distinct from public.my_student() then return new; end if;
  if exists (select 1 from members where school_id = new.school_id and user_id = auth.uid() and active) then return new; end if;
  msg := public.hold_stop(new.student_id, null, 'lesson');
  if msg is not null then raise exception '%', msg; end if;
  return new;
end $$;
drop trigger if exists requests_hold_check on public.requests;
create trigger requests_hold_check before insert on public.requests for each row execute function public.requests_hold_check();

-- settings this part and the ones after it add, and who may change them (null = owner only)
create or replace function public.setting_group(k text) returns text
language sql immutable as $$
  select case
    when k in ('durations', 'cancelHours', 'renterCancelHours', 'dutyBuffer', 'dutyWarn', 'fillSlots', 'openFlights', 'rebook', 'openHours', 'fees', 'stuBook', 'fleetDay', 'handoff') then 'schedule'
    when k in ('msgTemplates', 'msgGroups', 'notices', 'rem', 'notify') then 'messages'
    when k in ('mxTimes') then 'mxtimes'
    when k in ('fuel', 'mxLabor', 'payMethods', 'qb', 'priceList', 'holdOld', 'pay', 'bill') then 'money'
    when k in ('mxMode', 'mxChecklists', 'mxQr', 'parts', 'workOrders', 'aw', 'mxAhead') then 'maintenance'
    when k in ('clubRules', 'clubPdf', 'renterRules', 'renterReqs', 'renterTools', 'renter', 'rentIns') then 'renters'
    when k in ('pub', 'prospect', 'firstFlight', 'pubDesign', 'discovery', 'gift', 'deposit') then 'prospects'
    when k in ('mins', 'rules', 'safetySys') then 'safety'
    when k in ('signupForm', 'hobbsCheck', 'docItems', 'reminders', 'licenseScan') then 'office'
    when k in ('part', 'reqs141', 'instrTools', 'readiness', 'stageChecks', 'holdCountsActive', 'holdDocs', 'notes', 'req', 'mock', 'move') then 'training'
    else null end;
$$;

-- an instructor's hold request goes where the owner says (settings.holdWho.reqTo = any | owner | office | chief),
-- and whoever may put people on hold can decide it
create or replace function public.hold_requests_tell() returns trigger
language plpgsql security definer set search_path = public as $$
declare rt text; nm text; stn text; m record;
begin
  if new.target <> 'student' then return new; end if;
  rt := coalesce((select settings->'holdWho'->>'reqTo' from schools where id = new.school_id), 'any');
  select display_name into nm from members where school_id = new.school_id and user_id = new.requested_by limit 1;
  select name into stn from students where id = new.student_id;
  for m in select user_id from members where school_id = new.school_id and active and user_id <> coalesce(new.requested_by, '00000000-0000-0000-0000-000000000000'::uuid)
      and case rt when 'owner' then role = 'admin' when 'office' then (role = 'office' or 'office' = any(coalesce(also, '{}'))) when 'chief' then can_edit_syllabus when 'anychief' then (can_edit_syllabus or role in ('admin', 'office') or 'office' = any(coalesce(also, '{}')))
               else (role in ('admin', 'office') or 'office' = any(coalesce(also, '{}'))) end loop
    perform public.notify(new.school_id, m.user_id, 'request', coalesce(nm, 'An instructor') || ' asks to put ' || coalesce(stn, 'a student') || ' on hold', left(coalesce(new.reason, ''), 300), jsonb_build_object('hold_request', new.id));
  end loop;
  return new;
end $$;
drop trigger if exists hold_requests_tell on public.hold_requests;
create trigger hold_requests_tell after insert on public.hold_requests for each row execute function public.hold_requests_tell();

create or replace function public.decide_hold_request(p_id uuid, p_ok boolean, p_note text) returns public.hold_requests
language plpgsql security definer set search_path = public as $$
declare r hold_requests; hid uuid; n jsonb;
begin
  select * into r from hold_requests where id = p_id for update;
  if not found or not (public.is_office(r.school_id) or (public.is_maint(r.school_id) and r.kind = 'maintenance') or (r.target = 'student' and public.can_hold(r.school_id))) then raise exception 'Not allowed'; end if;
  if r.status <> 'pending' then raise exception 'Someone already answered that request.'; end if;
  if p_ok and r.target = 'aircraft' then
    insert into aircraft_holds (school_id, aircraft_id, kind, reason, student_id, starts, ends, placed_by, request_id)
    values (r.school_id, r.aircraft_id, case when r.kind = 'financial' then 'other' else r.kind end, r.reason, r.student_id, greatest(r.starts, current_date), r.ends, auth.uid(), r.id) returning id into hid;
  elsif p_ok and r.target = 'student' then
    select coalesce(notes, '{}'::jsonb) into n from students where id = r.student_id;
    if coalesce((n->'hold'->>'on')::boolean, false) then
      n := jsonb_set(n, '{holds}', coalesce(n->'holds', '[]'::jsonb) || jsonb_build_array((n->'hold') || jsonb_build_object('on', false, 'to', current_date)));
    end if;
    n := jsonb_set(n, '{hold}', jsonb_strip_nulls(jsonb_build_object('on', true, 'id', gen_random_uuid(), 'type', case r.kind when 'financial' then 'billing' else 'manual' end,
      'reason', case r.kind when 'financial' then 'Financial' else 'Other' end, 'note', r.reason, 'from', greatest(r.starts, current_date), 'back', r.ends, 'by', auth.uid(),
      'at', (extract(epoch from now()) * 1000)::bigint)));
    update students set notes = n where id = r.student_id;
    insert into audit_log (school_id, action, target, detail) values (r.school_id, 'hold.start', r.student_id, jsonb_build_object('request', r.id, 'reason', r.reason));
  end if;
  update hold_requests set status = case when p_ok then 'approved' else 'declined' end, decided_by = auth.uid(), decided_at = now(),
    note = left(btrim(regexp_replace(coalesce(p_note, ''), '[[:cntrl:]<>]', '', 'g')), 300), seen = false where id = p_id returning * into r;
  return r;
end $$;
drop policy if exists hr_select on public.hold_requests;
create policy hr_select on public.hold_requests for select to authenticated using (requested_by = auth.uid() or public.is_office(school_id)
  or (public.is_maint(school_id) and kind = 'maintenance') or (target = 'student' and public.can_hold(school_id)));

-- =====================================================================================
-- Part 82: who sees instructor notes. Each remark has an audience the writer picks: the student (share = true),
-- instructors only, or instructors and the office (office = true). The office reads instructors-only notes only when the
-- owner turns on settings.notesOffice.all. Students never see anything but their own shared notes (unchanged).
create or replace function public.office_reads_note(p_school uuid, r jsonb) returns boolean
language sql stable security definer set search_path = public as $$
  select not coalesce((r->>'share')::boolean, false) and (coalesce((r->>'office')::boolean, false)
    or coalesce((select (settings->'notesOffice'->>'all')::boolean from schools where id = p_school), false));
$$;
revoke all on function public.office_reads_note(uuid, jsonb) from public, anon, authenticated;
create or replace function public.retention_detail(p_student uuid) returns jsonb
language plpgsql stable security definer set search_path = public as $$
declare st students; adm boolean; d jsonb; out jsonb;
begin
  select * into st from students where id = p_student; if st.id is null then raise exception 'No such student'; end if;
  adm := coalesce(public.is_admin(st.school_id), false);
  if not (adm or coalesce(public.is_office(st.school_id), false)) then raise exception 'Not allowed'; end if;
  if public.staff_training_hidden(st.id) then raise exception 'This training record is kept with the instructors.'; end if;
  out := jsonb_build_object('name', st.name, 'full', adm,
    'instructor', (select coalesce(m.display_name, '') from members m where m.school_id = st.school_id and m.user_id = st.created_by limit 1),
    'hold', case when jsonb_typeof(st.notes->'hold') = 'object' then st.notes->'hold' end,
    'holds', coalesce((select jsonb_agg(h) from (select h from jsonb_array_elements(case when jsonb_typeof(st.notes->'holds') = 'array' then st.notes->'holds' else '[]'::jsonb end) h
      order by h->>'from' desc nulls last limit 5) x), '[]'::jsonb),
    'office_notes', coalesce((select jsonb_agg(jsonb_build_object('text', o.text, 'at', o.at, 'by', coalesce(m.display_name, '')) order by o.at desc)
      from (select * from office_notes where student_id = st.id order by at desc limit 8) o left join members m on m.school_id = st.school_id and m.user_id = o.by_user), '[]'::jsonb));
  if adm then
    out := out || jsonb_build_object('remarks', coalesce((select jsonb_agg(jsonb_build_object('d', r->>'d', 'c', r->>'c', 'text', left(coalesce(r->>'text', ''), 500), 'tags', r->'tags'))
      from (select r from jsonb_array_elements(case when jsonb_typeof(st.notes->'remarks') = 'array' then st.notes->'remarks' else '[]'::jsonb end) r
        where not coalesce((r->>'del')::boolean, false) order by r->>'d' desc nulls last limit 12) x), '[]'::jsonb));
    select sp.data into d from student_plans sp where sp.student_id = st.id order by sp.updated_at desc limit 1;
    out := out || jsonb_build_object('lesson_notes', coalesce((select jsonb_agg(jsonb_build_object('date', e.v->>'date', 'note', left(e.v->>'n', 600)) order by e.v->>'date' desc)
      from (select v from jsonb_each(case when jsonb_typeof(d->'L') = 'object' then d->'L' else '{}'::jsonb end) e0(k, v)
        where jsonb_typeof(v) = 'object' and coalesce(trim(v->>'n'), '') <> '' and (v->>'date') ~ '^\d{4}-\d{2}-\d{2}$' and (v->>'date')::date >= current_date - 120
        order by v->>'date' desc limit 8) e), '[]'::jsonb));
  else
    -- the office reads notes written for instructors and the office, and instructors-only notes only when the owner allows it
    out := out || jsonb_build_object('remarks', coalesce((select jsonb_agg(jsonb_build_object('d', r->>'d', 'c', r->>'c', 'text', left(coalesce(r->>'text', ''), 500), 'tags', r->'tags'))
      from (select r from jsonb_array_elements(case when jsonb_typeof(st.notes->'remarks') = 'array' then st.notes->'remarks' else '[]'::jsonb end) r
        where not coalesce((r->>'del')::boolean, false) and public.office_reads_note(st.school_id, r) order by r->>'d' desc nulls last limit 12) x), '[]'::jsonb));
  end if;
  return out;
end $$;
revoke all on function public.retention_detail(uuid) from public, anon;
grant execute on function public.retention_detail(uuid) to authenticated;
-- "Notes for the office" on the office home and each profile: notes for instructors and office, newest first
create or replace function public.office_student_notes(p_school uuid) returns table (student_id uuid, name text, d text, text text, by_user uuid, by_name text, at bigint)
language plpgsql stable security definer set search_path = public as $$
begin
  if not public.is_office(p_school) then return; end if;
  return query select s.id, s.name, r->>'d', left(coalesce(r->>'text', '') || case when jsonb_typeof(r->'tags') = 'array' and jsonb_array_length(r->'tags') > 0
        then case when coalesce(r->>'text', '') <> '' then ' · ' else '' end || (select string_agg(t, ', ') from jsonb_array_elements_text(r->'tags') t) else '' end, 600),
      nullif(r->>'by', '')::uuid, coalesce((select m.display_name from members m where m.school_id = p_school and m.user_id::text = r->>'by' limit 1), ''), nullif(r->>'at', '')::bigint
    from students s, jsonb_array_elements(case when jsonb_typeof(s.notes->'remarks') = 'array' then s.notes->'remarks' else '[]'::jsonb end) r
    where s.school_id = p_school and not s.archived and not coalesce((r->>'del')::boolean, false) and public.office_reads_note(p_school, r) and not public.staff_training_hidden(s.id)
      and coalesce(r->>'d', '') ~ '^\d{4}-\d{2}-\d{2}$' and (r->>'d')::date >= current_date - 180
    order by r->>'d' desc limit 60;
end $$;
revoke all on function public.office_student_notes(uuid) from public, anon;
grant execute on function public.office_student_notes(uuid) to authenticated;

-- =====================================================================================
-- Part 83: airworthiness guards. Each airplane's tach is projected through its bookings (current tach + booked hours before
-- a booking × tach hours per booked hour) and compared with the next hours limit (100-hour if the airplane is used for hire,
-- oil change, ADs by hours); bookings dated after a date limit (annual, ELT, transponder, ADs by date) are caught too.
-- settings.aw = { mode: tell (default) | warn | ok | block, ratio: 'learn' | a number }; settings.awFerry.on (owner only).
-- Squawks and maintenance entries can't be dated in the future.
create table if not exists public.aircraft_oks (
  id          uuid primary key default gen_random_uuid(),
  school_id   uuid not null references public.schools(id) on delete cascade,
  aircraft_id uuid not null references public.aircraft(id) on delete cascade,
  booking_id  uuid not null references public.bookings(id) on delete cascade,
  reason      text not null check (char_length(reason) between 1 and 300),
  refused     boolean not null default false,
  by_user     uuid default auth.uid(),
  at          timestamptz not null default now()
);
create index if not exists aircraft_oks_booking_idx on public.aircraft_oks (booking_id);
alter table public.aircraft_oks enable row level security;
drop policy if exists aircraft_oks_read on public.aircraft_oks;
create policy aircraft_oks_read on public.aircraft_oks for select to authenticated using (public.is_staff(school_id));
revoke all on public.aircraft_oks from anon;
grant select on public.aircraft_oks to authenticated;

create or replace function public.airworthy_limits(p_aircraft uuid) returns jsonb
language plpgsql stable security definer set search_path = public as $$
declare mx jsonb; hire boolean; tl numeric; tln text; dl date; dln text; z jsonb; nm text; dt numeric; dd date;
begin
  select coalesce(a.mx, '{}'::jsonb) into mx from aircraft a where a.id = p_aircraft;
  if mx is null then return null; end if;
  hire := coalesce((mx->>'hire')::boolean, true);
  for z in select e from jsonb_array_elements(case when jsonb_typeof(mx->'insp') = 'array' then mx->'insp' else '[]'::jsonb end) e loop
    if coalesce((z->>'off')::boolean, false) or z->>'id' = 'pitot' or (z->>'id' = 'h100' and not hire) then continue; end if;
    nm := lower(regexp_replace(coalesce(nullif(z->>'name', ''), z->>'id', 'inspection'), ' \(.*\)$', ''));
    if coalesce(z->>'dueTach', '') ~ '^\d+(\.\d+)?$' and (tl is null or (z->>'dueTach')::numeric < tl) then tl := (z->>'dueTach')::numeric; tln := nm; end if;
    if coalesce(z->>'due', '') ~ '^\d{4}-\d{2}-\d{2}$' and (dl is null or (z->>'due')::date < dl) then dl := (z->>'due')::date; dln := nm; end if;
  end loop;
  if hire and coalesce(mx->>'h100', '') ~ '^\d+(\.\d+)?$' and (tl is null or (mx->>'h100')::numeric < tl) then tl := (mx->>'h100')::numeric; tln := '100-hour'; end if;
  if coalesce(mx->>'annual', '') ~ '^\d{4}-\d{2}-\d{2}$' and (dl is null or (mx->>'annual')::date < dl) then dl := (mx->>'annual')::date; dln := 'annual'; end if;
  for z in select e from jsonb_array_elements(case when jsonb_typeof(mx->'ads') = 'array' then mx->'ads' else '[]'::jsonb end) e loop
    if coalesce(z->>'kind', '') = 'once' or coalesce(z->>'last', '') !~ '^\d{4}-\d{2}-\d{2}$' then continue; end if;
    dt := case when coalesce(z->>'hrs', '') ~ '^\d+(\.\d+)?$' and coalesce(z->>'lastTach', '') ~ '^\d+(\.\d+)?$' then (z->>'lastTach')::numeric + (z->>'hrs')::numeric end;
    dd := case when coalesce(z->>'mo', '') ~ '^\d+$' and (z->>'mo')::int > 0 then ((z->>'last')::date + make_interval(months => (z->>'mo')::int))::date end;
    if dt is not null and (tl is null or dt < tl) then tl := dt; tln := 'AD ' || coalesce(z->>'num', ''); end if;
    if dd is not null and (dl is null or dd < dl) then dl := dd; dln := 'AD ' || coalesce(z->>'num', ''); end if;
  end loop;
  return jsonb_build_object('tach', case when coalesce(mx->>'tach', '') ~ '^\d+(\.\d+)?$' then (mx->>'tach')::numeric end,
    'tl', case when tl is not null then jsonb_build_object('at', tl, 'name', tln) end, 'dl', case when dl is not null then jsonb_build_object('at', dl, 'name', dln) end);
end $$;
revoke all on function public.airworthy_limits(uuid) from public, anon;
grant execute on function public.airworthy_limits(uuid) to authenticated;

-- tach hours per booked hour: the school's number, or learned from the last 90 days (tach log against flown bookings)
create or replace function public.aw_ratio(p_aircraft uuid) returns numeric
language plpgsql stable security definer set search_path = public as $$
declare a aircraft; s text; t0 numeric; t1 numeric; a0 bigint; a1 bigint; bh numeric;
begin
  select * into a from aircraft where id = p_aircraft;
  s := (select settings->'aw'->>'ratio' from schools where id = a.school_id);
  if s ~ '^\d+(\.\d+)?$' and s::numeric > 0 then return s::numeric; end if;
  select min((e->>'at')::bigint), max((e->>'at')::bigint) into a0, a1 from jsonb_array_elements(case when jsonb_typeof(a.mx->'log') = 'array' then a.mx->'log' else '[]'::jsonb end) e
    where coalesce(e->>'tach', '') ~ '^\d+(\.\d+)?$' and coalesce(e->>'at', '') ~ '^\d+(\.0+)?$' and (e->>'at')::numeric >= extract(epoch from now() - interval '90 days') * 1000;
  if a0 is null or a1 <= a0 then return 0.85; end if;
  select (e->>'tach')::numeric into t0 from jsonb_array_elements(a.mx->'log') e where (e->>'at')::numeric = a0 limit 1;
  select (e->>'tach')::numeric into t1 from jsonb_array_elements(a.mx->'log') e where (e->>'at')::numeric = a1 limit 1;
  select coalesce(sum(extract(epoch from ends - starts) / 3600), 0) into bh from bookings
    where aircraft_id = p_aircraft and status = 'done' and starts >= to_timestamp(a0 / 1000.0) and ends <= to_timestamp(a1 / 1000.0) + interval '1 day';
  if bh > 0.5 and t1 > t0 then return greatest(0.5, least(1.2, (t1 - t0) / bh)); end if;
  return 0.85;
end $$;
revoke all on function public.aw_ratio(uuid) from public, anon, authenticated;

create or replace function public.aw_eval(p_aircraft uuid, p_starts timestamptz, p_ends timestamptz, p_booking uuid) returns jsonb
language plpgsql stable security definer set search_path = public as $$
declare L jsonb; S jsonb; tail text; mode text; r numeric; before numeric; p0 numeric; p1 numeric; lim numeric; past numeric; ferry boolean; items jsonb := '[]'::jsonb; msg text;
begin
  L := public.airworthy_limits(p_aircraft); if L is null then return null; end if;
  select coalesce(sc.settings, '{}'::jsonb), coalesce(a.data->>'tail', 'This airplane') into S, tail from aircraft a join schools sc on sc.id = a.school_id where a.id = p_aircraft;
  mode := coalesce(S->'aw'->>'mode', 'tell');
  if L->'dl' is not null and (p_ends)::date > (L->'dl'->>'at')::date then
    items := items || jsonb_build_array(jsonb_build_object('kind', 'date', 'item', L->'dl'->>'name', 'ferry', false,
      'msg', tail || '''s ' || (L->'dl'->>'name') || ' is due ' || to_char((L->'dl'->>'at')::date, 'Mon DD, YYYY') || '. This booking is after that.'));
  end if;
  if L->'tl' is not null and L->>'tach' is not null then
    r := public.aw_ratio(p_aircraft); lim := (L->'tl'->>'at')::numeric;
    select coalesce(sum(greatest(0, extract(epoch from least(b.ends, p_starts) - greatest(b.starts, now())) / 3600)), 0) into before from bookings b
      where b.aircraft_id = p_aircraft and b.id is distinct from p_booking and b.status = 'booked' and b.kind <> 'maintenance' and b.ends > now() and b.starts < p_starts;
    p0 := (L->>'tach')::numeric + before * r; p1 := p0 + greatest(0, extract(epoch from p_ends - p_starts) / 3600) * r;
    if p1 > lim then
      past := round(p1 - lim, 1); ferry := (L->'tl'->>'name') = '100-hour' and coalesce((S->'awFerry'->>'on')::boolean, false) and past <= 10;
      items := items || jsonb_build_array(jsonb_build_object('kind', 'tach', 'item', L->'tl'->>'name', 'at', lim, 'over', past, 'ferry', ferry,
        'msg', tail || ' reaches its ' || (L->'tl'->>'name') || ' at tach ' || to_char(lim, 'FM999990.0') || '. '
          || case when p0 >= lim then 'Booked flying before this one already takes it there; this booking would run about ' else 'This booking would run about ' end
          || to_char(past, 'FM9990.0') || ' h past.' || case when ferry then ' The 10-hour allowance (91.409(b)) covers only flying it to the inspection.' else '' end));
    end if;
  end if;
  if jsonb_array_length(items) = 0 then return null; end if;
  select string_agg(i->>'msg', ' ') into msg from jsonb_array_elements(items) i;
  return jsonb_build_object('mode', mode, 'ok', p_booking is not null and exists (select 1 from aircraft_oks o where o.booking_id = p_booking and not o.refused),
    'items', items, 'msg', msg, 'tail', tail);
end $$;
revoke all on function public.aw_eval(uuid, timestamptz, timestamptz, uuid) from public, anon, authenticated;

-- the line under the airplane in every booking form (staff, renters, students of that school)
create or replace function public.aw_check(p_aircraft uuid, p_starts timestamptz, p_ends timestamptz, p_booking uuid default null) returns jsonb
language plpgsql stable security definer set search_path = public as $$
declare sc uuid;
begin
  select school_id into sc from aircraft where id = p_aircraft;
  if sc is null or not (public.is_staff(sc) or public.renter_school() = sc or exists (select 1 from students s where s.id = public.my_student() and s.school_id = sc)) then return null; end if;
  return public.aw_eval(p_aircraft, p_starts, p_ends, p_booking);
end $$;
revoke all on function public.aw_check(uuid, timestamptz, timestamptz, uuid) from public, anon;
grant execute on function public.aw_check(uuid, timestamptz, timestamptz, uuid) to authenticated;

-- every booked flight from now on (the next p_days) that runs past a limit: the schedule's red marks, Maintenance Today, the owner's list
create or replace function public.aw_watch(p_school uuid, p_days int default 14)
returns table (booking_id uuid, aircraft_id uuid, starts timestamptz, ends timestamptz, who text, mode text, ok boolean, msg text, item text, kind text, at numeric, tail text)
language plpgsql stable security definer set search_path = public as $$
declare b record; r jsonb;
begin
  if not public.is_staff(p_school) then return; end if;
  for b in select * from bookings x where x.school_id = p_school and x.aircraft_id is not null and x.status = 'booked' and x.kind <> 'maintenance'
             and x.ends > now() and x.starts < now() + make_interval(days => least(greatest(coalesce(p_days, 14), 1), 60)) order by x.starts loop
    r := public.aw_eval(b.aircraft_id, b.starts, b.ends, b.id);
    if r is not null then
      booking_id := b.id; aircraft_id := b.aircraft_id; starts := b.starts; ends := b.ends; who := coalesce(b.who, ''); mode := r->>'mode'; ok := (r->>'ok')::boolean;
      msg := r->>'msg'; item := r->'items'->0->>'item'; kind := r->'items'->0->>'kind'; at := nullif(r->'items'->0->>'at', '')::numeric; tail := r->>'tail';
      return next;
    end if;
  end loop;
end $$;
revoke all on function public.aw_watch(uuid, int) from public, anon;
grant execute on function public.aw_watch(uuid, int) to authenticated;

-- maintenance or an owner OKs one flight (or refuses it, which cancels it), with a reason kept in the log
create or replace function public.aw_ok(p_booking uuid, p_reason text, p_refuse boolean default false) returns void
language plpgsql security definer set search_path = public as $$
declare b bookings; why text := left(trim(coalesce(p_reason, '')), 300);
begin
  select * into b from bookings where id = p_booking;
  if b.id is null or not (public.is_maint(b.school_id) or public.is_admin(b.school_id)) then raise exception 'Only maintenance or an owner can OK a flight.'; end if;
  if why = '' then raise exception 'Add a reason. It''s kept with the flight.'; end if;
  insert into aircraft_oks (school_id, aircraft_id, booking_id, reason, refused) values (b.school_id, b.aircraft_id, b.id, why, coalesce(p_refuse, false));
  insert into audit_log (school_id, action, target, detail) values (b.school_id, case when p_refuse then 'aircraft.ok_refused' else 'aircraft.ok' end, b.id, jsonb_build_object('reason', why));
  if p_refuse then update bookings set status = 'cancelled', notes = left('Cancelled: ' || why, 300) where id = b.id; end if;
  if b.created_by is not null and b.created_by <> auth.uid() then
    perform public.notify(b.school_id, b.created_by, 'aircraft', case when p_refuse then 'Your booking wasn''t OK''d' else 'Your booking is OK''d' end, why, jsonb_build_object('booking', b.id));
  end if;
end $$;
revoke all on function public.aw_ok(uuid, text, boolean) from public, anon;
grant execute on function public.aw_ok(uuid, text, boolean) to authenticated;

-- the check on every booking: block refuses it; tell and ok tell maintenance and the owners
create or replace function public.bookings_aw_check() returns trigger
language plpgsql security definer set search_path = public as $$
declare r jsonb; m record;
begin
  if new.aircraft_id is null or new.kind = 'maintenance' or new.status <> 'booked' then return new; end if;
  if tg_op = 'UPDATE' and new.aircraft_id is not distinct from old.aircraft_id and new.starts = old.starts and new.ends = old.ends and old.status = 'booked' then return new; end if;
  r := public.aw_eval(new.aircraft_id, new.starts, new.ends, case when tg_op = 'UPDATE' then new.id end);
  if r is null then return new; end if;
  if r->>'mode' = 'block' and exists (select 1 from jsonb_array_elements(r->'items') i where not coalesce((i->>'ferry')::boolean, false)) then
    raise exception '% Your school doesn''t allow bookings past a due inspection.', r->>'msg';
  end if;
  if r->>'mode' in ('tell', 'ok') then
    for m in select user_id from members where school_id = new.school_id and active and user_id <> coalesce(auth.uid(), '00000000-0000-0000-0000-000000000000'::uuid)
        and (role in ('admin', 'maintenance') or 'maintenance' = any(coalesce(also, '{}'))) loop
      perform public.notify(new.school_id, m.user_id, 'aircraft', (r->>'tail') || case when r->>'mode' = 'ok' then ': a booking needs your OK' else ': a booking runs past an inspection' end, left(r->>'msg', 300), jsonb_build_object('booking', new.id, 'aircraft', new.aircraft_id));
    end loop;
  end if;
  return new;
end $$;
drop trigger if exists bookings_aw_check on public.bookings;
create trigger bookings_aw_check before insert or update of starts, ends, aircraft_id, status on public.bookings for each row execute function public.bookings_aw_check();

-- squawks and maintenance entries can't be in the future
create or replace function public.squawks_not_future() returns trigger
language plpgsql as $$
begin
  if new.reported_at > now() + interval '10 minutes' then raise exception 'A squawk can''t be dated in the future.'; end if;
  return new;
end $$;
drop trigger if exists squawks_not_future on public.squawks;
create trigger squawks_not_future before insert or update of reported_at on public.squawks for each row execute function public.squawks_not_future();
create or replace function public.aircraft_mx_not_future() returns trigger
language plpgsql as $$
begin
  if exists (select 1 from jsonb_array_elements(case when jsonb_typeof(new.mx->'entries') = 'array' then new.mx->'entries' else '[]'::jsonb end) e
             where coalesce(e->>'date', '') ~ '^\d{4}-\d{2}-\d{2}$' and (e->>'date')::date > current_date + 1
               and not exists (select 1 from jsonb_array_elements(case when tg_op = 'UPDATE' and jsonb_typeof(old.mx->'entries') = 'array' then old.mx->'entries' else '[]'::jsonb end) o where o = e)) then
    raise exception 'A maintenance entry can''t be dated in the future.';
  end if;
  return new;
end $$;
drop trigger if exists aircraft_mx_not_future on public.aircraft;
create trigger aircraft_mx_not_future before insert or update of mx on public.aircraft for each row execute function public.aircraft_mx_not_future();

-- =====================================================================================
-- Part 84: training progress. The checkride check: when a student doesn't meet it, the chief instructor (or an owner)
-- can OK the checkride; the OK is kept on the student (notes.ckrOk, good for 45 days) and in the activity log.
-- settings.ckrGate.mode = ok (default: need the chief's OK) | warn | block, owner only.
drop function if exists public.ckr_ok(uuid, text);
-- the OK lasts until a date the chief picks (the school's default of 30, 60 or 90 days in settings.ckrGate.okDays), never past 90 days
create or replace function public.ckr_ok(p_student uuid, p_note text, p_until date default null) returns void
language plpgsql security definer set search_path = public as $$
declare x students; t text := left(trim(coalesce(p_note, '')), 300); m uuid; un date;
begin
  select * into x from students where id = p_student;
  if x.id is null or not (public.is_admin(x.school_id) or exists (select 1 from members where school_id = x.school_id and user_id = auth.uid() and active and can_edit_syllabus)) then
    raise exception 'Only the chief instructor or an owner can OK a checkride.';
  end if;
  if t = '' then raise exception 'Add a reason. It''s kept in the log.'; end if;
  un := coalesce(p_until, current_date + coalesce(nullif((select settings->'ckrGate'->>'okDays' from schools where id = x.school_id), '')::int, 90));
  if un < current_date or un > current_date + 90 then raise exception 'Pick a date from today to 90 days from now.'; end if;
  update students set notes = coalesce(notes, '{}'::jsonb) || jsonb_build_object('ckrOk', jsonb_build_object('by', auth.uid(), 'at', (extract(epoch from now()) * 1000)::bigint, 'note', t, 'until', un)) where id = x.id;
  insert into audit_log (school_id, action, target, detail) values (x.school_id, 'checkride.ok', x.id, jsonb_build_object('note', t, 'until', un));
  foreach m in array (array[x.created_by] || coalesce(x.shared_with, '{}'::uuid[])) loop
    if m is not null then perform public.notify(x.school_id, m, 'answer', 'Checkride OK''d for ' || x.name, t || ' Good through ' || to_char(un, 'Mon DD') || '.', jsonb_build_object('student', x.id)); end if;
  end loop;
end $$;
revoke all on function public.ckr_ok(uuid, text, date) from public, anon;
grant execute on function public.ckr_ok(uuid, text, date) to authenticated;
-- mock orals students practice on their own are kept with their other practice
alter table public.practice_results drop constraint if exists practice_results_mode_check;
alter table public.practice_results add constraint practice_results_mode_check check (mode in ('quiz', 'cards', 'oral'));

-- moving a student to another instructor: a handoff note, what happens to booked lessons, and everyone told.
-- settings.moveWho.who = chief (default: chief instructors and owners) | office (also the office); settings.move.tellStu (default on)
create table if not exists public.student_handoffs (
  id         uuid primary key default gen_random_uuid(),
  school_id  uuid not null references public.schools(id) on delete cascade,
  student_id uuid not null references public.students(id) on delete cascade,
  from_user  uuid,
  to_user    uuid,
  note       text not null default '' check (char_length(note) <= 2000),
  bookings   text not null default 'move' check (bookings in ('move', 'keep', 'cancel')),
  by_user    uuid default auth.uid(),
  at         timestamptz not null default now()
);
alter table public.student_handoffs enable row level security;
drop policy if exists student_handoffs_read on public.student_handoffs;
create policy student_handoffs_read on public.student_handoffs for select to authenticated using (public.can_see_student(student_id));
revoke all on public.student_handoffs from anon;
grant select on public.student_handoffs to authenticated;
create or replace function public.move_student(p_student uuid, p_to uuid, p_keep boolean, p_note text, p_bookings text default 'move') returns void
language plpgsql security definer set search_path = public as $$
declare s students; old uuid; mw text; bk text := case when p_bookings in ('move', 'keep', 'cancel') then p_bookings else 'move' end; nt text := left(coalesce(p_note, ''), 2000);
  nf text; nt2 text; sa uuid; b record;
begin
  select * into s from students where id = p_student;
  if s.id is null then raise exception 'Not allowed'; end if;
  -- settings.moveWho.who: chief | office | own (the student's own instructor too; the old default) | all (any instructor)
  mw := coalesce((select settings->'moveWho'->>'who' from schools where id = s.school_id), 'own');
  if not (public.is_admin(s.school_id)
          or exists (select 1 from members where school_id = s.school_id and user_id = auth.uid() and active and can_edit_syllabus)
          or (mw = 'office' and public.is_office(s.school_id))
          or (mw in ('own', 'all') and s.created_by = auth.uid())
          or (mw = 'all' and exists (select 1 from members where school_id = s.school_id and user_id = auth.uid() and active and role in ('admin', 'instructor')))) then
    raise exception 'Only the student''s instructor, a chief instructor or an owner can move a student.';
  end if;
  if not exists (select 1 from members where school_id = s.school_id and user_id = p_to and active) then raise exception 'That instructor isn''t at this school'; end if;
  old := s.created_by; if old = p_to then raise exception 'That''s already their instructor.'; end if;
  if coalesce((select settings->'shareWho'->>'who' from schools where id = s.school_id), 'own') <> 'own' and not public.can_share_student(s.school_id, s.created_by) then
    raise exception 'At your school, %', case (select settings->'shareWho'->>'who' from schools where id = s.school_id) when 'owner' then 'only an owner can hand students off.' else 'the chief instructor decides who teaches whom.' end;
  end if;
  perform set_config('ckr.handoff', s.id::text, true);
  update students set created_by = p_to,
    shared_with = array(select distinct u from unnest(array_remove(coalesce(shared_with, '{}'), p_to) || case when p_keep and old is not null then array[old] else '{}'::uuid[] end) u),
    share_until = coalesce(share_until, '{}'::jsonb) - p_to::text - coalesce(old::text, ''),
    notes = coalesce(notes, '{}'::jsonb) || jsonb_build_object('handoff', jsonb_build_object('from', old, 'to', p_to, 'by', auth.uid(), 'at', (extract(epoch from now()) * 1000)::bigint, 'note', nt, 'bookings', bk))
    where id = s.id;
  perform set_config('ckr.handoff', '', true);
  if bk = 'move' then
    for b in select * from bookings where student_id = s.id and status = 'booked' and instructor_id = old and starts > now() loop
      begin update bookings set instructor_id = p_to where id = b.id; exception when exclusion_violation then null; end;
    end loop;
  elsif bk = 'cancel' then
    update bookings set status = 'cancelled' where student_id = s.id and status = 'booked' and instructor_id = old and starts > now();
  end if;
  insert into student_handoffs (school_id, student_id, from_user, to_user, note, bookings) values (s.school_id, s.id, old, p_to, nt, bk);
  insert into audit_log (school_id, action, target, detail) values (s.school_id, 'student.moved', s.id, jsonb_build_object('from', old, 'to', p_to, 'bookings', bk));
  select display_name into nf from members where school_id = s.school_id and user_id = old limit 1;
  select display_name into nt2 from members where school_id = s.school_id and user_id = p_to limit 1;
  perform public.notify(s.school_id, p_to, 'answer', s.name || ' is now your student', 'From ' || coalesce(nf, 'another instructor') || '. The handoff note is at the top of their page.', jsonb_build_object('student', s.id));
  if old is not null then perform public.notify(s.school_id, old, 'answer', s.name || ' moved to ' || coalesce(nt2, 'another instructor'), '', jsonb_build_object('student', s.id)); end if;
  if coalesce((select (settings->'move'->>'tellStu')::boolean from schools where id = s.school_id), true) then
    select user_id into sa from student_accounts where student_id = s.id;
    if sa is not null then perform public.notify(s.school_id, sa, 'answer', 'Your instructor is now ' || coalesce(nt2, 'someone new'), 'Your training record moves with you.', jsonb_build_object('student', s.id)); end if;
  end if;
end $$;
revoke all on function public.move_student(uuid, uuid, boolean, text, text) from public, anon;
grant execute on function public.move_student(uuid, uuid, boolean, text, text) to authenticated;

-- =====================================================================================
-- Part 85: renters and instructors. What renters may ask an instructor for (settings.rentIns.kinds: checkout, review, ipc,
-- lesson), whether it's booked right away (settings.rentIns.direct), an IPC only with an instructor who teaches instrument,
-- and holds apply. renter_ins_options() gives the renter app the choices.
create or replace function public.renter_ins_options() returns jsonb
language sql stable security definer set search_path = public as $$
  select case when public.renter_school() is null then null else jsonb_build_object(
    'kinds', coalesce((select settings->'rentIns'->'kinds' from schools where id = public.renter_school()), '["checkout", "review", "ipc", "lesson"]'::jsonb),
    'direct', coalesce((select (settings->'rentIns'->>'direct')::boolean from schools where id = public.renter_school()), false),
    'ins', coalesce((select jsonb_agg(jsonb_build_object('user_id', m.user_id, 'name', m.display_name, 'ratings', to_jsonb(coalesce(m.ratings, '{}'))) order by m.display_name)
      from members m where m.school_id = public.renter_school() and m.active and (m.role in ('admin', 'instructor') or 'instructor' = any(m.also))), '[]'::jsonb)) end;
$$;
revoke all on function public.renter_ins_options() from public, anon;
grant execute on function public.renter_ins_options() to authenticated;
create or replace function public.renter_ask_flight(p_for text, p_instructor uuid, p_aircraft uuid, p_starts timestamptz, p_ends timestamptz, p_note text) returns uuid
language plpgsql security definer set search_path = public as $$
declare sc uuid := public.renter_school(); me uuid := public.my_person(); v uuid; nm text; tl text; miss text[]; S jsonb; kinds text[]; k text; hs text;
begin
  if sc is null or me is null then raise exception 'Your renter access is off. Ask the office.'; end if;
  if p_for not in ('flight review', 'IPC', 'checkout', 'other') then raise exception 'Pick what it''s for'; end if;
  if p_instructor is not null and not exists (select 1 from public.renter_instructors() i where i.user_id = p_instructor) then raise exception 'Pick an instructor'; end if;
  -- what renters may ask an instructor for (settings.rentIns.kinds), and an IPC only with an instructor who teaches instrument
  S := coalesce((select settings from schools where id = sc), '{}'::jsonb);
  kinds := coalesce(array(select jsonb_array_elements_text(S->'rentIns'->'kinds')), array['checkout', 'review', 'ipc', 'lesson']);
  k := case p_for when 'flight review' then 'review' when 'IPC' then 'ipc' when 'checkout' then 'checkout' else 'lesson' end;
  if jsonb_typeof(S->'rentIns'->'kinds') = 'array' and not (k = any(kinds)) then raise exception 'Your school doesn''t take that kind of request in the app. Call the office.'; end if;
  if k = 'ipc' and p_instructor is not null and not exists (select 1 from members where school_id = sc and user_id = p_instructor and 'ir' = any(coalesce(ratings, '{}'))) then
    raise exception 'Pick an instructor who teaches instrument for an IPC.'; end if;
  hs := public.hold_stop(null, me, 'rental'); if hs is not null then raise exception '%', hs; end if;
  if not exists (select 1 from public.renter_fleet() f where f.aircraft_id = p_aircraft) then raise exception 'Pick one of the rental airplanes'; end if;
  miss := public.renter_reqs_missing(me);
  if array_length(miss, 1) > 0 then raise exception 'Before you can book, the office needs to approve: %', array_to_string(miss, ', '); end if;
  if p_starts is null or p_ends is null or p_ends <= p_starts then raise exception 'The end has to be after the start'; end if;
  if p_starts < now() then raise exception 'That time has already passed'; end if;
  if exists (select 1 from bookings b where b.aircraft_id = p_aircraft and b.status in ('booked', 'done') and b.starts < p_ends and b.ends > p_starts) then raise exception 'That airplane is already booked then. Pick another time.'; end if;
  if (select count(*) from requests where person_id = me and kind = 'cfi' and status = 'open') >= 3 then raise exception 'You already have 3 requests waiting. Withdraw one first.'; end if;
  select name into nm from people where id = me; select data->>'tail' into tl from aircraft where id = p_aircraft;
  -- booked right away when the school says so and an instructor was picked
  if coalesce((S->'rentIns'->>'direct')::boolean, false) and p_instructor is not null then
    begin
      insert into bookings (school_id, kind, aircraft_id, person_id, instructor_id, who, starts, ends, status, notes, created_by)
        values (sc, 'rental', p_aircraft, me, p_instructor, left(coalesce(nm, ''), 60), p_starts, p_ends, 'booked', left(initcap(p_for) || case when coalesce(trim(p_note), '') <> '' then ': ' || trim(p_note) else '' end, 300), auth.uid())
        returning id into v;
    exception when exclusion_violation then raise exception 'That time isn''t free any more. Pick another.';
    end;
    perform public.notify(sc, p_instructor, 'booked', coalesce(nm, 'A renter') || ' booked you for ' || p_for, 'In ' || coalesce(tl, 'an airplane') || '.', jsonb_build_object('booking', v));
    return v;
  end if;
  insert into requests (school_id, kind, person_id, from_name, to_role, to_user, note, meta)
    values (sc, 'cfi', me, left(coalesce(nm, ''), 80), 'instructor', p_instructor, left(coalesce(p_note, ''), 1000),
      jsonb_build_object('for', p_for, 'any', p_instructor is null, 'aircraft', p_aircraft, 'tail', coalesce(tl, ''), 'starts', p_starts, 'ends', p_ends,
        'times', to_char(p_starts at time zone 'UTC', 'YYYY-MM-DD HH24:MI') || ' UTC, ' || round(extract(epoch from p_ends - p_starts) / 3600.0, 1) || ' h in ' || coalesce(tl, 'the airplane')))
    returning id into v;
  perform public.notify(sc, m.user_id, 'request', coalesce(nm, 'A renter') || ' asks for an instructor: ' || p_for, 'In ' || coalesce(tl, 'an airplane') || '. Nothing is booked until an instructor accepts.', jsonb_build_object('request', v, 'starts', p_starts))
    from members m where m.school_id = sc and m.active and (
      m.role in ('admin', 'office') or 'office' = any(m.also)
      or (p_instructor is null and (m.role = 'instructor' or 'instructor' = any(m.also)))
      or m.user_id = p_instructor);
  return v;
end $$;
revoke all on function public.renter_ask_flight(text, uuid, uuid, timestamptz, timestamptz, text) from public, anon;
grant execute on function public.renter_ask_flight(text, uuid, uuid, timestamptz, timestamptz, text) to authenticated;

-- instructors hand a flight to each other: settings.handoff = { mode: direct (default) | office | off, tell: true (tell the student) }
alter table public.booking_requests drop constraint if exists booking_requests_kind_check;
alter table public.booking_requests add constraint booking_requests_kind_check check (kind in ('swap', 'renter', 'take'));
create or replace function public.offer_flight(p_booking uuid, p_to uuid[], p_note text) returns int
language plpgsql security definer set search_path = public as $$
declare b bookings; t uuid; n int := 0; nm text; rid uuid;
begin
  select * into b from bookings where id = p_booking;
  if b.id is null or b.instructor_id is distinct from auth.uid() or b.status <> 'booked' then raise exception 'Only the instructor on this flight can hand it off.'; end if;
  if coalesce((select settings->'handoff'->>'mode' from schools where id = b.school_id), 'direct') = 'off' then raise exception 'Your school doesn''t let instructors hand flights to each other. Ask the office.'; end if;
  update booking_requests set status = 'withdrawn', answered_at = now() where booking_id = b.id and kind = 'take' and status = 'pending';
  select display_name into nm from members where school_id = b.school_id and user_id = auth.uid();
  foreach t in array coalesce(p_to[1:10], '{}') loop
    if t = auth.uid() or not exists (select 1 from members where school_id = b.school_id and user_id = t and active) then continue; end if;
    insert into booking_requests (school_id, booking_id, kind, from_user, to_user, student_id, note) values (b.school_id, b.id, 'take', auth.uid(), t, b.student_id, left(coalesce(p_note, ''), 300)) returning id into rid;
    perform public.notify(b.school_id, t, 'swap', coalesce(nm, 'An instructor') || ' asks you to take a flight', coalesce(b.who || ', ', '') || to_char(b.starts, 'Mon DD HH24:MI') || case when coalesce(p_note, '') <> '' then '. ' || p_note else '' end, jsonb_build_object('request', rid, 'booking', b.id, 'starts', b.starts));
    n := n + 1;
  end loop;
  if n = 0 then raise exception 'Pick at least one instructor.'; end if;
  return n;
end $$;
revoke all on function public.offer_flight(uuid, uuid[], text) from public, anon;
grant execute on function public.offer_flight(uuid, uuid[], text) to authenticated;

create or replace function public.answer_booking_request(p_id uuid, p_answer text, p_note text) returns void
language plpgsql security definer set search_path = public as $$
declare r booking_requests; b bookings; who text; H jsonb; sa uuid; old uuid;
begin
  select * into r from booking_requests where id = p_id for update;
  if r.id is null then raise exception 'Not allowed'; end if;
  if p_answer = 'withdraw' then
    if r.from_user <> auth.uid() or r.status <> 'pending' then raise exception 'Not allowed'; end if;
    update booking_requests set status = 'withdrawn', answered_at = now() where id = p_id; return;
  end if;
  if r.to_user <> auth.uid() then raise exception 'Only the instructor asked can answer'; end if;
  if r.status not in ('pending', 'countered') then raise exception 'That request has already been answered.'; end if;
  select * into b from bookings where id = r.booking_id;
  if p_answer = 'give' and r.kind = 'swap' then
    update bookings set status = 'cancelled' where id = b.id;
    update booking_requests set status = 'accepted', reply = left(coalesce(p_note, ''), 300), answered_at = now() where id = p_id;
  elsif p_answer = 'moved' and r.kind = 'swap' then
    update booking_requests set status = 'accepted', reply = left(coalesce(p_note, ''), 300), answered_at = now() where id = p_id;
  elsif p_answer = 'accept' and r.kind = 'renter' then
    begin
      update bookings set instructor_id = auth.uid() where id = b.id and status = 'booked';
    exception when exclusion_violation then raise exception 'You''re already booked then.';
    end;
    update booking_requests set status = 'accepted', reply = left(coalesce(p_note, ''), 300), answered_at = now() where id = p_id;
  elsif p_answer = 'accept' and r.kind = 'take' then
    if b.status <> 'booked' or b.starts < now() then raise exception 'That flight has already happened or was cancelled.'; end if;
    H := coalesce((select settings->'handoff' from schools where id = b.school_id), '{}'::jsonb);
    if coalesce(H->>'mode', 'direct') = 'office' then
      insert into requests (school_id, kind, student_id, booking_id, to_role, note, meta)
        values (b.school_id, 'approval', b.student_id, b.id, 'office', left(coalesce((select display_name from members where school_id = b.school_id and user_id = auth.uid()), 'An instructor') || ' will take ' || coalesce(nullif(b.who, ''), 'a flight') || ' ' || to_char(b.starts, 'Mon DD HH24:MI') || '. Approve to change the instructor.', 1000),
          jsonb_build_object('take', r.id, 'to', auth.uid()));
    else
      old := b.instructor_id;
      begin
        update bookings set instructor_id = auth.uid() where id = b.id and status = 'booked';
      exception when exclusion_violation then raise exception 'You''re already booked then.';
      end;
      update booking_requests set status = 'withdrawn', answered_at = now() where booking_id = b.id and kind = 'take' and status = 'pending' and id <> p_id;
      insert into audit_log (school_id, action, target, detail) values (b.school_id, 'booking.handoff', b.id, jsonb_build_object('from', old, 'to', auth.uid()));
      if coalesce((H->>'tell')::boolean, true) and b.student_id is not null then
        select user_id into sa from student_accounts where student_id = b.student_id;
        if sa is not null then perform public.notify(b.school_id, sa, 'changed', 'New instructor for your ' || to_char(b.starts, 'Mon DD') || ' lesson', coalesce((select display_name from members where school_id = b.school_id and user_id = auth.uid()), 'Another instructor') || ' is flying with you.', jsonb_build_object('booking', b.id)); end if;
      end if;
    end if;
    update booking_requests set status = 'accepted', reply = left(coalesce(p_note, ''), 300), answered_at = now() where id = p_id;
  elsif p_answer = 'counter' then
    if coalesce(btrim(p_note), '') = '' then raise exception 'Say which other time works.'; end if;
    update booking_requests set status = 'countered', reply = left(p_note, 300), answered_at = now() where id = p_id;
  elsif p_answer = 'decline' then
    update booking_requests set status = 'declined', reply = left(coalesce(p_note, ''), 300), answered_at = now() where id = p_id;
  else raise exception 'Unknown answer';
  end if;
  select display_name into who from members where school_id = r.school_id and user_id = auth.uid();
  perform public.notify(r.school_id, r.from_user, 'answer', coalesce(who, 'The instructor') || case p_answer when 'give' then ' gave you the slot' when 'moved' then ' moved their flight' when 'accept' then case when r.kind = 'take' then ' will take your flight' else ' will fly with you' end
    when 'counter' then ' suggests another time' else ' can''t do it' end, coalesce(p_note, ''), jsonb_build_object('request', p_id, 'booking', r.booking_id, 'starts', b.starts));
end $$;

-- a rental must have an airplane (new and changed bookings; old ones show on the office home to fix)
create or replace function public.bookings_rental_needs_ac() returns trigger
language plpgsql as $$
begin
  if new.kind = 'rental' and new.aircraft_id is null and new.status = 'booked' and (tg_op = 'INSERT' or old.aircraft_id is not null or old.kind <> 'rental') then
    raise exception 'A rental needs an airplane. Pick one.';
  end if;
  return new;
end $$;
drop trigger if exists bookings_rental_needs_ac on public.bookings;
create trigger bookings_rental_needs_ac before insert or update of kind, aircraft_id, status on public.bookings for each row execute function public.bookings_rental_needs_ac();

-- =====================================================================================
-- Part 86: money. A void needs a reason (the person sees it), and voids go into the activity log and tell the person.
alter table public.charges add column if not exists void_reason text not null default '' check (char_length(void_reason) <= 200);
alter table public.payments add column if not exists void_reason text not null default '' check (char_length(void_reason) <= 200);
create or replace function public.money_void_log() returns trigger
language plpgsql security definer set search_path = public as $$
declare to_user uuid;
begin
  if new.voided and not coalesce(old.voided, false) then
    insert into audit_log (school_id, action, target, detail) values (new.school_id, case when tg_table_name = 'charges' then 'charge.void' else 'payment.void' end, new.id, jsonb_build_object('amount', new.amount, 'reason', new.void_reason));
    select user_id into to_user from student_accounts where student_id = new.student_id;
    if to_user is null then select ra.user_id into to_user from renter_accounts ra join people p on p.id = ra.person_id where p.student_id = new.student_id limit 1; end if;
    if to_user is not null then
      perform public.notify(new.school_id, to_user, 'money', case when tg_table_name = 'charges' then 'A charge was taken off: $' else 'A payment was reversed: $' end || to_char(new.amount, 'FM999999990.00'), new.void_reason, jsonb_build_object('student', new.student_id));
    end if;
  end if;
  return new;
end $$;
drop trigger if exists charges_void_log on public.charges;
create trigger charges_void_log after update of voided on public.charges for each row execute function public.money_void_log();
drop trigger if exists payments_void_log on public.payments;
create trigger payments_void_log after update of voided on public.payments for each row execute function public.money_void_log();

-- =====================================================================================
-- the public page's "Before you start": the documents each student must bring (settings.docItems), unless settings.pub.before is off
create or replace function public.public_before_start(p_slug text) returns text[]
language sql stable security definer set search_path = public as $$
  select case when coalesce((s.settings->'pub'->>'before')::boolean, true) then
      coalesce(array(select jsonb_array_elements_text(case when jsonb_typeof(s.settings->'docItems') = 'array' then s.settings->'docItems' else null end) limit 20),
               array['Student pilot certificate', 'Medical certificate', 'Photo ID', 'Proof of citizenship (TSA)'])
    end
  from schools s where coalesce((s.settings->'pub'->>'on')::boolean, false) and lower(s.settings->'pub'->>'slug') = lower(p_slug) and char_length(coalesce(p_slug, '')) >= 3 limit 1;
$$;
revoke all on function public.public_before_start(text) from public;
grant execute on function public.public_before_start(text) to anon, authenticated;

-- staff who also train: a booking's student and instructor can't be the same person
create or replace function public.bookings_not_self() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if new.student_id is not null and new.instructor_id is not null and exists (select 1 from student_accounts a where a.student_id = new.student_id and a.user_id = new.instructor_id) then
    raise exception 'You can''t be the instructor on your own lesson. Pick another instructor.';
  end if;
  return new;
end $$;
drop trigger if exists bookings_not_self on public.bookings;
create trigger bookings_not_self before insert or update of student_id, instructor_id on public.bookings for each row execute function public.bookings_not_self();

-- =====================================================================================
-- Part 87: who shares students. settings.shareWho.who = own (default: each instructor shares their own students) |
-- chief (chief instructors and owners decide) | owner (owners only). Owners always can. Also lets move_student
-- (with a handoff note) change the instructor and sharing in one step.
create or replace function public.can_share_student(p_school uuid, p_creator uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select public.is_admin(p_school) or case coalesce((select settings->'shareWho'->>'who' from schools where id = p_school), 'own')
    when 'owner' then false
    when 'chief' then exists (select 1 from members where school_id = p_school and user_id = auth.uid() and active and can_edit_syllabus)
    else p_creator = auth.uid() end;
$$;
revoke all on function public.can_share_student(uuid, uuid) from public, anon;
grant execute on function public.can_share_student(uuid, uuid) to authenticated;
create or replace function public.students_guard() returns trigger
language plpgsql security definer set search_path = public as $$
declare inside boolean := coalesce(current_setting('ckr.handoff', true), '') = old.id::text;
begin
  if new.school_id <> old.school_id and coalesce(current_setting('ckr.move', true), '') <> old.id::text then raise exception 'A student cannot be moved to another school'; end if;
  if new.created_by is distinct from old.created_by and not inside then
    raise exception 'Use "Hand off" to change a student''s primary instructor';
  end if;
  if new.archived <> old.archived and not (old.created_by = auth.uid() or public.is_admin(old.school_id)) then
    raise exception 'Only the instructor who added this student, or a school admin, can archive them';
  end if;
  if (new.shared_all <> old.shared_all or new.shared_with <> old.shared_with or new.share_until is distinct from old.share_until)
     and not inside and not public.can_share_student(old.school_id, old.created_by)
     and not (coalesce(current_setting('ckr.leaving', true), '') = auth.uid()::text and new.shared_with = array_remove(old.shared_with, auth.uid())
              and new.shared_all = old.shared_all and new.share_until is not distinct from old.share_until) then
    raise exception 'At your school, %', case coalesce((select settings->'shareWho'->>'who' from schools where id = old.school_id), 'own')
      when 'owner' then 'only an owner can share students or hand them off.' when 'chief' then 'the chief instructor decides who shares students.'
      else 'only the student''s instructor or an owner can change sharing.' end;
  end if;
  return new;
end $$;

-- =====================================================================================
-- Part 88: the office approves a flight handoff in one tap, and the Approvals list (every decision, who, when, why).
create or replace function public.approve_handoff(p_request uuid, p_ok boolean, p_note text default '') returns void
language plpgsql security definer set search_path = public as $$
declare r requests; b bookings; tk booking_requests; to_u uuid; old uuid; nt text := left(coalesce(p_note, ''), 300); sa uuid; t2 uuid;
begin
  select * into r from requests where id = p_request for update;
  if r.id is null or r.kind <> 'approval' or r.meta->>'take' is null or not (public.is_office(r.school_id) or public.is_admin(r.school_id)) then raise exception 'Not allowed'; end if;
  if r.status <> 'open' then raise exception 'Someone already answered that request.'; end if;
  to_u := (r.meta->>'to')::uuid; select * into tk from booking_requests where id = (r.meta->>'take')::uuid; select * into b from bookings where id = r.booking_id;
  if p_ok then
    if b.id is null or b.status <> 'booked' then raise exception 'That flight has already happened or was cancelled.'; end if;
    old := b.instructor_id;
    begin
      update bookings set instructor_id = to_u where id = b.id;
    exception when exclusion_violation then raise exception 'That instructor is booked then now.';
    end;
    update booking_requests set status = 'withdrawn', answered_at = now() where booking_id = b.id and kind = 'take' and status = 'pending';
    insert into audit_log (school_id, action, target, detail) values (r.school_id, 'booking.handoff', b.id, jsonb_build_object('from', old, 'to', to_u, 'approved', true, 'note', nt));
    if coalesce((select (settings->'handoff'->>'tell')::boolean from schools where id = b.school_id), true) and b.student_id is not null then
      select user_id into sa from student_accounts where student_id = b.student_id;
      if sa is not null then perform public.notify(b.school_id, sa, 'changed', 'New instructor for your ' || to_char(b.starts, 'Mon DD') || ' lesson', coalesce((select display_name from members where school_id = b.school_id and user_id = to_u), 'Another instructor') || ' is flying with you.', jsonb_build_object('booking', b.id)); end if;
    end if;
  else
    insert into audit_log (school_id, action, target, detail) values (r.school_id, 'booking.handoff_declined', r.booking_id, jsonb_build_object('to', to_u, 'note', nt));
  end if;
  foreach t2 in array array_remove(array[to_u, tk.from_user], null) loop
    perform public.notify(r.school_id, t2, 'answer', case when p_ok then 'The office approved the flight handoff' else 'The office declined the flight handoff' end, nt, jsonb_build_object('booking', r.booking_id));
  end loop;
  update requests set status = 'done', done_by = auth.uid(), done_at = now(), reply = left(case when p_ok then 'Approved' else 'Declined' end || case when nt <> '' then ': ' || nt else '' end, 500) where id = r.id;
end $$;
revoke all on function public.approve_handoff(uuid, boolean, text) from public, anon;
grant execute on function public.approve_handoff(uuid, boolean, text) to authenticated;

create or replace function public.approvals_log(p_school uuid) returns table (at timestamptz, what text, action text, by_name text, target_name text, why text)
language plpgsql stable security definer set search_path = public as $$
begin
  if not (public.is_office(p_school) or public.is_admin(p_school)) then return; end if;
  return query select a.at,
      case a.action when 'hold.start' then 'Put on hold' when 'hold.lift' then 'Hold lifted' when 'checkride.ok' then 'Checkride OK'
        when 'aircraft.ok' then 'Flight OK''d past an inspection' when 'aircraft.ok_refused' then 'Flight refused past an inspection'
        when 'charge.void' then 'Charge voided' when 'payment.void' then 'Payment voided' when 'booking.handoff' then 'Flight handed to another instructor'
        when 'booking.handoff_declined' then 'Flight handoff declined' when 'student.moved' then 'Student moved to another instructor' end,
      a.action, coalesce((select m.display_name from members m where m.school_id = p_school and m.user_id = a.actor limit 1), ''),
      coalesce((select s.name from students s where s.id = a.target), (select p.name from people p where p.id = a.target), (select b.who from bookings b where b.id = a.target), ''),
      coalesce(a.detail->>'reason', a.detail->>'note', '')
    from audit_log a where a.school_id = p_school and a.action in ('hold.start', 'hold.lift', 'checkride.ok', 'aircraft.ok', 'aircraft.ok_refused', 'charge.void', 'payment.void', 'booking.handoff', 'booking.handoff_declined', 'student.moved')
    order by a.at desc limit 200;
end $$;
revoke all on function public.approvals_log(uuid) from public, anon;
grant execute on function public.approvals_log(uuid) to authenticated;

-- staff who also train: their training stays with their instructors, chief instructors and owners. The office reads none of
-- it unless the owner allows (settings.staffTrain.visible = office), and nobody reads their own training through staff access.
create or replace function public.staff_training_hidden(p_student uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from student_accounts sa where sa.student_id = p_student and sa.user_id = auth.uid())
    or (exists (select 1 from student_accounts sa join students s on s.id = sa.student_id join members m on m.user_id = sa.user_id and m.school_id = s.school_id and m.active
                where sa.student_id = p_student)
        and not public.is_admin((select school_id from students where id = p_student))
        and not exists (select 1 from members m join students s on s.id = p_student where m.school_id = s.school_id and m.user_id = auth.uid() and m.active and m.can_edit_syllabus)
        and not exists (select 1 from students s where s.id = p_student and (s.created_by = auth.uid() or auth.uid() = any(coalesce(s.shared_with, '{}'))))
        and coalesce((select s2.settings->'staffTrain'->>'visible' from schools s2 join students s on s.school_id = s2.id where s.id = p_student), 'ins') <> 'office');
$$;
revoke all on function public.staff_training_hidden(uuid) from public, anon;
grant execute on function public.staff_training_hidden(uuid) to authenticated;

-- renters: an instructor here signs off a checkout, flight review or IPC from the flight, and the renter's currency follows
alter table public.pilot_records drop constraint if exists pilot_records_kind_check;
alter table public.pilot_records add constraint pilot_records_kind_check check (kind in ('review', 'ipc', 'checkout', 'complex', 'hp', 'tailwheel', 'highalt', 'other'));
create or replace function public.pilot_record_from_booking(p_booking uuid, p_kind text, p_title text, p_day date, p_note text) returns uuid
language plpgsql security definer set search_path = public as $$
declare b bookings; rid uuid; u uuid;
begin
  select * into b from bookings where id = p_booking;
  if not found or b.person_id is null or b.instructor_id is distinct from auth.uid() or not public.is_staff(b.school_id) then raise exception 'Not allowed'; end if;
  if p_kind not in ('review', 'ipc', 'checkout', 'complex', 'hp', 'tailwheel', 'highalt', 'other') then raise exception 'Pick what you''re signing.'; end if;
  -- who may sign off a checkout (settings.rentSign.who = any | chief)
  if p_kind = 'checkout' and coalesce((select settings->'rentSign'->>'who' from schools where id = b.school_id), 'any') = 'chief'
     and not (public.is_admin(b.school_id) or exists (select 1 from members where school_id = b.school_id and user_id = auth.uid() and active and can_edit_syllabus)) then
    raise exception 'At your school, a chief instructor signs off checkouts.'; end if;
  if p_day is null or p_day > current_date then raise exception 'Pick the date of the flight.'; end if;
  insert into pilot_records (person_id, school_id, kind, title, day, by_name, note, signed_by, signed_at, booking_id)
    values (b.person_id, b.school_id, p_kind, left(coalesce(p_title, ''), 80), p_day, coalesce((select display_name from members where school_id = b.school_id and user_id = auth.uid() limit 1), ''), left(coalesce(p_note, ''), 300), auth.uid(), now(), b.id) returning id into rid;
  select user_id into u from renter_accounts where person_id = b.person_id limit 1;
  if u is not null then perform public.notify(b.school_id, u, 'request', 'Signed: ' || case p_kind when 'review' then 'your flight review' when 'ipc' then 'your IPC' when 'checkout' then 'your checkout' else 'an endorsement' end, 'Your logbook here shows it now.', jsonb_build_object('precord', rid)); end if;
  return rid;
end $$;
-- =====================================================================================
-- Part 91: sponsor accounts. A parent or employer who pays for one or more students. The owner or office sets a
-- sponsor up from a student's profile, picks what they see (bills and payments, progress and schedule, holds and
-- documents, training notes the student can see), and sends an invite link. Sponsors read only my_sponsor().
-- =====================================================================================
create table if not exists public.sponsors (
  id         uuid primary key default gen_random_uuid(),
  school_id  uuid not null references public.schools(id) on delete cascade,
  name       text not null default '' check (char_length(name) <= 80),
  email      text not null default '' check (char_length(email) <= 200),
  kind       text not null default 'parent' check (kind in ('parent', 'employer', 'other')),
  user_id    uuid references auth.users(id) on delete set null,
  created_by uuid default auth.uid(),
  created_at timestamptz not null default now()
);
create unique index if not exists sponsors_school_email on public.sponsors (school_id, lower(email)) where email <> '';
create table if not exists public.sponsor_links (
  sponsor_id uuid not null references public.sponsors(id) on delete cascade,
  student_id uuid not null references public.students(id) on delete cascade,
  school_id  uuid not null references public.schools(id) on delete cascade,
  show       jsonb not null default '{"bills": true}'::jsonb check (jsonb_typeof(show) = 'object'),
  created_at timestamptz not null default now(),
  primary key (sponsor_id, student_id)
);
create table if not exists public.sponsor_invites (
  code       text primary key check (code ~ '^[A-Z0-9]{10,16}$'),
  sponsor_id uuid not null references public.sponsors(id) on delete cascade,
  school_id  uuid not null references public.schools(id) on delete cascade,
  created_by uuid default auth.uid(),
  created_at timestamptz not null default now(),
  expires_at timestamptz not null default now() + interval '7 days',
  used_by    uuid,
  used_at    timestamptz
);
alter table public.sponsors enable row level security;
alter table public.sponsor_links enable row level security;
alter table public.sponsor_invites enable row level security;
revoke all on public.sponsors, public.sponsor_links, public.sponsor_invites from anon;
revoke insert, update, delete on public.sponsors, public.sponsor_links, public.sponsor_invites from authenticated;
drop policy if exists sponsors_office on public.sponsors;
create policy sponsors_office on public.sponsors for select to authenticated using (public.is_office(school_id) or user_id = auth.uid());
drop policy if exists sponsor_links_office on public.sponsor_links;
create policy sponsor_links_office on public.sponsor_links for select to authenticated using (public.is_office(school_id));
drop policy if exists sponsor_invites_office on public.sponsor_invites;
create policy sponsor_invites_office on public.sponsor_invites for select to authenticated using (public.is_office(school_id));

-- add or update a sponsor for a student (owner or office). Same email in the same school = the same sponsor.
create or replace function public.sponsor_save(p_student uuid, p_name text, p_email text, p_kind text, p_show jsonb) returns uuid
language plpgsql security definer set search_path = public as $$
declare st students; sp uuid; em text := lower(trim(coalesce(p_email, ''))); sh jsonb;
begin
  select * into st from students where id = p_student;
  if st.id is null or not public.is_office(st.school_id) then raise exception 'Only the owner or office can set up a sponsor.'; end if;
  if em !~ '^[^@\s]+@[^@\s]+\.[^@\s]+$' then raise exception 'Add the sponsor''s email address.'; end if;
  sh := jsonb_build_object('bills', coalesce((p_show->>'bills')::boolean, true), 'progress', coalesce((p_show->>'progress')::boolean, false),
    'holds', coalesce((p_show->>'holds')::boolean, false), 'notes', coalesce((p_show->>'notes')::boolean, false));
  select id into sp from sponsors where school_id = st.school_id and lower(email) = em;
  if sp is null then
    insert into sponsors (school_id, name, email, kind) values (st.school_id, left(trim(coalesce(p_name, '')), 80), em, case when p_kind in ('parent', 'employer', 'other') then p_kind else 'parent' end) returning id into sp;
  else
    update sponsors set name = coalesce(nullif(left(trim(coalesce(p_name, '')), 80), ''), name), kind = case when p_kind in ('parent', 'employer', 'other') then p_kind else kind end where id = sp;
  end if;
  insert into sponsor_links (sponsor_id, student_id, school_id, show) values (sp, st.id, st.school_id, sh)
    on conflict (sponsor_id, student_id) do update set show = excluded.show;
  insert into audit_log (school_id, action, target, detail) values (st.school_id, 'sponsor.save', st.id, jsonb_build_object('sponsor', sp, 'show', sh));
  return sp;
end $$;
-- take a sponsor off a student (the sponsor stays for their other students)
create or replace function public.sponsor_unlink(p_sponsor uuid, p_student uuid) returns void
language plpgsql security definer set search_path = public as $$
declare sc uuid;
begin
  select school_id into sc from sponsor_links where sponsor_id = p_sponsor and student_id = p_student;
  if sc is null then return; end if;
  if not public.is_office(sc) then raise exception 'Not allowed'; end if;
  delete from sponsor_links where sponsor_id = p_sponsor and student_id = p_student;
  insert into audit_log (school_id, action, target, detail) values (sc, 'sponsor.remove', p_student, jsonb_build_object('sponsor', p_sponsor));
end $$;
-- a one-time invite link for a sponsor (7 days)
create or replace function public.sponsor_invite(p_sponsor uuid) returns text
language plpgsql security definer set search_path = public as $$
declare s sponsors; c text;
begin
  select * into s from sponsors where id = p_sponsor;
  if s.id is null or not public.is_office(s.school_id) then raise exception 'Not allowed'; end if;
  c := upper(substr(replace(gen_random_uuid()::text, '-', ''), 1, 12));
  insert into sponsor_invites (code, sponsor_id, school_id) values (c, s.id, s.school_id);
  return c;
end $$;
create or replace function public.redeem_sponsor_invite(p_code text) returns uuid
language plpgsql security definer set search_path = public as $$
declare i sponsor_invites; v_code text := upper(regexp_replace(coalesce(p_code, ''), '[^A-Za-z0-9]', '', 'g'));
begin
  if auth.uid() is null then raise exception 'Sign in first'; end if;
  select * into i from sponsor_invites where code = v_code for update;
  if i.code is null then raise exception 'That sponsor link isn''t valid. Ask the office for a new one.'; end if;
  if i.used_by is not null and i.used_by <> auth.uid() then raise exception 'That sponsor link has already been used. Ask the office for a new one.'; end if;
  if i.expires_at < now() then raise exception 'That sponsor link has expired (they last 7 days). Ask the office for a new one.'; end if;
  if exists (select 1 from members where user_id = auth.uid()) then raise exception 'This is a staff account. Sign up with a different email to be a sponsor.'; end if;
  if exists (select 1 from student_accounts where user_id = auth.uid()) or exists (select 1 from renter_accounts where user_id = auth.uid()) then raise exception 'This is a pilot account. Sign up with a different email to be a sponsor.'; end if;
  if exists (select 1 from sponsors where user_id = auth.uid() and id <> i.sponsor_id) then raise exception 'This account is already a sponsor somewhere else.'; end if;
  update sponsors set user_id = auth.uid() where id = i.sponsor_id;
  update sponsor_invites set used_by = auth.uid(), used_at = now() where code = v_code;
  return i.sponsor_id;
end $$;
-- the office's list for one student
create or replace function public.sponsors_for(p_student uuid) returns jsonb
language sql stable security definer set search_path = public as $$
  select coalesce(jsonb_agg(jsonb_build_object('id', s.id, 'name', s.name, 'email', s.email, 'kind', s.kind, 'show', l.show, 'joined', s.user_id is not null,
    'others', (select count(*) from sponsor_links l2 where l2.sponsor_id = s.id and l2.student_id <> p_student)) order by s.name), '[]'::jsonb)
  from sponsor_links l join sponsors s on s.id = l.sponsor_id
  where l.student_id = p_student and public.is_office(l.school_id);
$$;
-- everything the signed-in sponsor may see, student by student, only the parts the office turned on
create or replace function public.my_sponsor() returns jsonb
language plpgsql stable security definer set search_path = public as $$
declare sp sponsors; out jsonb := '[]'::jsonb; l record; d jsonb; o jsonb; bal numeric;
begin
  select * into sp from sponsors where user_id = auth.uid();
  if sp.id is null then return null; end if;
  for l in select sl.*, st.name as sname from sponsor_links sl join students st on st.id = sl.student_id where sl.sponsor_id = sp.id and not coalesce(st.archived, false) order by st.name loop
    o := jsonb_build_object('id', l.student_id, 'name', l.sname, 'show', l.show);
    if coalesce((l.show->>'bills')::boolean, false) then
      bal := coalesce((select sum(amount) from charges where student_id = l.student_id and not voided), 0) - coalesce((select sum(amount) from payments where student_id = l.student_id and not voided), 0);
      o := o || jsonb_build_object('balance', round(bal, 2),
        'charges', coalesce((select jsonb_agg(jsonb_build_object('day', c.day, 'what', c.description, 'amount', c.amount) order by c.day desc) from (select * from charges where student_id = l.student_id and not voided order by day desc limit 30) c), '[]'::jsonb),
        'payments', coalesce((select jsonb_agg(jsonb_build_object('day', p.day, 'amount', p.amount, 'method', p.method, 'receipt', p.receipt_no) order by p.day desc) from (select * from payments where student_id = l.student_id and not voided order by day desc limit 30) p), '[]'::jsonb));
    end if;
    if coalesce((l.show->>'progress')::boolean, false) or coalesce((l.show->>'notes')::boolean, false) then
      select data into d from student_views where student_id = l.student_id; d := coalesce(d, '{}'::jsonb);
      if coalesce((l.show->>'progress')::boolean, false) then
        o := o || jsonb_build_object('progress', jsonb_strip_nulls(jsonb_build_object('rating', d->'rating', 'instr', d->'instr', 'hours', d->'hours', 'toward', d->'toward', 'stage', d->'stage', 'next', d->'next', 'ckr', d->'ckr')),
          'upcoming', coalesce((select jsonb_agg(jsonb_build_object('starts', b.starts, 'ends', b.ends, 'kind', b.kind, 'with', coalesce((select display_name from members m where m.school_id = b.school_id and m.user_id = b.instructor_id limit 1), ''),
            'tail', coalesce((select tail from aircraft a where a.id = b.aircraft_id), '')) order by b.starts) from (select * from bookings where student_id = l.student_id and status = 'booked' and ends > now() order by starts limit 8) b), '[]'::jsonb));
      end if;
      if coalesce((l.show->>'notes')::boolean, false) then
        o := o || jsonb_build_object('notes', coalesce((select jsonb_agg(jsonb_build_object('date', x->'date', 'title', x->'title', 'note', x->'note')) from jsonb_array_elements(case when jsonb_typeof(d->'lessons') = 'array' then d->'lessons' else '[]'::jsonb end) x where coalesce(x->>'note', '') <> ''), '[]'::jsonb));
      end if;
    end if;
    if coalesce((l.show->>'holds')::boolean, false) then
      o := o || jsonb_build_object('holds', coalesce((select jsonb_agg(h - 'by' - 'by_name') from jsonb_array_elements(public.holds_of(l.student_id, null)) h), '[]'::jsonb));
    end if;
    out := out || jsonb_build_array(o);
  end loop;
  return jsonb_build_object('name', sp.name, 'kind', sp.kind, 'school', (select name from schools where id = sp.school_id),
    'students', out);
end $$;
-- payment options: sponsors see the school's ways to pay too (paying by card in the app stays with the student or renter for now)
create or replace function public.my_pay_options() returns jsonb
language sql stable security definer set search_path = public as $$
  select jsonb_build_object('methods', coalesce(s.settings->'payMethods', '{}'::jsonb),
    'stripe', coalesce((s.settings->'payMethods'->>'stripe')::boolean, false) and public.plan_has(s.id, 'payments') and coalesce(a.charges_enabled, false) and coalesce(public.student_school(), public.renter_school()) is not null,
    'ach', coalesce((s.settings->'payMethods'->>'ach')::boolean, false),
    'fee', coalesce(s.settings->'payMethods'->>'fee', 'school'))
  from schools s left join stripe_accounts a on a.school_id = s.id where s.id = coalesce(public.student_school(), public.renter_school(), (select school_id from sponsors where user_id = auth.uid() limit 1));
$$;
revoke all on function public.my_pay_options() from public, anon;
grant execute on function public.my_pay_options() to authenticated;
revoke all on function public.sponsor_save(uuid, text, text, text, jsonb), public.sponsor_unlink(uuid, uuid), public.sponsor_invite(uuid), public.redeem_sponsor_invite(text), public.sponsors_for(uuid), public.my_sponsor() from public, anon;
grant execute on function public.sponsor_save(uuid, text, text, text, jsonb), public.sponsor_unlink(uuid, uuid), public.sponsor_invite(uuid), public.redeem_sponsor_invite(text), public.sponsors_for(uuid), public.my_sponsor() to authenticated;
-- Part 92: chief instructors can approve hold requests when the owner picks "Chief instructor" or "Owner, office or chief instructor"
create or replace function public.can_hold(p_school uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select public.is_admin(p_school) or public.is_office(p_school)
    or ((coalesce((select settings->'holdWho'->>'who' from schools where id = p_school), 'office') = 'chief'
         or coalesce((select settings->'holdWho'->>'reqTo' from schools where id = p_school), 'any') in ('chief', 'anychief'))
        and exists (select 1 from members where school_id = p_school and user_id = auth.uid() and active and can_edit_syllabus))
    or (coalesce((select settings->'holdWho'->>'who' from schools where id = p_school), 'office') = 'all' and public.is_member(p_school));
$$;
revoke all on function public.can_hold(uuid) from public, anon;
grant execute on function public.can_hold(uuid) to authenticated;
-- office people the owner marks as not handling money (settings.noBill: user ids) lose billing, even when office staff can bill
create or replace function public.can_do(p_school uuid, p_cap text) returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from members m join schools s on s.id = m.school_id
    where m.school_id = p_school and m.user_id = auth.uid() and m.active
      and ((m.role = 'admin' and public.aal_ok())
        or (exists (select 1 from unnest(array[m.role] || coalesce(m.also, '{}'::text[])) r where r <> 'admin' and public.role_can(r, p_cap, s.settings))
            and not (p_cap in ('billing', 'billview') and coalesce(s.settings->'noBill', '[]'::jsonb) ? auth.uid()::text))));
$$;
revoke all on function public.can_do(uuid, text) from public, anon;
grant execute on function public.can_do(uuid, text) to authenticated;

-- =====================================================================================
-- Part 93: e-signatures. The owner sets up agreements (rental agreement, waivers) in settings.agreements:
-- [{ id, title, who: renters|students|all, doc (documents.id) or text, version }]. A student or renter signs in the app
-- (typed full name, optional drawn signature, "I agree"); each signature keeps who, when, from where and the exact
-- version, and can never be edited or deleted. A new version of an agreement has to be signed again.
-- =====================================================================================
create table if not exists public.agreement_signatures (
  id           uuid primary key default gen_random_uuid(),
  school_id    uuid not null references public.schools(id) on delete cascade,
  agreement_id text not null check (char_length(agreement_id) <= 40),
  version      text not null check (char_length(version) <= 40),
  title        text not null check (char_length(title) <= 120),
  doc_id       uuid,
  body_text    text check (body_text is null or char_length(body_text) <= 20000),
  user_id      uuid not null default auth.uid(),
  person_id    uuid,
  student_id   uuid,
  typed_name   text not null check (char_length(typed_name) between 2 and 120),
  signature    text check (signature is null or (char_length(signature) <= 120000 and signature like 'data:image/png;base64,%')),
  signed_at    timestamptz not null default now(),
  ip           text,
  user_agent   text check (user_agent is null or char_length(user_agent) <= 400)
);
create index if not exists agreement_signatures_who on public.agreement_signatures (school_id, user_id, agreement_id);
alter table public.agreement_signatures enable row level security;
revoke all on public.agreement_signatures from anon;
revoke insert, update, delete on public.agreement_signatures from authenticated;
drop policy if exists agreement_signatures_read on public.agreement_signatures;
create policy agreement_signatures_read on public.agreement_signatures for select to authenticated using (user_id = auth.uid() or public.is_office(school_id));

-- the agreements that apply to the signed-in student or renter, with whether they've signed the current version
create or replace function public.my_agreements() returns jsonb
language plpgsql stable security definer set search_path = public as $$
declare sc uuid := coalesce(public.student_school(), public.renter_school()); is_stu boolean := public.my_student() is not null; is_rent boolean := public.renter_school() is not null; out jsonb := '[]'::jsonb; a jsonb; s agreement_signatures;
begin
  if sc is null then return '[]'::jsonb; end if;
  for a in select * from jsonb_array_elements(coalesce((select settings->'agreements' from schools where id = sc), '[]'::jsonb)) loop
    if not ((a->>'who' = 'all') or (a->>'who' = 'students' and is_stu) or (a->>'who' = 'renters' and is_rent)) then continue; end if;
    select * into s from agreement_signatures where school_id = sc and user_id = auth.uid() and agreement_id = a->>'id' and version = a->>'version' order by signed_at desc limit 1;
    out := out || jsonb_build_array(jsonb_build_object('id', a->>'id', 'title', a->>'title', 'doc', a->>'doc', 'text', a->>'text', 'version', a->>'version', 'signed', s.id is not null, 'signed_at', s.signed_at, 'name', s.typed_name));
  end loop;
  return out;
end $$;
create or replace function public.sign_agreement(p_agreement text, p_name text, p_sig text) returns uuid
language plpgsql security definer set search_path = public as $$
declare sc uuid := coalesce(public.student_school(), public.renter_school()); a jsonb; is_stu boolean := public.my_student() is not null; is_rent boolean := public.renter_school() is not null; nm text := left(trim(coalesce(p_name, '')), 120); hd jsonb; v_id uuid;
begin
  if sc is null then raise exception 'Not allowed'; end if;
  select x into a from jsonb_array_elements(coalesce((select settings->'agreements' from schools where id = sc), '[]'::jsonb)) x where x->>'id' = p_agreement limit 1;
  if a is null then raise exception 'That agreement isn''t there any more. Refresh and try again.'; end if;
  if not ((a->>'who' = 'all') or (a->>'who' = 'students' and is_stu) or (a->>'who' = 'renters' and is_rent)) then raise exception 'Not allowed'; end if;
  if char_length(nm) < 2 then raise exception 'Type your full name to sign.'; end if;
  if p_sig is not null and (char_length(p_sig) > 120000 or p_sig not like 'data:image/png;base64,%') then raise exception 'That signature didn''t save. Try drawing it again.'; end if;
  begin hd := current_setting('request.headers', true)::jsonb; exception when others then hd := null; end;
  insert into agreement_signatures (school_id, agreement_id, version, title, doc_id, body_text, person_id, student_id, typed_name, signature, ip, user_agent)
  values (sc, a->>'id', a->>'version', left(coalesce(a->>'title', 'Agreement'), 120), nullif(a->>'doc', '')::uuid, nullif(a->>'text', ''), public.my_person(), public.my_student(), nm, p_sig,
    left(split_part(coalesce(hd->>'x-forwarded-for', hd->>'x-real-ip', ''), ',', 1), 60), left(coalesce(hd->>'user-agent', ''), 400))
  returning id into v_id;
  return v_id;
end $$;
-- the office's view for one person: every agreement that applies, signed or not, with the signature records
create or replace function public.agreements_for(p_person uuid) returns jsonb
language plpgsql stable security definer set search_path = public as $$
declare pp people; uid uuid; is_stu boolean; is_rent boolean; out jsonb := '[]'::jsonb; a jsonb; s agreement_signatures;
begin
  select * into pp from people where id = p_person;
  if pp.id is null or not public.is_office(pp.school_id) then raise exception 'Not allowed'; end if;
  uid := coalesce(pp.user_id, (select user_id from student_accounts where student_id = pp.student_id limit 1));
  is_stu := pp.student_id is not null and exists (select 1 from students where id = pp.student_id and not coalesce(archived, false));
  is_rent := exists (select 1 from renter_accounts where person_id = pp.id) or public.is_renter_tagged(pp.id);
  for a in select * from jsonb_array_elements(coalesce((select settings->'agreements' from schools where id = pp.school_id), '[]'::jsonb)) loop
    if not ((a->>'who' = 'all') or (a->>'who' = 'students' and is_stu) or (a->>'who' = 'renters' and is_rent)) then continue; end if;
    select * into s from agreement_signatures where school_id = pp.school_id and user_id = uid and agreement_id = a->>'id' order by (version = a->>'version') desc, signed_at desc limit 1;
    out := out || jsonb_build_array(jsonb_build_object('id', a->>'id', 'title', a->>'title', 'version', a->>'version', 'current', s.id is not null and s.version = a->>'version',
      'sig', case when s.id is null then null else jsonb_build_object('id', s.id, 'name', s.typed_name, 'signature', s.signature, 'at', s.signed_at, 'ip', s.ip, 'agent', s.user_agent, 'version', s.version, 'doc', s.doc_id, 'text', s.body_text) end));
  end loop;
  return out;
end $$;
-- a renter's "Signed rental agreement" requirement is met by signing every agreement meant for renters
create or replace function public.agreements_signed(p_person uuid) returns boolean
language sql stable security definer set search_path = public as $$
  with pp as (select p.*, coalesce(p.user_id, (select user_id from renter_accounts where person_id = p.id limit 1)) as uid from people p where p.id = p_person),
  ag as (select x from pp join schools s on s.id = pp.school_id, jsonb_array_elements(coalesce(s.settings->'agreements', '[]'::jsonb)) x where x->>'who' in ('renters', 'all'))
  select exists (select 1 from ag) and not exists (select 1 from ag, pp where not exists (select 1 from agreement_signatures g where g.school_id = pp.school_id and g.user_id = pp.uid and g.agreement_id = ag.x->>'id' and g.version = ag.x->>'version'));
$$;
create or replace function public.renter_reqs_missing(p_person uuid) returns text[]
language sql stable security definer set search_path = public as $$
  select coalesce(array(
    select r->>'label' from people p join schools sc on sc.id = p.school_id, jsonb_array_elements(coalesce(sc.settings->'renterReqs', '[]'::jsonb)) r
    where p.id = p_person and coalesce((r->>'on')::boolean, true)
      and not (r->>'k' = 'agreement' and public.agreements_signed(p.id))
      and not (coalesce((p.reqs->(r->>'k')->>'ok')::boolean, false)
               and (coalesce(p.reqs->(r->>'k')->>'exp', '') !~ '^\d{4}-\d{2}-\d{2}$' or (p.reqs->(r->>'k')->>'exp')::date >= current_date))), '{}');
$$;
revoke all on function public.my_agreements(), public.sign_agreement(text, text, text), public.agreements_for(uuid), public.agreements_signed(uuid) from public, anon;
grant execute on function public.my_agreements(), public.sign_agreement(text, text, text), public.agreements_for(uuid) to authenticated;

-- ===================== Part 94: declined payments (a card that was declined, a check that bounced) =====================
-- The office marks a recorded payment as declined. It comes off (like a void, so every balance is right), is labelled
-- "Declined", the person is told, and the owner's settings decide on a returned-payment fee (settings.declined.fee) and
-- whether they're on hold until they pay (settings.declined.hold, default on).
alter table public.payments add column if not exists declined_at timestamptz;
alter table public.payments add column if not exists declined_fee uuid;

create or replace function public.decline_payment(p_payment uuid, p_why text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare pm payments; S jsonb; fee numeric; why text; cid uuid;
begin
  select * into pm from payments where id = p_payment for update;
  if not found or not public.is_billing(pm.school_id) then raise exception 'Not allowed'; end if;
  if pm.voided then raise exception 'That payment was already taken off.'; end if;
  why := left(btrim(regexp_replace(coalesce(p_why, ''), '[<>]', '', 'g')), 160);
  if why = '' then why := case when pm.method = 'check' then 'The check bounced' when pm.method = 'card' then 'The card was declined' else 'The payment didn''t go through' end; end if;
  S := coalesce((select settings from schools where id = pm.school_id), '{}'::jsonb);
  fee := least(greatest(coalesce(nullif(S->'declined'->>'fee', '')::numeric, 0), 0), 500);
  if fee > 0 then
    insert into charges (school_id, student_id, day, description, qty, rate, amount)
      values (pm.school_id, pm.student_id, current_date, 'Returned payment fee', 1, fee, fee) returning id into cid;
  end if;
  update payments set declined_at = now(), declined_fee = cid, void_reason = 'Declined: ' || why, voided = true where id = pm.id;
  return jsonb_build_object('fee', fee, 'charge', cid);
end $$;
revoke all on function public.decline_payment(uuid, text) from public, anon;
grant execute on function public.decline_payment(uuid, text) to authenticated;

-- the person's notice says it plainly
create or replace function public.money_void_log() returns trigger
language plpgsql security definer set search_path = public as $$
declare to_user uuid; dec boolean := tg_table_name = 'payments' and (to_jsonb(new)->>'declined_at') is not null;
begin
  if new.voided and not coalesce(old.voided, false) then
    insert into audit_log (school_id, action, target, detail) values (new.school_id, case when tg_table_name = 'charges' then 'charge.void' when dec then 'payment.declined' else 'payment.void' end, new.id, jsonb_build_object('amount', new.amount, 'reason', new.void_reason));
    select user_id into to_user from student_accounts where student_id = new.student_id;
    if to_user is null then select ra.user_id into to_user from renter_accounts ra join people p on p.id = ra.person_id where p.student_id = new.student_id limit 1; end if;
    if to_user is not null then
      perform public.notify(new.school_id, to_user, 'money', case when tg_table_name = 'charges' then 'A charge was taken off: $' when dec then 'A payment didn''t go through: $' else 'A payment was reversed: $' end || to_char(new.amount, 'FM999999990.00'),
        case when dec then regexp_replace(new.void_reason, '^Declined: ', '') || '. It''s back on your balance; please pay it again.' else new.void_reason end, jsonb_build_object('student', new.student_id));
    end if;
  end if;
  return new;
end $$;

-- open declined payments for the office dashboard: still owing since the payment was declined
create or replace function public.declined_open() returns jsonb
language plpgsql stable security definer set search_path = public as $$
declare sc uuid := (select school_id from members where user_id = auth.uid() limit 1);
begin
  if sc is null or not (public.is_billing(sc) or public.is_office(sc)) then return '[]'::jsonb; end if;
  return coalesce((select jsonb_agg(x order by x->>'at' desc) from (
    select jsonb_build_object('id', p.id, 'student_id', p.student_id, 'name', coalesce((select name from people where student_id = p.student_id limit 1), s.name),
      'amount', p.amount, 'method', p.method, 'at', p.declined_at, 'why', regexp_replace(p.void_reason, '^Declined: ', ''),
      'balance', round(coalesce((select sum(amount) from charges where student_id = p.student_id and not voided), 0) - coalesce((select sum(amount) from payments where student_id = p.student_id and not voided), 0), 2)) x
    from payments p join students s on s.id = p.student_id
    where p.school_id = sc and p.declined_at is not null and p.declined_at > now() - interval '60 days'
      and not exists (select 1 from payments q where q.student_id = p.student_id and not q.voided and q.created_at > p.declined_at)) z
    where (x->>'balance')::numeric > 0.005), '[]'::jsonb);
end $$;
revoke all on function public.declined_open() from public, anon;
grant execute on function public.declined_open() to authenticated;

-- holds_of with the declined-payment hold added
create or replace function public.holds_of(p_student uuid, p_person uuid) returns jsonb
language plpgsql stable security definer set search_path = public as $$
declare pp people; st students; S jsonb; out jsonb := '[]'::jsonb; nh jsonb; ty text; why text; is_rent boolean; is_stu boolean; showamt boolean;
  lim int; hf text; n int; bal numeric; oldest date; left_ numeric; r record; miss text[]; od int; dm text; amt text;
begin
  if p_person is not null then select * into pp from people where id = p_person;
  elsif p_student is not null then select * into pp from people where student_id = p_student limit 1; end if;
  select * into st from students where id = coalesce(p_student, pp.student_id);
  S := coalesce((select settings from schools where id = coalesce(st.school_id, pp.school_id)), '{}'::jsonb);
  is_rent := pp.id is not null and exists (select 1 from renter_accounts ra where ra.person_id = pp.id);
  is_stu := st.id is not null and not coalesce(st.archived, false);
  -- a hold staff set on a student
  nh := st.notes->'hold';
  if nh is not null and coalesce((nh->>'on')::boolean, false) and (coalesce(nh->>'until', '') !~ '^\d{4}-\d{2}-\d{2}$' or (nh->>'until')::date >= current_date) then
    why := coalesce(nullif(nh->>'reason', ''), 'On hold') || case when coalesce(nh->>'note', '') <> '' then ' (' || (nh->>'note') || ')' else '' end;
    ty := coalesce(nullif(nh->>'type', ''), case when nh->>'reason' ~* 'financial' then 'billing' when nh->>'reason' ~* 'medical certificate|paperwork' then 'documents'
      when nh->>'reason' ~* 'illness|travel|work or school|personal|break|weather' then 'training' else 'manual' end);
    out := out || jsonb_build_array(jsonb_build_object('src', 'student', 'type', ty, 'reason', why, 'since', nh->>'from',
      'until', coalesce(nullif(nh->>'until', ''), nullif(nh->>'back', '')), 'by', nh->>'by',
      'by_name', (select display_name from members where school_id = st.school_id and user_id::text = nh->>'by' limit 1), 'applies', 'all',
      'sentence', 'You''re on hold: ' || why || '.', 'clear', case when ty = 'billing' then 'Pay what you owe or talk to the office to book again.' else 'Ask the office or your instructor when you''re ready to fly again.' end));
  end if;
  -- holds staff set on a person (renters and anyone without a student record)
  if pp.id is not null then
    for r in select * from person_holds h where h.person_id = pp.id and h.lifted_at is null and (h.until is null or h.until >= current_date) order by h.set_at loop
      out := out || jsonb_build_array(jsonb_build_object('id', r.id, 'src', 'person', 'type', r.type, 'reason', r.reason, 'since', r.set_at::date, 'until', r.until,
        'by', r.set_by, 'by_name', (select display_name from members where school_id = r.school_id and user_id = r.set_by limit 1), 'applies', 'all',
        'sentence', 'You''re on hold: ' || r.reason || '.', 'clear', 'Ask the office to lift it.'));
    end loop;
  end if;
  -- billing: unpaid flights (settings.holdAfter, holdFor) or a balance older than settings.holdOld.days
  lim := coalesce(nullif(S->>'holdAfter', '')::int, 0); hf := coalesce(S->>'holdFor', ''); od := coalesce(nullif(S->'holdOld'->>'days', '')::int, 0);
  if st.id is not null and ((hf = 'students' and is_stu) or (hf = 'renters' and is_rent) or (hf not in ('students', 'renters') and (is_stu or is_rent))) and (lim > 0 or od > 0) then
    bal := greatest(0, coalesce((select sum(amount) from charges where student_id = st.id and not voided), 0) - coalesce((select sum(amount) from payments where student_id = st.id and not voided), 0));
    amt := '$' || to_char(bal, 'FM999999990.00'); showamt := coalesce(S->'holdShow'->>'amt', 'on') <> 'off';
    n := case when lim > 0 then public.unpaid_flights(st.id) else 0 end;
    if lim > 0 and n >= lim then
      out := out || jsonb_build_array(jsonb_build_object('src', 'auto', 'type', 'billing', 'reason', n || ' unpaid flight' || case when n = 1 then '' else 's' end, 'amount', round(bal, 2), 'n', n, 'applies', 'all',
        'sentence', 'You''re on hold: ' || n || ' unpaid flight' || case when n = 1 then '' else 's' end || case when showamt then ' (' || amt || ')' else '' end || '.', 'clear', 'Pay it to book again.'));
    elsif od > 0 and bal > 0.005 then
      left_ := bal; oldest := null;
      for r in select c.day, c.amount from charges c where c.student_id = st.id and not c.voided order by c.day desc loop
        exit when left_ <= 0.005; oldest := r.day; left_ := left_ - r.amount;
      end loop;
      if oldest is not null and current_date - oldest > od then
        out := out || jsonb_build_array(jsonb_build_object('src', 'auto', 'type', 'billing', 'reason', 'a balance older than ' || od || ' days', 'amount', round(bal, 2), 'applies', 'all',
          'sentence', 'You''re on hold: ' || case when showamt then amt else 'a balance' end || ' has been owed for more than ' || od || ' days.', 'clear', 'Pay it to book again.'));
      end if;
    end if;
  end if;
  -- a declined payment (Part 94): on hold until they pay again, unless the owner turned it off (settings.declined.hold)
  if st.id is not null and coalesce(S->'declined'->>'hold', 'on') <> 'off' and exists (select 1 from payments p where p.student_id = st.id and p.declined_at is not null
      and not exists (select 1 from payments q where q.student_id = st.id and not q.voided and q.created_at > p.declined_at)) then
    bal := greatest(0, coalesce((select sum(amount) from charges where student_id = st.id and not voided), 0) - coalesce((select sum(amount) from payments where student_id = st.id and not voided), 0));
    if bal > 0.005 then
      showamt := coalesce(S->'holdShow'->>'amt', 'on') <> 'off';
      out := out || jsonb_build_array(jsonb_build_object('src', 'auto', 'type', 'billing', 'reason', 'a payment that didn''t go through', 'amount', round(bal, 2), 'applies', 'all',
        'sentence', 'You''re on hold: a payment didn''t go through' || case when showamt then ' (' || '$' || to_char(bal, 'FM999999990.00') || ' owed)' else '' end || '.', 'clear', 'Pay what you owe to book again.'));
    end if;
  end if
;
  -- documents (settings.holdDocs.mode: solo = solo flights and rentals only, all = every booking)
  dm := coalesce(S->'holdDocs'->>'mode', 'off');
  if dm in ('solo', 'all') and is_stu then
    miss := array(select d->>'name' from jsonb_array_elements(coalesce(st.notes->'docs'->'items', '[]'::jsonb)) d
                  where not coalesce((d->>'have')::boolean, false) and coalesce(d->>'name', '') !~* '\(if any\)');
    if array_length(miss, 1) > 0 then
      out := out || jsonb_build_array(jsonb_build_object('src', 'auto', 'type', 'documents', 'reason', 'missing ' || array_to_string(miss, ', '), 'applies', dm,
        'sentence', 'You''re on hold: the office still needs your ' || lower(array_to_string(miss, ', ')) || '.', 'clear', 'Bring it to the office to book again.'));
    end if;
  end if;
  if dm in ('solo', 'all') and is_rent then
    miss := public.renter_reqs_missing(pp.id);
    if array_length(miss, 1) > 0 then
      out := out || jsonb_build_array(jsonb_build_object('src', 'auto', 'type', 'documents', 'reason', 'waiting on ' || array_to_string(miss, ', '), 'applies', dm,
        'sentence', 'You''re on hold: the office still needs to approve your ' || lower(array_to_string(miss, ', ')) || '.', 'clear', 'Send it to the office to book again.'));
    end if;
  end if;
  return out;
end $$;
revoke all on function public.holds_of(uuid, uuid) from public, anon, authenticated;

-- ===================== Part 95: airplane hold requests go to the bell, not a pop-up =====================
create or replace function public.hold_requests_tell() returns trigger
language plpgsql security definer set search_path = public as $$
declare rt text; nm text; stn text; m record;
begin
  -- an airplane hold request (Part 95): to maintenance for maintenance holds, otherwise where the owner says
  if new.target = 'aircraft' then
    rt := coalesce((select settings->'holdWho'->>'reqTo' from schools where id = new.school_id), 'any');
    select display_name into nm from members where school_id = new.school_id and user_id = new.requested_by limit 1;
    select coalesce(data->>'tail', 'an airplane') into stn from aircraft where id = new.aircraft_id;
    for m in select user_id from members mm where mm.school_id = new.school_id and mm.active and mm.user_id <> coalesce(new.requested_by, '00000000-0000-0000-0000-000000000000'::uuid)
        and case when new.kind = 'maintenance' then (mm.role in ('maintenance', 'office', 'admin') or 'maintenance' = any(coalesce(mm.also, '{}')) or 'office' = any(coalesce(mm.also, '{}')))
                 when rt = 'owner' then mm.role = 'admin'
                 when rt = 'office' then (mm.role = 'office' or 'office' = any(coalesce(mm.also, '{}'))
                   or (mm.role = 'admin' and not exists (select 1 from members o where o.school_id = new.school_id and o.active and (o.role = 'office' or 'office' = any(coalesce(o.also, '{}'))))))
                 else (mm.role in ('admin', 'office') or 'office' = any(coalesce(mm.also, '{}'))) end loop
      perform public.notify(new.school_id, m.user_id, 'request', coalesce(nm, 'An instructor') || ' asks to hold ' || coalesce(stn, 'an airplane')
        || case new.kind when 'checkride' then ' for a checkride' when 'maintenance' then ' for maintenance' else '' end, left(coalesce(new.reason, ''), 300), jsonb_build_object('hold_request', new.id));
    end loop;
    return new;
  end if;
  rt := coalesce((select settings->'holdWho'->>'reqTo' from schools where id = new.school_id), 'any');
  select display_name into nm from members where school_id = new.school_id and user_id = new.requested_by limit 1;
  select name into stn from students where id = new.student_id;
  for m in select user_id from members where school_id = new.school_id and active and user_id <> coalesce(new.requested_by, '00000000-0000-0000-0000-000000000000'::uuid)
      and case rt when 'owner' then role = 'admin' when 'office' then (role = 'office' or 'office' = any(coalesce(also, '{}'))) when 'chief' then can_edit_syllabus when 'anychief' then (can_edit_syllabus or role in ('admin', 'office') or 'office' = any(coalesce(also, '{}')))
               else (role in ('admin', 'office') or 'office' = any(coalesce(also, '{}'))) end loop
    perform public.notify(new.school_id, m.user_id, 'request', coalesce(nm, 'An instructor') || ' asks to put ' || coalesce(stn, 'a student') || ' on hold', left(coalesce(new.reason, ''), 300), jsonb_build_object('hold_request', new.id));
  end loop;
  return new;
end $$;

-- ===================== Part 96: automatic invoices =====================
-- When a flight's Hobbs is dealt with and it isn't paid at the desk, a numbered invoice is made and sent: a bell notice to
-- the student or renter (and their sponsor, settings.invoices.sponsor), the invoice in their Finances, and an email queued
-- in invoice_outbox for when an email service is connected. Due in settings.invoices.due days (default 7).
-- settings.hobbsSelf = 'trust': a student's solo or a renter's own Hobbs counts right away, so it's charged and invoiced
-- the moment they finish. Otherwise the office checks it, and the invoice goes out when the office bills it.
create table if not exists public.invoices (
  id          uuid primary key default gen_random_uuid(),
  school_id   uuid not null references public.schools(id) on delete cascade,
  number      int not null,
  student_id  uuid not null references public.students(id) on delete cascade,
  booking_id  uuid references public.bookings(id) on delete set null,
  issued      date not null default current_date,
  due         date not null,
  total       numeric(10,2) not null,
  amount_due  numeric(10,2) not null,
  paid_desk   numeric(10,2) not null default 0,
  lines       jsonb not null default '[]'::jsonb check (jsonb_typeof(lines) = 'array'),
  bill_to     text not null default '',
  about       text not null default '',
  status      text not null default 'open' check (status in ('open', 'paid', 'void')),
  paid_at     timestamptz,
  created_by  uuid default auth.uid(),
  created_at  timestamptz not null default now(),
  unique (school_id, number)
);
create unique index if not exists invoices_one_per_booking on public.invoices (booking_id) where booking_id is not null and status <> 'void';
create index if not exists invoices_student on public.invoices (student_id, created_at);
alter table public.invoices enable row level security;
drop policy if exists inv_select on public.invoices;
create policy inv_select on public.invoices for select to authenticated using (public.is_office(school_id) or public.is_billing(school_id));
revoke insert, update, delete on public.invoices from anon, authenticated;
grant select on public.invoices to authenticated;

create table if not exists public.invoice_outbox (
  id         uuid primary key default gen_random_uuid(),
  school_id  uuid not null references public.schools(id) on delete cascade,
  invoice_id uuid not null references public.invoices(id) on delete cascade,
  to_user    uuid,
  to_email   text not null default '',
  created_at timestamptz not null default now(),
  sent_at    timestamptz
);
alter table public.invoice_outbox enable row level security;
revoke all on public.invoice_outbox from anon, authenticated;

-- who an account belongs to (the student's own login, a renter's login) and its sponsors
create or replace function public.account_users(p_student uuid) returns setof uuid
language sql stable security definer set search_path = public as $$
  select user_id from student_accounts where student_id = p_student
  union select ra.user_id from renter_accounts ra join people p on p.id = ra.person_id where p.student_id = p_student
$$;
revoke all on function public.account_users(uuid) from public, anon, authenticated;

-- open invoices are settled oldest first: what's still owed belongs to the newest ones
create or replace function public.refresh_invoices(p_student uuid) returns void
language plpgsql security definer set search_path = public as $$
declare bal numeric; rem numeric; i record;
begin
  bal := coalesce((select sum(amount) from charges where student_id = p_student and not coalesce(voided, false)), 0)
       - coalesce((select sum(amount) from payments where student_id = p_student and not coalesce(voided, false)), 0);
  rem := greatest(bal, 0);
  for i in select id, total, status from invoices where student_id = p_student and status in ('open', 'paid') order by created_at desc, number desc loop
    if rem >= i.total - 0.005 then update invoices set amount_due = total, status = 'open', paid_at = null where id = i.id and (status <> 'open' or amount_due <> total); rem := rem - i.total;
    elsif rem > 0.005 then update invoices set amount_due = round(rem, 2), status = 'open', paid_at = null where id = i.id; rem := 0;
    else update invoices set amount_due = 0, status = 'paid', paid_at = coalesce(paid_at, now()) where id = i.id and status <> 'paid'; end if;
  end loop;
end $$;
revoke all on function public.refresh_invoices(uuid) from public, anon, authenticated;

-- make (once) the invoice for a flight from its charges; p_send: tell the person now
create or replace function public.invoice_booking_int(p_booking uuid, p_send boolean) returns uuid
language plpgsql security definer set search_path = public as $$
declare b bookings; S jsonb; sid uuid; tot numeric; n int; iid uuid; d int; nm text; tail text; L jsonb; u uuid; inv invoices; sp record;
begin
  select * into b from bookings where id = p_booking; if not found then return null; end if;
  S := coalesce((select settings from schools where id = b.school_id), '{}'::jsonb);
  if coalesce(S->'invoices'->>'on', 'on') = 'off' then return null; end if;
  select id into iid from invoices where booking_id = p_booking and status <> 'void'; if iid is not null then perform public.refresh_invoices((select student_id from invoices where id = iid)); return iid; end if;
  select student_id, sum(amount) into sid, tot from charges where booking_id = p_booking and not coalesce(voided, false) group by student_id order by sum(amount) desc limit 1;
  if sid is null or coalesce(tot, 0) <= 0.005 then return null; end if;
  select coalesce(jsonb_agg(jsonb_build_object('d', description, 'q', qty, 'r', rate, 'a', amount) order by created_at), '[]'::jsonb) into L from charges where booking_id = p_booking and student_id = sid and not coalesce(voided, false);
  perform pg_advisory_xact_lock(hashtext('inv:' || b.school_id::text));
  n := coalesce((select max(number) from invoices where school_id = b.school_id), coalesce(nullif(S->'invoices'->>'start', '')::int, 1000)) + 1;
  d := least(greatest(coalesce(nullif(S->'invoices'->>'due', '')::int, 7), 0), 90);
  nm := coalesce((select name from people where student_id = sid limit 1), (select name from students where id = sid), '');
  tail := (select coalesce(data->>'tail', '') from aircraft where id = b.aircraft_id);
  insert into invoices (school_id, number, student_id, booking_id, issued, due, total, amount_due, lines, bill_to, about)
    values (b.school_id, n, sid, p_booking, current_date, current_date + d, round(tot, 2), round(tot, 2), L, left(nm, 120),
      left('Flight on ' || to_char((b.starts at time zone coalesce(S->>'tz', 'UTC'))::date, 'Mon DD, YYYY') || coalesce(' in ' || nullif(tail, ''), ''), 160)) returning * into inv;
  perform public.refresh_invoices(sid);
  select * into inv from invoices where id = inv.id;
  if p_send and inv.status = 'open' then
    for u in select * from public.account_users(sid) loop
      -- straight in (not through notify), so it arrives even when they closed the flight themselves
      insert into notifications (school_id, user_id, kind, title, body, ref) values (b.school_id, u, 'money', 'Invoice ' || inv.number || ': $' || to_char(inv.amount_due, 'FM999999990.00') || ' due ' || to_char(inv.due, 'Mon DD'), inv.about, jsonb_build_object('invoice', inv.id, 'student', sid));
      insert into invoice_outbox (school_id, invoice_id, to_user) values (b.school_id, inv.id, u);
    end loop;
    if coalesce(S->'invoices'->>'sponsor', 'on') <> 'off' then
      for sp in select s.user_id, s.email from sponsor_links l join sponsors s on s.id = l.sponsor_id where l.student_id = sid and coalesce((l.show->>'bills')::boolean, true) loop
        if sp.user_id is not null then perform public.notify(b.school_id, sp.user_id, 'money', 'Invoice ' || inv.number || ' for ' || coalesce(nullif(nm, ''), 'your student') || ': $' || to_char(inv.amount_due, 'FM999999990.00'), inv.about, jsonb_build_object('invoice', inv.id, 'student', sid)); end if;
        insert into invoice_outbox (school_id, invoice_id, to_user, to_email) values (b.school_id, inv.id, sp.user_id, coalesce(sp.email, ''));
      end loop;
    end if;
  end if;
  return inv.id;
end $$;
revoke all on function public.invoice_booking_int(uuid, boolean) from public, anon, authenticated;

-- the office, after billing a flight (and recording anything paid at the desk)
create or replace function public.invoice_booking(p_booking uuid) returns jsonb
language plpgsql security definer set search_path = public as $$
declare sc uuid; iid uuid; inv invoices;
begin
  select school_id into sc from bookings where id = p_booking;
  if sc is null or not public.is_billing(sc) then raise exception 'Not allowed'; end if;
  iid := public.invoice_booking_int(p_booking, true);
  if iid is null then return null; end if;
  select * into inv from invoices where id = iid;
  return jsonb_build_object('id', inv.id, 'number', inv.number, 'status', inv.status, 'amount_due', inv.amount_due);
end $$;
revoke all on function public.invoice_booking(uuid) from public, anon;
grant execute on function public.invoice_booking(uuid) to authenticated;

-- Hobbs dealt with without the office: (1) the school trusts its instructors' Hobbs (hobbsCheck 'trust'), or
-- (2) it trusts students' and renters' own Hobbs (hobbsSelf 'trust'): charge, mark billed and invoice right away
create or replace function public.bookings_invoice_auto() returns trigger
language plpgsql security definer set search_path = public as $$
declare S jsonb; staff boolean;
begin
  if new.status <> 'done' then return new; end if;
  S := coalesce((select settings from schools where id = new.school_id), '{}'::jsonb);
  staff := public.is_billing(new.school_id);
  if new.hobbs_checked_at is null and (old.status is distinct from 'done') and coalesce(S->>'hobbsSelf', 'check') = 'trust'
     and new.kind in ('solo', 'rental') and not staff and new.completed_by = auth.uid() then
    perform set_config('ckr.hobbs', 'on', true); perform set_config('ckr.bill', 'on', true);
    update bookings set hobbs_checked_at = now(), hobbs_checked_by = auth.uid(), billed_at = now(), billed_by = auth.uid() where id = new.id;
    perform set_config('ckr.hobbs', '', true); perform set_config('ckr.bill', '', true);
    perform public.charge_booking(new.id);
    perform public.invoice_booking_int(new.id, true);
  elsif new.hobbs_checked_at is not null and old.hobbs_checked_at is null and not staff then
    perform public.invoice_booking_int(new.id, true);
  end if;
  return new;
end $$;
drop trigger if exists bookings_invoice_auto on public.bookings;
create trigger bookings_invoice_auto after update of status, hobbs_checked_at on public.bookings for each row execute function public.bookings_invoice_auto();

-- payments and voids keep invoices' paid status right
create or replace function public.invoices_follow_money() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if exists (select 1 from invoices where student_id = coalesce(new.student_id, old.student_id)) then perform public.refresh_invoices(coalesce(new.student_id, old.student_id)); end if;
  return coalesce(new, old);
end $$;
drop trigger if exists payments_invoices on public.payments;
create trigger payments_invoices after insert or update of voided, amount on public.payments for each row execute function public.invoices_follow_money();
drop trigger if exists charges_invoices on public.charges;
create trigger charges_invoices after insert or update of voided, amount on public.charges for each row execute function public.invoices_follow_money();

-- the office can void an invoice (the charges stay; void or credit them separately)
create or replace function public.void_invoice(p_id uuid) returns void
language plpgsql security definer set search_path = public as $$
declare inv invoices;
begin
  select * into inv from invoices where id = p_id;
  if not found or not public.is_billing(inv.school_id) then raise exception 'Not allowed'; end if;
  update invoices set status = 'void' where id = p_id;
end $$;
revoke all on function public.void_invoice(uuid) from public, anon;
grant execute on function public.void_invoice(uuid) to authenticated;

-- a student's, renter's or sponsor's own invoices (and the office's, for one account)
create or replace function public.my_invoices(p_student uuid default null) returns jsonb
language plpgsql stable security definer set search_path = public as $$
declare ids uuid[];
begin
  if p_student is not null and exists (select 1 from students s where s.id = p_student and (public.is_office(s.school_id) or public.is_billing(s.school_id))) then ids := array[p_student];
  else
    ids := array(select student_id from student_accounts where user_id = auth.uid()
      union select p.student_id from renter_accounts ra join people p on p.id = ra.person_id where ra.user_id = auth.uid() and p.student_id is not null
      union select l.student_id from sponsor_links l join sponsors s on s.id = l.sponsor_id where s.user_id = auth.uid() and coalesce((l.show->>'bills')::boolean, true));
    if p_student is not null then ids := array(select x from unnest(ids) x where x = p_student); end if;
  end if;
  return coalesce((select jsonb_agg(jsonb_build_object('id', i.id, 'number', i.number, 'student_id', i.student_id, 'issued', i.issued, 'due', i.due, 'total', i.total,
      'amount_due', i.amount_due, 'status', i.status, 'lines', i.lines, 'bill_to', i.bill_to, 'about', i.about, 'paid_at', i.paid_at,
      'school', (select name from schools where id = i.school_id)) order by i.created_at desc)
    from invoices i where i.student_id = any(ids) and i.status <> 'void'), '[]'::jsonb);
end $$;
revoke all on function public.my_invoices(uuid) from public, anon;
grant execute on function public.my_invoices(uuid) to authenticated;

-- ===================== Part 97: hold requests to the owner only; chief instructors by base =====================
-- Owner only: when settings.holdWho.reqTo = 'owner', the office can no longer answer airplane or student hold requests.
-- Bases: when hold requests go to the chief instructor, each chief gets the ones for students training at their base.
create or replace function public.decide_hold_request(p_id uuid, p_ok boolean, p_note text) returns public.hold_requests
language plpgsql security definer set search_path = public as $$
declare r hold_requests; hid uuid; n jsonb;
begin
  select * into r from hold_requests where id = p_id for update;
  if not found or not (public.is_office(r.school_id) or (public.is_maint(r.school_id) and r.kind = 'maintenance') or (r.target = 'student' and public.can_hold(r.school_id))) then raise exception 'Not allowed'; end if;
  if r.status <> 'pending' then raise exception 'Someone already answered that request.'; end if;
  -- when the owner keeps hold requests to themselves, only an owner answers (maintenance holds still go to maintenance)
  if r.kind <> 'maintenance' and coalesce((select settings->'holdWho'->>'reqTo' from schools where id = r.school_id), 'any') = 'owner' and not public.is_admin(r.school_id) then
    raise exception 'Only the owner answers hold requests at this school.'; end if;
  if p_ok and r.target = 'aircraft' then
    insert into aircraft_holds (school_id, aircraft_id, kind, reason, student_id, starts, ends, placed_by, request_id)
    values (r.school_id, r.aircraft_id, case when r.kind = 'financial' then 'other' else r.kind end, r.reason, r.student_id, greatest(r.starts, current_date), r.ends, auth.uid(), r.id) returning id into hid;
  elsif p_ok and r.target = 'student' then
    select coalesce(notes, '{}'::jsonb) into n from students where id = r.student_id;
    if coalesce((n->'hold'->>'on')::boolean, false) then
      n := jsonb_set(n, '{holds}', coalesce(n->'holds', '[]'::jsonb) || jsonb_build_array((n->'hold') || jsonb_build_object('on', false, 'to', current_date)));
    end if;
    n := jsonb_set(n, '{hold}', jsonb_strip_nulls(jsonb_build_object('on', true, 'id', gen_random_uuid(), 'type', case r.kind when 'financial' then 'billing' else 'manual' end,
      'reason', case r.kind when 'financial' then 'Financial' else 'Other' end, 'note', r.reason, 'from', greatest(r.starts, current_date), 'back', r.ends, 'by', auth.uid(),
      'at', (extract(epoch from now()) * 1000)::bigint)));
    update students set notes = n where id = r.student_id;
    insert into audit_log (school_id, action, target, detail) values (r.school_id, 'hold.start', r.student_id, jsonb_build_object('request', r.id, 'reason', r.reason));
  end if;
  update hold_requests set status = case when p_ok then 'approved' else 'declined' end, decided_by = auth.uid(), decided_at = now(),
    note = left(btrim(regexp_replace(coalesce(p_note, ''), '[[:cntrl:]<>]', '', 'g')), 300), seen = false where id = p_id returning * into r;
  return r;
end $$;
create or replace function public.hold_requests_tell() returns trigger
language plpgsql security definer set search_path = public as $$
declare rt text; nm text; stn text; m record; sb uuid;
begin
  -- an airplane hold request (Part 95): to maintenance for maintenance holds, otherwise where the owner says
  if new.target = 'aircraft' then
    rt := coalesce((select settings->'holdWho'->>'reqTo' from schools where id = new.school_id), 'any');
    select display_name into nm from members where school_id = new.school_id and user_id = new.requested_by limit 1;
    select coalesce(data->>'tail', 'an airplane') into stn from aircraft where id = new.aircraft_id;
    for m in select user_id from members mm where mm.school_id = new.school_id and mm.active and mm.user_id <> coalesce(new.requested_by, '00000000-0000-0000-0000-000000000000'::uuid)
        and case when new.kind = 'maintenance' then (mm.role in ('maintenance', 'office', 'admin') or 'maintenance' = any(coalesce(mm.also, '{}')) or 'office' = any(coalesce(mm.also, '{}')))
                 when rt = 'owner' then mm.role = 'admin'
                 when rt = 'office' then (mm.role = 'office' or 'office' = any(coalesce(mm.also, '{}'))
                   or (mm.role = 'admin' and not exists (select 1 from members o where o.school_id = new.school_id and o.active and (o.role = 'office' or 'office' = any(coalesce(o.also, '{}'))))))
                 else (mm.role in ('admin', 'office') or 'office' = any(coalesce(mm.also, '{}'))) end loop
      perform public.notify(new.school_id, m.user_id, 'request', coalesce(nm, 'An instructor') || ' asks to hold ' || coalesce(stn, 'an airplane')
        || case new.kind when 'checkride' then ' for a checkride' when 'maintenance' then ' for maintenance' else '' end, left(coalesce(new.reason, ''), 300), jsonb_build_object('hold_request', new.id));
    end loop;
    return new;
  end if;
  rt := coalesce((select settings->'holdWho'->>'reqTo' from schools where id = new.school_id), 'any');
  select display_name into nm from members where school_id = new.school_id and user_id = new.requested_by limit 1;
  select name into stn from students where id = new.student_id;
  -- with bases, a chief instructor gets the requests for students who train at their base (the student's instructor's base)
  select mm.base_id into sb from students st join members mm on mm.school_id = st.school_id and mm.user_id = st.created_by where st.id = new.student_id;
  for m in select user_id from members where school_id = new.school_id and active and user_id <> coalesce(new.requested_by, '00000000-0000-0000-0000-000000000000'::uuid)
      and case rt when 'owner' then role = 'admin' when 'office' then (role = 'office' or 'office' = any(coalesce(also, '{}'))) when 'chief' then (can_edit_syllabus and (sb is null or base_id is null or base_id = sb)) when 'anychief' then (can_edit_syllabus or role in ('admin', 'office') or 'office' = any(coalesce(also, '{}')))
               else (role in ('admin', 'office') or 'office' = any(coalesce(also, '{}'))) end loop
    perform public.notify(new.school_id, m.user_id, 'request', coalesce(nm, 'An instructor') || ' asks to put ' || coalesce(stn, 'a student') || ' on hold', left(coalesce(new.reason, ''), 300), jsonb_build_object('hold_request', new.id));
  end loop;
  return new;
end $$;

-- Part 97 (continued): a billing hold can show the student or renter the owner's own polite words (settings.holdShow.billMsg).
-- Staff still see the plain reason through holds_for.
create or replace function public.my_holds() returns jsonb
language plpgsql stable security definer set search_path = public as $$
declare sid uuid := public.my_student(); pid uuid := public.my_person(); sc uuid; msg text; L jsonb;
begin
  if sid is not null then select school_id into sc from students where id = sid; L := public.holds_of(sid, null);
  elsif pid is not null then select school_id into sc from people where id = pid; L := public.holds_of(null, pid);
  else return '[]'::jsonb; end if;
  msg := nullif(btrim(coalesce((select settings->'holdShow'->>'billMsg' from schools where id = sc), '')), '');
  return coalesce((select jsonb_agg(case when msg is not null and h->>'type' = 'billing' then (h - 'by') || jsonb_build_object('sentence', left(msg, 300), 'clear', '') else h - 'by' end)
    from jsonb_array_elements(coalesce(L, '[]'::jsonb)) h), '[]'::jsonb);
end $$;
revoke all on function public.my_holds() from public, anon;
grant execute on function public.my_holds() to authenticated;

-- ===================== Part 98: invite-only sign-up; students billed elsewhere =====================
-- Invite only: while platform_settings 'invite_only' is true, only the emails listed under 'founders' can start a new
-- school. Everyone else gets in only through an invite link or join code (students, instructors, staff).
create table if not exists public.platform_settings (
  k text primary key,
  v jsonb not null
);
alter table public.platform_settings enable row level security;
-- no policies: only these functions (and you, in the Supabase dashboard) read or change it
insert into public.platform_settings (k, v) values ('invite_only', 'true'::jsonb) on conflict (k) do nothing;
insert into public.platform_settings (k, v) values ('founders', '["max.m.thorpe@gmail.com"]'::jsonb) on conflict (k) do nothing;

create or replace function public.can_start_school() returns boolean
language sql stable security definer set search_path = public as $$
  select auth.uid() is not null and (
    not coalesce((select (v #>> '{}')::boolean from platform_settings where k = 'invite_only'), false)
    or exists (select 1 from jsonb_array_elements_text(coalesce((select v from platform_settings where k = 'founders'), '[]'::jsonb)) f
               where lower(btrim(f)) = lower((select email from auth.users where id = auth.uid()))));
$$;
revoke all on function public.can_start_school() from public, anon;
grant execute on function public.can_start_school() to authenticated;

create or replace function public.create_school(p_name text, p_display text) returns public.schools
language plpgsql security definer set search_path = public as $$
declare s schools;
begin
  if auth.uid() is null then raise exception 'Sign in first'; end if;
  if exists (select 1 from student_accounts where user_id = auth.uid()) then raise exception 'This is a student account. Instructors need their own account.'; end if;
  if not public.can_start_school() then raise exception 'Clearing Turn is invite-only for now. Open the invite link you were sent, or ask for one.'; end if;
  insert into schools (name, created_by) values (trim(p_name), auth.uid()) returning * into s;
  insert into members (school_id, user_id, role, display_name, also) values (s.id, auth.uid(), 'admin', coalesce(trim(p_display), ''), array['instructor']);
  return s;
end $$;
revoke all on function public.create_school(text, text) from public, anon;
grant execute on function public.create_school(text, text) to authenticated;

-- Billed elsewhere: a student marked billElse (for example billed by the school's own system) gets no charges from this app.
create or replace function public.charge_booking_billed_elsewhere() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if new.booking_id is not null and new.student_id is not null
     and coalesce((select (notes->>'billElse')::boolean from students where id = new.student_id), false)
     and coalesce((select b.student_id from bookings b where b.id = new.booking_id) = new.student_id, false) then
    return null;  -- skip it quietly: this student pays somewhere else
  end if;
  return new;
end $$;
drop trigger if exists charges_billed_elsewhere on public.charges;
create trigger charges_billed_elsewhere before insert on public.charges for each row execute function public.charge_booking_billed_elsewhere();

-- ===== Part 99: holds for independent instructors =====
-- A student of an independent instructor (school kind cfi or group) gets no billing holds unless the
-- instructor bills in the app, and none at all when they're billed somewhere else. Document holds name the instructor.
create or replace function public.holds_of(p_student uuid, p_person uuid) returns jsonb
language plpgsql stable security definer set search_path = public as $$
declare pp people; st students; S jsonb; out jsonb := '[]'::jsonb; nh jsonb; ty text; why text; is_rent boolean; is_stu boolean; showamt boolean;
  small boolean; nobill boolean; lim int; hf text; n int; bal numeric; oldest date; left_ numeric; r record; miss text[]; od int; dm text; amt text;
begin
  if p_person is not null then select * into pp from people where id = p_person;
  elsif p_student is not null then select * into pp from people where student_id = p_student limit 1; end if;
  select * into st from students where id = coalesce(p_student, pp.student_id);
  S := coalesce((select settings from schools where id = coalesce(st.school_id, pp.school_id)), '{}'::jsonb);
  is_rent := pp.id is not null and exists (select 1 from renter_accounts ra where ra.person_id = pp.id);
  is_stu := st.id is not null and not coalesce(st.archived, false);
  -- independent instructors (kind cfi or group): no billing holds unless they bill in the app; never for a student billed elsewhere
  small := coalesce(S->>'kind', '') in ('cfi', 'group');
  nobill := (small and not coalesce((S->'features'->>'billing')::boolean, false)) or coalesce((st.notes->>'billElse')::boolean, false);
  -- a hold staff set on a student
  nh := st.notes->'hold';
  if nh is not null and coalesce((nh->>'on')::boolean, false) and (coalesce(nh->>'until', '') !~ '^\d{4}-\d{2}-\d{2}$' or (nh->>'until')::date >= current_date) then
    why := coalesce(nullif(nh->>'reason', ''), 'On hold') || case when coalesce(nh->>'note', '') <> '' then ' (' || (nh->>'note') || ')' else '' end;
    ty := coalesce(nullif(nh->>'type', ''), case when nh->>'reason' ~* 'financial' then 'billing' when nh->>'reason' ~* 'medical certificate|paperwork' then 'documents'
      when nh->>'reason' ~* 'illness|travel|work or school|personal|break|weather' then 'training' else 'manual' end);
    out := out || jsonb_build_array(jsonb_build_object('src', 'student', 'type', ty, 'reason', why, 'since', nh->>'from',
      'until', coalesce(nullif(nh->>'until', ''), nullif(nh->>'back', '')), 'by', nh->>'by',
      'by_name', (select display_name from members where school_id = st.school_id and user_id::text = nh->>'by' limit 1), 'applies', 'all',
      'sentence', 'You''re on hold: ' || why || '.', 'clear', case when ty = 'billing' then 'Pay what you owe or talk to the office to book again.' else 'Ask the office or your instructor when you''re ready to fly again.' end));
  end if;
  -- holds staff set on a person (renters and anyone without a student record)
  if pp.id is not null then
    for r in select * from person_holds h where h.person_id = pp.id and h.lifted_at is null and (h.until is null or h.until >= current_date) order by h.set_at loop
      out := out || jsonb_build_array(jsonb_build_object('id', r.id, 'src', 'person', 'type', r.type, 'reason', r.reason, 'since', r.set_at::date, 'until', r.until,
        'by', r.set_by, 'by_name', (select display_name from members where school_id = r.school_id and user_id = r.set_by limit 1), 'applies', 'all',
        'sentence', 'You''re on hold: ' || r.reason || '.', 'clear', 'Ask the office to lift it.'));
    end loop;
  end if;
  -- billing: unpaid flights (settings.holdAfter, holdFor) or a balance older than settings.holdOld.days
  lim := coalesce(nullif(S->>'holdAfter', '')::int, 0); hf := coalesce(S->>'holdFor', ''); od := coalesce(nullif(S->'holdOld'->>'days', '')::int, 0);
  if st.id is not null and not nobill and ((hf = 'students' and is_stu) or (hf = 'renters' and is_rent) or (hf not in ('students', 'renters') and (is_stu or is_rent))) and (lim > 0 or od > 0) then
    bal := greatest(0, coalesce((select sum(amount) from charges where student_id = st.id and not voided), 0) - coalesce((select sum(amount) from payments where student_id = st.id and not voided), 0));
    amt := '$' || to_char(bal, 'FM999999990.00'); showamt := coalesce(S->'holdShow'->>'amt', 'on') <> 'off';
    n := case when lim > 0 then public.unpaid_flights(st.id) else 0 end;
    if lim > 0 and n >= lim then
      out := out || jsonb_build_array(jsonb_build_object('src', 'auto', 'type', 'billing', 'reason', n || ' unpaid flight' || case when n = 1 then '' else 's' end, 'amount', round(bal, 2), 'n', n, 'applies', 'all',
        'sentence', 'You''re on hold: ' || n || ' unpaid flight' || case when n = 1 then '' else 's' end || case when showamt then ' (' || amt || ')' else '' end || '.', 'clear', 'Pay it to book again.'));
    elsif od > 0 and bal > 0.005 then
      left_ := bal; oldest := null;
      for r in select c.day, c.amount from charges c where c.student_id = st.id and not c.voided order by c.day desc loop
        exit when left_ <= 0.005; oldest := r.day; left_ := left_ - r.amount;
      end loop;
      if oldest is not null and current_date - oldest > od then
        out := out || jsonb_build_array(jsonb_build_object('src', 'auto', 'type', 'billing', 'reason', 'a balance older than ' || od || ' days', 'amount', round(bal, 2), 'applies', 'all',
          'sentence', 'You''re on hold: ' || case when showamt then amt else 'a balance' end || ' has been owed for more than ' || od || ' days.', 'clear', 'Pay it to book again.'));
      end if;
    end if;
  end if;
  -- a declined payment (Part 94): on hold until they pay again, unless the owner turned it off (settings.declined.hold)
  if st.id is not null and not nobill and coalesce(S->'declined'->>'hold', 'on') <> 'off' and exists (select 1 from payments p where p.student_id = st.id and p.declined_at is not null
      and not exists (select 1 from payments q where q.student_id = st.id and not q.voided and q.created_at > p.declined_at)) then
    bal := greatest(0, coalesce((select sum(amount) from charges where student_id = st.id and not voided), 0) - coalesce((select sum(amount) from payments where student_id = st.id and not voided), 0));
    if bal > 0.005 then
      showamt := coalesce(S->'holdShow'->>'amt', 'on') <> 'off';
      out := out || jsonb_build_array(jsonb_build_object('src', 'auto', 'type', 'billing', 'reason', 'a payment that didn''t go through', 'amount', round(bal, 2), 'applies', 'all',
        'sentence', 'You''re on hold: a payment didn''t go through' || case when showamt then ' (' || '$' || to_char(bal, 'FM999999990.00') || ' owed)' else '' end || '.', 'clear', 'Pay what you owe to book again.'));
    end if;
  end if
;
  -- documents (settings.holdDocs.mode: solo = solo flights and rentals only, all = every booking)
  dm := coalesce(S->'holdDocs'->>'mode', 'off');
  if dm in ('solo', 'all') and is_stu then
    miss := array(select d->>'name' from jsonb_array_elements(coalesce(st.notes->'docs'->'items', '[]'::jsonb)) d
                  where not coalesce((d->>'have')::boolean, false) and coalesce(d->>'name', '') !~* '\(if any\)');
    if array_length(miss, 1) > 0 then
      out := out || jsonb_build_array(jsonb_build_object('src', 'auto', 'type', 'documents', 'reason', 'missing ' || array_to_string(miss, ', '), 'applies', dm,
        'sentence', 'You''re on hold: ' || case when small then 'your instructor' else 'the office' end || ' still needs your ' || lower(array_to_string(miss, ', ')) || '.', 'clear', case when small then 'Send it in the app (Me, then Documents) to book again.' else 'Bring it to the office to book again.' end));
    end if;
  end if;
  if dm in ('solo', 'all') and is_rent then
    miss := public.renter_reqs_missing(pp.id);
    if array_length(miss, 1) > 0 then
      out := out || jsonb_build_array(jsonb_build_object('src', 'auto', 'type', 'documents', 'reason', 'waiting on ' || array_to_string(miss, ', '), 'applies', dm,
        'sentence', 'You''re on hold: the office still needs to approve your ' || lower(array_to_string(miss, ', ')) || '.', 'clear', 'Send it to the office to book again.'));
    end if;
  end if;
  return out;
end $$;
revoke all on function public.holds_of(uuid, uuid) from public, anon, authenticated;
-- =====================================================================================
-- Part 100: billing makes an invoice; a payment makes a receipt.
--  * Billing a flight or a stand-alone charge (Bill Someone) makes a numbered invoice. If it's already paid
--    (at the desk), the invoice is made and marked paid at once.
--  * Receipts are only for payments. The old "bill receipt" RPC now makes the invoice instead, so screens that
--    still call it keep working. Bill receipts made before this stay in the database, marked as older copies.
-- =====================================================================================
alter table public.invoices add column if not exists charge_id uuid references public.charges(id) on delete set null;
create unique index if not exists invoices_one_per_charge on public.invoices (charge_id) where charge_id is not null and status <> 'void';
alter table public.receipts add column if not exists legacy boolean not null default false;
update public.receipts set legacy = true where kind = 'bill' and not legacy;

-- one invoice for a charge that isn't part of a flight (a fee, supplies, a headset)
create or replace function public.invoice_charge_int(p_charge uuid, p_send boolean) returns uuid
language plpgsql security definer set search_path = public as $$
declare c charges; S jsonb; n int; d int; nm text; iid uuid; inv invoices; u uuid; sp record;
begin
  select * into c from charges where id = p_charge; if not found or c.voided or c.booking_id is not null then return null; end if;
  if c.amount <= 0.005 then return null; end if;
  S := coalesce((select settings from schools where id = c.school_id), '{}'::jsonb);
  if coalesce(S->'invoices'->>'on', 'on') = 'off' then return null; end if;
  select id into iid from invoices where charge_id = p_charge and status <> 'void';
  if iid is not null then perform public.refresh_invoices(c.student_id); return iid; end if;
  perform pg_advisory_xact_lock(hashtext('inv:' || c.school_id::text));
  n := coalesce((select max(number) from invoices where school_id = c.school_id), coalesce(nullif(S->'invoices'->>'start', '')::int, 1000)) + 1;
  d := least(greatest(coalesce(nullif(S->'invoices'->>'due', '')::int, 7), 0), 90);
  nm := coalesce((select name from people where student_id = c.student_id limit 1), (select name from students where id = c.student_id), '');
  insert into invoices (school_id, number, student_id, charge_id, issued, due, total, amount_due, lines, bill_to, about)
    values (c.school_id, n, c.student_id, c.id, c.day, c.day + d, round(c.amount, 2), round(c.amount, 2),
      jsonb_build_array(jsonb_build_object('d', c.description, 'q', c.qty, 'r', c.rate, 'a', c.amount)), left(nm, 120), left(c.description, 160))
    returning * into inv;
  perform public.refresh_invoices(c.student_id);
  select * into inv from invoices where id = inv.id;
  if p_send and inv.status = 'open' then
    for u in select * from public.account_users(c.student_id) loop
      insert into notifications (school_id, user_id, kind, title, body, ref) values (c.school_id, u, 'money', 'Invoice ' || inv.number || ': $' || to_char(inv.amount_due, 'FM999999990.00') || ' due ' || to_char(inv.due, 'Mon DD'), inv.about, jsonb_build_object('invoice', inv.id, 'student', c.student_id));
      insert into invoice_outbox (school_id, invoice_id, to_user) values (c.school_id, inv.id, u);
    end loop;
    if coalesce(S->'invoices'->>'sponsor', 'on') <> 'off' then
      for sp in select s.user_id, s.email from sponsor_links l join sponsors s on s.id = l.sponsor_id where l.student_id = c.student_id and coalesce((l.show->>'bills')::boolean, true) loop
        if sp.user_id is not null then perform public.notify(c.school_id, sp.user_id, 'money', 'Invoice ' || inv.number || ' for ' || coalesce(nullif(nm, ''), 'your student') || ': $' || to_char(inv.amount_due, 'FM999999990.00'), inv.about, jsonb_build_object('invoice', inv.id, 'student', c.student_id)); end if;
        insert into invoice_outbox (school_id, invoice_id, to_user, to_email) values (c.school_id, inv.id, sp.user_id, coalesce(sp.email, ''));
      end loop;
    end if;
  end if;
  return inv.id;
end $$;
revoke all on function public.invoice_charge_int(uuid, boolean) from public, anon, authenticated;

-- the old "bill receipt" call: now makes (or returns) the invoice. Returns the invoice id.
create or replace function public.issue_bill_receipt(p_booking uuid, p_charge uuid) returns uuid
language plpgsql security definer set search_path = public as $$
declare sc uuid;
begin
  if p_booking is not null then
    select school_id into sc from bookings where id = p_booking; if sc is null then raise exception 'No such flight'; end if;
    if not public.is_billing(sc) then raise exception 'Not allowed'; end if;
    return public.invoice_booking_int(p_booking, true);
  end if;
  select school_id into sc from charges where id = p_charge; if sc is null then raise exception 'No such charge'; end if;
  if not public.is_billing(sc) then raise exception 'Not allowed'; end if;
  return public.invoice_charge_int(p_charge, true);
end $$;
revoke all on function public.issue_bill_receipt(uuid, uuid) from public, anon;
grant execute on function public.issue_bill_receipt(uuid, uuid) to authenticated;

-- the same for the office's stand-alone charge, by name
create or replace function public.invoice_charge(p_charge uuid) returns jsonb
language plpgsql security definer set search_path = public as $$
declare sc uuid; iid uuid; inv invoices;
begin
  select school_id into sc from charges where id = p_charge;
  if sc is null or not public.is_billing(sc) then raise exception 'Not allowed'; end if;
  iid := public.invoice_charge_int(p_charge, true);
  if iid is null then return null; end if;
  select * into inv from invoices where id = iid;
  return jsonb_build_object('id', inv.id, 'number', inv.number, 'status', inv.status, 'amount_due', inv.amount_due);
end $$;
revoke all on function public.invoice_charge(uuid) from public, anon;
grant execute on function public.invoice_charge(uuid) to authenticated;

-- a voided charge voids its invoice
create or replace function public.invoices_follow_charge_void() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if new.voided and not old.voided then update invoices set status = 'void' where charge_id = new.id and status <> 'void'; perform public.refresh_invoices(new.student_id); end if;
  return new;
end $$;
drop trigger if exists invoices_follow_charge_void on public.charges;
create trigger invoices_follow_charge_void after update of voided on public.charges for each row execute function public.invoices_follow_charge_void();
-- =====================================================================================
-- Part 101: Part 141 records and the Chief Pilot.
--  * One Chief Pilot per school (members.can_edit_syllabus). Only the owner names them (set_chief_pilot).
--  * Assistant chief and check instructors are roles on members.also ('assistant_chief', 'check_instructor').
--  * course_records: course briefings, instructor proficiency checks, stage checks, end-of-course tests,
--    enrollments, graduation certificates, certified training records and checkride recommendations.
--    Drafts can change; once signed a record is frozen. Records are never deleted; a student being removed
--    keeps their records (141.101: kept at least a year after they graduate, leave or transfer).
--  * The training settings group (part, reqs141, p141, duty, ...) is the Chief Pilot's by default.
--    settings.p141 = { cert, courses: [{ id, name, version, status, flight, ground, stages }], checkMonths,
--                      asstCertify, checkersProf, briefItems: [..], safety: { text, url } }
--    settings.duty  = { chief, asst, phone, show, days: { Sat: user, Sun: user } }
-- =====================================================================================
alter table public.members drop constraint if exists members_also_check;
alter table public.members add constraint members_also_check check (also <@ array['instructor', 'office', 'maintenance', 'assistant_chief', 'check_instructor']::text[]);

create or replace function public.is_chief(p_school uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from members where school_id = p_school and user_id = auth.uid() and active and can_edit_syllabus);
$$;
create or replace function public.is_asst_chief(p_school uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from members where school_id = p_school and user_id = auth.uid() and active and 'assistant_chief' = any(also));
$$;
create or replace function public.is_checker(p_school uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from members where school_id = p_school and user_id = auth.uid() and active
    and (can_edit_syllabus or also && array['assistant_chief', 'check_instructor']));
$$;
revoke all on function public.is_chief(uuid), public.is_asst_chief(uuid), public.is_checker(uuid) from public, anon;
grant execute on function public.is_chief(uuid), public.is_asst_chief(uuid), public.is_checker(uuid) to authenticated;

-- the owner names the one Chief Pilot (or nobody)
create or replace function public.set_chief_pilot(p_school uuid, p_user uuid) returns void
language plpgsql security definer set search_path = public as $$
begin
  if not public.is_admin(p_school) then raise exception 'Only the owner names the Chief Pilot.'; end if;
  if p_user is not null and not exists (select 1 from members where school_id = p_school and user_id = p_user and active
      and (role in ('admin', 'instructor') or 'instructor' = any(also))) then raise exception 'The Chief Pilot has to be an instructor here.'; end if;
  update members set can_edit_syllabus = (user_id = p_user) where school_id = p_school and (can_edit_syllabus or user_id = p_user);
  insert into audit_log (school_id, action, target, detail) values (p_school, 'role.chief', p_user, jsonb_build_object('by', auth.uid()));
end $$;
revoke all on function public.set_chief_pilot(uuid, uuid) from public, anon;
grant execute on function public.set_chief_pilot(uuid, uuid) to authenticated;

-- the owner or the Chief Pilot names assistant chiefs and check instructors
-- the Chief Pilot may change only the assistant and check-instructor roles (set_check_roles sets ckr.checkroles)
create or replace function public.members_guard() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if tg_op = 'UPDATE' then
    if new.school_id <> old.school_id or new.user_id <> old.user_id then raise exception 'Not allowed'; end if;
    -- (auth.uid() is null only when the database owner runs schema.sql in the SQL editor: app users always have one)
    if (new.role <> old.role or new.can_edit_syllabus <> old.can_edit_syllabus or new.also is distinct from old.also or new.active <> old.active) and auth.uid() is not null and not public.is_admin(old.school_id)
       and not (coalesce(current_setting('ckr.checkroles', true), '') = 'on' and new.role = old.role and new.can_edit_syllabus = old.can_edit_syllabus and new.active = old.active) then
      raise exception 'Only an admin can change roles, access or syllabus permissions';
    end if;
    if new.user_id = auth.uid() and new.active = false and old.active then raise exception 'You can''t remove yourself. Use Leave school instead.'; end if;
    if new.display_name is distinct from old.display_name then
      new.display_name := btrim(regexp_replace(regexp_replace(coalesce(new.display_name, ''), '[[:cntrl:]<>]', '', 'g'), '\s+', ' ', 'g'));
      if char_length(new.display_name) < 2 then raise exception 'A name needs at least 2 characters'; end if;
      if new.user_id <> auth.uid() and not public.is_admin(old.school_id) then raise exception 'Only an admin can rename another instructor'; end if;
    end if;
    if old.role = 'admin' and old.active and (new.role <> 'admin' or not new.active)
       and (select count(*) from members where school_id = old.school_id and role = 'admin' and active) <= 1 then
      raise exception 'A school needs at least one admin';
    end if;
    return new;
  end if;
  if old.role = 'admin' and old.active and (select count(*) from members where school_id = old.school_id and role = 'admin' and active) <= 1
     and exists (select 1 from members where school_id = old.school_id and user_id <> old.user_id) then
    raise exception 'A school needs at least one admin';
  end if;
  return old;
end $$;


create or replace function public.set_check_roles(p_school uuid, p_user uuid, p_asst boolean, p_checker boolean) returns void
language plpgsql security definer set search_path = public as $$
declare a text[];
begin
  if not (public.is_admin(p_school) or public.is_chief(p_school)) then raise exception 'Only the owner or the Chief Pilot can do that.'; end if;
  select coalesce(also, '{}') into a from members where school_id = p_school and user_id = p_user and active;
  if a is null then raise exception 'They aren''t on staff here.'; end if;
  a := array(select x from unnest(a) x where x not in ('assistant_chief', 'check_instructor'));
  if p_asst then a := array_append(a, 'assistant_chief'::text); end if;
  if p_checker then a := array_append(a, 'check_instructor'::text); end if;
  perform set_config('ckr.checkroles', 'on', true);
  update members set also = a where school_id = p_school and user_id = p_user;
  perform set_config('ckr.checkroles', '', true);
  insert into audit_log (school_id, action, target, detail) values (p_school, 'role.checks', p_user, jsonb_build_object('asst', p_asst, 'checker', p_checker));
end $$;
revoke all on function public.set_check_roles(uuid, uuid, boolean, boolean) from public, anon;
grant execute on function public.set_check_roles(uuid, uuid, boolean, boolean) to authenticated;

create table if not exists public.course_records (
  id          uuid primary key default gen_random_uuid(),
  school_id   uuid not null references public.schools(id) on delete cascade,
  kind        text not null check (kind in ('briefing', 'prof_check', 'stage_check', 'eoc_test', 'enrollment', 'graduation', 'record_cert', 'recommendation')),
  student_id  uuid references public.students(id) on delete set null,
  member_id   uuid,
  course      text not null default '' check (char_length(course) <= 120),
  occurred    date not null default current_date,
  result      text not null default '' check (result in ('', 'pass', 'not_yet', 'graduated', 'left', 'transferred')),
  data        jsonb not null default '{}'::jsonb check (jsonb_typeof(data) = 'object' and length(data::text) <= 40000),
  status      text not null default 'draft' check (status in ('draft', 'signed', 'void')),
  created_by  uuid default auth.uid(),
  signed_by   uuid,
  signed_at   timestamptz,
  created_at  timestamptz not null default now()
);
create index if not exists course_records_school on public.course_records (school_id, kind, occurred desc);
create index if not exists course_records_student on public.course_records (student_id);
create index if not exists course_records_member on public.course_records (member_id);
alter table public.course_records enable row level security;
drop policy if exists cr_select on public.course_records;
create policy cr_select on public.course_records for select to authenticated using (
  public.is_member(school_id)
  or (student_id is not null and kind in ('enrollment', 'graduation', 'record_cert', 'stage_check', 'eoc_test') and status = 'signed'
      and exists (select 1 from public.account_users(student_id) u where u = auth.uid())));
revoke insert, update, delete on public.course_records from anon, authenticated;
grant select on public.course_records to authenticated;

-- who may write (and sign) each kind
create or replace function public.cr_can(p_school uuid, p_kind text, p_student uuid) returns boolean
language plpgsql stable security definer set search_path = public as $$
declare S jsonb := coalesce((select settings->'p141' from schools where id = p_school), '{}'::jsonb); chief boolean; asst boolean; chk boolean;
begin
  chief := public.is_chief(p_school); asst := public.is_asst_chief(p_school); chk := public.is_checker(p_school);
  if p_kind = 'briefing' then return chief or asst; end if;
  if p_kind = 'prof_check' then return chief or asst or (chk and coalesce((S->>'checkersProf')::boolean, true)); end if;
  if p_kind in ('stage_check', 'eoc_test') then
    -- never the student's own instructor
    return chk and not exists (select 1 from students s where s.id = p_student and s.created_by = auth.uid());
  end if;
  if p_kind = 'recommendation' then
    return chief or asst or exists (select 1 from students s where s.id = p_student and s.school_id = p_school and (s.created_by = auth.uid() or auth.uid() = any(coalesce(s.shared_with, '{}'))));
  end if;
  if p_kind in ('enrollment', 'graduation', 'record_cert') then return chief or (asst and coalesce((S->>'asstCertify')::boolean, true)); end if;
  return false;
end $$;
revoke all on function public.cr_can(uuid, text, uuid) from public, anon;
grant execute on function public.cr_can(uuid, text, uuid) to authenticated;

create or replace function public.cr_save(p_school uuid, p_id uuid, p_kind text, p_student uuid, p_member uuid, p_course text, p_occurred date, p_result text, p_data jsonb) returns uuid
language plpgsql security definer set search_path = public as $$
declare r course_records; nid uuid;
begin
  if not public.is_staff(p_school) then raise exception 'Not allowed'; end if;
  if p_student is not null and not exists (select 1 from students where id = p_student and school_id = p_school) then raise exception 'No such student'; end if;
  if p_member is not null and not exists (select 1 from members where user_id = p_member and school_id = p_school) then raise exception 'No such instructor'; end if;
  if p_id is not null then
    select * into r from course_records where id = p_id and school_id = p_school; if not found then raise exception 'No such record'; end if;
    if r.status <> 'draft' then raise exception 'That record is signed. It can''t change.'; end if;
    if not public.cr_can(p_school, r.kind, r.student_id) then raise exception 'You can''t change this record.'; end if;
    update course_records set member_id = p_member, course = left(coalesce(p_course, ''), 120), occurred = coalesce(p_occurred, occurred),
      result = coalesce(p_result, ''), data = coalesce(p_data, '{}'::jsonb), student_id = coalesce(p_student, student_id) where id = p_id;
    return p_id;
  end if;
  if not public.cr_can(p_school, p_kind, p_student) then
    raise exception '%', case when p_kind in ('stage_check', 'eoc_test') then 'Only the Chief Pilot, an assistant or a check instructor can give this, and never the student''s own instructor.'
      else 'Only the Chief Pilot can do that here.' end;
  end if;
  insert into course_records (school_id, kind, student_id, member_id, course, occurred, result, data)
    values (p_school, p_kind, p_student, p_member, left(coalesce(p_course, ''), 120), coalesce(p_occurred, current_date), coalesce(p_result, ''), coalesce(p_data, '{}'::jsonb))
    returning id into nid;
  return nid;
end $$;
revoke all on function public.cr_save(uuid, uuid, text, uuid, uuid, text, date, text, jsonb) from public, anon;
grant execute on function public.cr_save(uuid, uuid, text, uuid, uuid, text, date, text, jsonb) to authenticated;

-- sign: freezes the record; the student (for their own records) and the instructor (for checks about them) are told
create or replace function public.cr_sign(p_id uuid) returns void
language plpgsql security definer set search_path = public as $$
declare r course_records; ok boolean; nm text; u uuid; t text;
begin
  select * into r from course_records where id = p_id; if not found then raise exception 'No such record'; end if;
  if r.status <> 'draft' then raise exception 'It''s already signed.'; end if;
  ok := case when r.kind = 'recommendation' then public.is_chief(r.school_id) or public.cr_can(r.school_id, 'record_cert', r.student_id)
             else public.cr_can(r.school_id, r.kind, r.student_id) end;
  if not ok then raise exception 'You can''t sign this record.'; end if;
  if r.kind in ('stage_check', 'eoc_test') and r.result not in ('pass', 'not_yet') then raise exception 'Mark it passed or not yet first.'; end if;
  if r.kind = 'record_cert' and r.result not in ('graduated', 'left', 'transferred') then raise exception 'Say how the training ended first.'; end if;
  update course_records set status = 'signed', signed_by = auth.uid(), signed_at = now(),
    data = data || jsonb_build_object('signer', coalesce((select display_name from members where school_id = r.school_id and user_id = auth.uid() limit 1), ''),
      'student_name', coalesce((select name from students where id = r.student_id), data->>'student_name', ''))
    where id = p_id;
  t := case r.kind when 'enrollment' then 'Your enrollment certificate is ready' when 'graduation' then 'Your graduation certificate is ready'
    when 'stage_check' then case r.result when 'pass' then 'Stage check passed' else 'Stage check: not yet' end
    when 'eoc_test' then case r.result when 'pass' then 'End-of-course test passed' else 'End-of-course test: not yet' end else null end;
  if t is not null and r.student_id is not null then
    for u in select * from public.account_users(r.student_id) loop
      insert into notifications (school_id, user_id, kind, title, body, ref) values (r.school_id, u, 'training', t, coalesce(r.course, ''), jsonb_build_object('record', r.id, 'student', r.student_id));
    end loop;
  end if;
  if r.kind = 'prof_check' and r.member_id is not null and r.member_id <> auth.uid() then
    insert into notifications (school_id, user_id, kind, title, body, ref) values (r.school_id, r.member_id, 'training', 'Your proficiency check is on file', coalesce(r.course, ''), jsonb_build_object('record', r.id));
  end if;
  insert into audit_log (school_id, action, target, detail) values (r.school_id, 'course.' || r.kind, coalesce(r.student_id, r.member_id), jsonb_build_object('record', r.id, 'result', r.result));
end $$;
revoke all on function public.cr_sign(uuid) from public, anon;
grant execute on function public.cr_sign(uuid) to authenticated;

-- void (never delete): the Chief Pilot only, with a reason
create or replace function public.cr_void(p_id uuid, p_reason text) returns void
language plpgsql security definer set search_path = public as $$
declare r course_records;
begin
  select * into r from course_records where id = p_id; if not found then raise exception 'No such record'; end if;
  if not public.is_chief(r.school_id) then raise exception 'Only the Chief Pilot can void a course record.'; end if;
  if coalesce(trim(p_reason), '') = '' then raise exception 'Say why.'; end if;
  update course_records set status = 'void', data = data || jsonb_build_object('void_reason', left(p_reason, 300), 'void_by', auth.uid(), 'void_at', now()) where id = p_id;
  insert into audit_log (school_id, action, target, detail) values (r.school_id, 'course.void', coalesce(r.student_id, r.member_id), jsonb_build_object('record', r.id, 'reason', left(p_reason, 300)));
end $$;
revoke all on function public.cr_void(uuid, text) from public, anon;
grant execute on function public.cr_void(uuid, text) to authenticated;

-- the training settings belong to the Chief Pilot by default (the owner can still change them, or share them)
create or replace function public.setting_group(k text) returns text
language sql immutable as $$
  select case
    when k in ('durations', 'cancelHours', 'renterCancelHours', 'dutyBuffer', 'dutyWarn', 'fillSlots', 'openFlights', 'rebook', 'openHours', 'fees', 'stuBook', 'fleetDay', 'handoff') then 'schedule'
    when k in ('msgTemplates', 'msgGroups', 'notices', 'rem', 'notify') then 'messages'
    when k in ('mxTimes') then 'mxtimes'
    when k in ('fuel', 'mxLabor', 'payMethods', 'qb', 'priceList', 'holdOld', 'pay', 'bill') then 'money'
    when k in ('mxMode', 'mxChecklists', 'mxQr', 'parts', 'workOrders', 'aw', 'mxAhead') then 'maintenance'
    when k in ('clubRules', 'clubPdf', 'renterRules', 'renterReqs', 'renterTools', 'renter', 'rentIns') then 'renters'
    when k in ('pub', 'prospect', 'firstFlight', 'pubDesign', 'discovery', 'gift', 'deposit') then 'prospects'
    when k in ('mins', 'rules', 'safetySys') then 'safety'
    when k in ('signupForm', 'hobbsCheck', 'docItems', 'reminders', 'licenseScan') then 'office'
    when k in ('part', 'reqs141', 'instrTools', 'readiness', 'stageChecks', 'holdCountsActive', 'holdDocs', 'notes', 'req', 'mock', 'move', 'p141', 'duty') then 'training'
    else null end;
$$;
create or replace function public.group_default_roles(g text) returns jsonb
language sql immutable as $$
  select case g when 'prospects' then '["office"]'::jsonb when 'mxtimes' then '["maintenance","office"]'::jsonb when 'money' then '["office"]'::jsonb
    when 'training' then '["chief"]'::jsonb when 'safety' then '["chief"]'::jsonb else '[]'::jsonb end;
$$;
create or replace function public.update_school_settings(p_school uuid, p_patch jsonb) returns jsonb
language plpgsql security definer set search_path = public as $$
declare st jsonb; k text; g text; m members; roles text[];
begin
  if jsonb_typeof(p_patch) <> 'object' then raise exception 'Bad settings'; end if;
  if length(p_patch::text) > 600000 then raise exception 'That is too large to save.'; end if;
  select * into m from members where school_id = p_school and user_id = auth.uid() and active;
  if m.user_id is null then raise exception 'Not allowed'; end if;
  select settings into st from schools where id = p_school;
  if m.role <> 'admin' then
    for k in select jsonb_object_keys(p_patch) loop
      g := public.setting_group(k);
      if g is null then raise exception 'Only an owner can change that setting.'; end if;
      roles := array(select jsonb_array_elements_text(coalesce(st->'perms'->g, public.group_default_roles(g))));
      if not (m.role = any(roles) or exists (select 1 from unnest(coalesce(m.also, '{}')) a where a = any(roles))
              or ('chief' = any(roles) and m.can_edit_syllabus)) then
        raise exception 'The owner hasn''t let your role change % settings.', g;
      end if;
    end loop;
  end if;
  update schools set settings = coalesce(settings, '{}'::jsonb) || p_patch where id = p_school returning settings into st;
  insert into audit_log (school_id, action, detail) values (p_school, 'settings_changed', jsonb_build_object('keys', (select jsonb_agg(x) from jsonb_object_keys(p_patch) x)));
  return st;
end $$;
revoke all on function public.update_school_settings(uuid, jsonb) from public, anon;
grant execute on function public.update_school_settings(uuid, jsonb) to authenticated;
create or replace function public.can_set_group(p_school uuid, p_group text) returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from members m join schools s on s.id = m.school_id where m.school_id = p_school and m.user_id = auth.uid() and m.active
    and (m.role = 'admin' or exists (select 1 from jsonb_array_elements_text(coalesce(s.settings->'perms'->p_group, public.group_default_roles(p_group))) r
      where r.value = m.role or r.value = any(coalesce(m.also, '{}')) or (r.value = 'chief' and m.can_edit_syllabus))));
$$;
revoke all on function public.can_set_group(uuid, text) from public, anon;
grant execute on function public.can_set_group(uuid, text) to authenticated;
-- one Chief Pilot per school: if more than one was ticked before, the earliest stays Chief Pilot and the rest become assistant chiefs
update public.members m set can_edit_syllabus = false,
    also = case when 'assistant_chief' = any(coalesce(m.also, '{}')) then m.also else array_append(coalesce(m.also, '{}'), 'assistant_chief'::text) end
  where m.can_edit_syllabus and exists (select 1 from members o where o.school_id = m.school_id and o.can_edit_syllabus and o.joined_at < m.joined_at);

-- the Chief Pilot (or an assistant, if the school allows) certifies a signed stage check or end-of-course report (141.85(a)(1))
alter table public.course_records add column if not exists certified_by uuid;
alter table public.course_records add column if not exists certified_at timestamptz;
create or replace function public.cr_certify(p_id uuid) returns void
language plpgsql security definer set search_path = public as $$
declare r course_records;
begin
  select * into r from course_records where id = p_id; if not found then raise exception 'No such record'; end if;
  if r.status <> 'signed' then raise exception 'It has to be signed first.'; end if;
  if r.certified_at is not null then raise exception 'It''s already certified.'; end if;
  if r.kind not in ('stage_check', 'eoc_test', 'recommendation', 'prof_check') then raise exception 'That record doesn''t need certifying.'; end if;
  if not public.cr_can(r.school_id, 'record_cert', r.student_id) then raise exception 'Only the Chief Pilot can certify this.'; end if;
  update course_records set certified_by = auth.uid(), certified_at = now(),
    data = data || jsonb_build_object('certifier', coalesce((select display_name from members where school_id = r.school_id and user_id = auth.uid() limit 1), '')) where id = p_id;
  insert into audit_log (school_id, action, target, detail) values (r.school_id, 'course.certify', coalesce(r.student_id, r.member_id), jsonb_build_object('record', r.id));
end $$;
revoke all on function public.cr_certify(uuid) from public, anon;
grant execute on function public.cr_certify(uuid) to authenticated;

-- enrollment papers handed over after the enrollment was signed (certificate, syllabus, safety procedures): only marks them sent
create or replace function public.cr_note_got(p_id uuid, p_key text) returns void
language plpgsql security definer set search_path = public as $$
declare r course_records; u uuid; t text;
begin
  select * into r from course_records where id = p_id; if not found or r.kind <> 'enrollment' then raise exception 'No such enrollment'; end if;
  if p_key not in ('cert', 'syllabus', 'safety') then raise exception 'Bad item'; end if;
  if not public.cr_can(r.school_id, 'enrollment', r.student_id) then raise exception 'Only the Chief Pilot can do that here.'; end if;
  update course_records set data = jsonb_set(data, '{got}', coalesce(data->'got', '{}'::jsonb) || jsonb_build_object(p_key, true)) where id = p_id;
  t := case p_key when 'cert' then 'Your certificate of enrollment' when 'syllabus' then 'Your course syllabus' else 'The school''s safety procedures' end;
  if r.student_id is not null then
    for u in select * from public.account_users(r.student_id) loop
      insert into notifications (school_id, user_id, kind, title, body, ref) values (r.school_id, u, 'training', t, coalesce(r.course, ''), jsonb_build_object('record', r.id, 'student', r.student_id, 'got', p_key));
    end loop;
  end if;
end $$;
revoke all on function public.cr_note_got(uuid, text) from public, anon;
grant execute on function public.cr_note_got(uuid, text) to authenticated;

-- "ready for a stage check" goes to the chief pilot, assistants and check instructors (or the list the school picked); only a school with no chief pilot falls back to its owners
create or replace function public.request_stage_check(p_student uuid, p_label text, p_to text)
returns int language plpgsql security definer set search_path = public as $$
declare sc uuid; nm text; n int := 0; r record; who text; mode text; givers jsonb; has_chief boolean;
begin
  select school_id, name into sc, nm from students where id = p_student; if sc is null then raise exception 'Student not found'; end if;
  if not public.can_see_student(p_student) then raise exception 'Not allowed'; end if;
  select display_name into who from members where school_id = sc and user_id = auth.uid();
  select coalesce(settings->'stageChecks'->>'who', p_to, 'chief'), coalesce(settings->'stageChecks'->'givers', '[]'::jsonb) into mode, givers from schools where id = sc;
  if mode = 'list' and jsonb_array_length(givers) = 0 then mode := 'chief'; end if;
  select exists (select 1 from members where school_id = sc and coalesce(active, true) and coalesce(can_edit_syllabus, false)) into has_chief;
  for r in select m.user_id from members m where m.school_id = sc and m.user_id <> auth.uid() and coalesce(m.active, true)
      and (case when mode = 'list' then givers ? m.user_id::text
           else (coalesce(m.can_edit_syllabus, false)
             or coalesce(m.also, '{}') && array['assistant_chief', 'check_instructor']::text[]
             or (not has_chief and m.role = 'admin')
             or (mode = 'any' and (m.role = 'instructor' or 'instructor' = any(coalesce(m.also, '{}'))))) end) loop
    insert into notifications (school_id, user_id, kind, title, body, ref)
    values (sc, r.user_id, 'stage', left(nm || ' is ready for a stage check', 160), left(coalesce(nullif(p_label, ''), 'Stage check') || coalesce(' · asked by ' || nullif(who, ''), ''), 500), jsonb_build_object('student', p_student));
    n := n + 1;
  end loop;
  return n;
end $$;
revoke all on function public.request_stage_check(uuid, text, text) from public, anon;
grant execute on function public.request_stage_check(uuid, text, text) to authenticated;

-- room for the Part 141 course, briefing items and safety procedures in a school's settings
alter table public.schools drop constraint if exists schools_settings_size;
alter table public.schools add constraint schools_settings_size check (length(settings::text) <= 40000);
alter table public.schools drop constraint if exists schools_p141_ok;
alter table public.schools add constraint schools_p141_ok check (settings->'p141' is null or (jsonb_typeof(settings->'p141') = 'object' and length((settings->'p141')::text) <= 12000));

-- =====================================================================================
-- Part 102: the owner's approvals and the money tools.
--   * Payroll: the owner approves each pay period (or sends it back to the office with a question).
--   * Work orders: who does the job, when, and the estimate. Anything over settings.workOrders.approveOver
--     (default $500) waits for the owner's OK before work starts.
--   * Refund or credit: a credit lowers what a person owes; a refund goes back to their card through the school's
--     Stripe account. The office can do it alone up to settings.refunds.officeMax (default $100); more waits for the owner.
--   * Two-step sign-in required for staff: when settings.security.requireMfa is on, money and settings access
--     needs a two-step sign-in.
-- =====================================================================================
create or replace function public.mfa_req_ok(p_school uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select not coalesce((select (settings->'security'->>'requireMfa')::boolean from schools where id = p_school), false)
    or coalesce(nullif(current_setting('request.jwt.claims', true), '')::jsonb->>'aal', 'aal1') = 'aal2';
$$;
revoke all on function public.mfa_req_ok(uuid) from public, anon;
grant execute on function public.mfa_req_ok(uuid) to authenticated;
create or replace function public.is_admin(p_school uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from members where school_id = p_school and user_id = auth.uid() and role = 'admin' and active) and public.aal_ok() and public.mfa_req_ok(p_school);
$$;
create or replace function public.can_do(p_school uuid, p_cap text) returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from members m join schools s on s.id = m.school_id
    where m.school_id = p_school and m.user_id = auth.uid() and m.active
      and ((m.role = 'admin' and public.aal_ok())
        or (exists (select 1 from unnest(array[m.role] || coalesce(m.also, '{}'::text[])) r where r <> 'admin' and public.role_can(r, p_cap, s.settings))
            and not (p_cap in ('billing', 'billview') and coalesce(s.settings->'noBill', '[]'::jsonb) ? auth.uid()::text))))
    and (p_cap not in ('office', 'billing', 'billview', 'settings') or public.mfa_req_ok(p_school));
$$;
revoke all on function public.can_do(uuid, text) from public, anon;
grant execute on function public.can_do(uuid, text) to authenticated;
-- the app asks this to know whether to send a staff member to set up two-step sign-in
create or replace function public.mfa_required_for_me(p_school uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select coalesce((select (settings->'security'->>'requireMfa')::boolean from schools where id = p_school), false)
    and exists (select 1 from members m where m.school_id = p_school and m.user_id = auth.uid() and m.active
      and (m.role in ('admin', 'office') or 'office' = any(coalesce(m.also, '{}')) or 'billing' = any(coalesce(m.also, '{}'))));
$$;
revoke all on function public.mfa_required_for_me(uuid) from public, anon;
grant execute on function public.mfa_required_for_me(uuid) to authenticated;

-- ---------- payroll approvals
create table if not exists public.payroll_runs (
  id          uuid primary key default gen_random_uuid(),
  school_id   uuid not null references public.schools(id) on delete cascade,
  period_from date not null,
  period_to   date not null,
  pay_date    date,
  total       numeric(12,2) not null default 0 check (total >= 0 and total <= 10000000),
  lines       jsonb not null default '[]'::jsonb check (jsonb_typeof(lines) = 'array' and length(lines::text) <= 20000),
  status      text not null default 'approved' check (status in ('approved', 'question')),
  question    text not null default '' check (char_length(question) <= 500),
  by_user     uuid not null default auth.uid(),
  at          timestamptz not null default now(),
  unique (school_id, period_from, period_to)
);
alter table public.payroll_runs enable row level security;
revoke all on public.payroll_runs from anon;
grant select, insert, update on public.payroll_runs to authenticated;
drop policy if exists pr_select on public.payroll_runs;
drop policy if exists pr_write on public.payroll_runs;
drop policy if exists pr_update on public.payroll_runs;
create policy pr_select on public.payroll_runs for select to authenticated using (public.is_admin(school_id) or public.is_office(school_id));
create policy pr_write on public.payroll_runs for insert to authenticated with check (public.is_admin(school_id) and by_user = auth.uid());
create policy pr_update on public.payroll_runs for update to authenticated using (public.is_admin(school_id)) with check (public.is_admin(school_id));
create or replace function public.payroll_runs_after() returns trigger
language plpgsql security definer set search_path = public as $$
declare m record;
begin
  for m in select user_id from members where school_id = new.school_id and active and (role = 'office' or 'office' = any(coalesce(also, '{}'))) loop
    perform public.notify(new.school_id, m.user_id, 'money',
      case when new.status = 'approved' then 'Payroll approved: $' || to_char(new.total, 'FM999999990.00') else 'A question about payroll' end,
      case when new.status = 'approved' then to_char(new.period_from, 'Mon DD') || ' – ' || to_char(new.period_to, 'Mon DD') else new.question end,
      jsonb_build_object('payroll', new.id));
  end loop;
  return new;
end $$;
drop trigger if exists payroll_runs_after on public.payroll_runs;
create trigger payroll_runs_after after insert or update on public.payroll_runs for each row execute function public.payroll_runs_after();

-- ---------- work orders: who, when, estimate, owner approval over the limit
alter table public.work_orders add column if not exists vendor text not null default '' check (char_length(vendor) <= 80);
alter table public.work_orders add column if not exists due_on date;
alter table public.work_orders add column if not exists estimate numeric(10,2) check (estimate is null or (estimate >= 0 and estimate <= 1000000));
alter table public.work_orders add column if not exists approval text not null default 'none' check (approval in ('none', 'waiting', 'approved', 'declined'));
alter table public.work_orders add column if not exists approved_by uuid;
alter table public.work_orders add column if not exists approved_at timestamptz;
create or replace function public.wo_limit(p_school uuid) returns numeric
language sql stable security definer set search_path = public as $$
  select coalesce(nullif(settings->'workOrders'->>'approveOver', '')::numeric, 500) from schools where id = p_school;
$$;
revoke all on function public.wo_limit(uuid) from public, anon;
grant execute on function public.wo_limit(uuid) to authenticated;
create or replace function public.work_orders_approval() returns trigger
language plpgsql security definer set search_path = public as $$
declare lim numeric := public.wo_limit(new.school_id); own boolean := public.is_admin(new.school_id); m record; tail text;
begin
  if tg_op = 'INSERT' or new.estimate is distinct from old.estimate then
    if new.estimate is not null and new.estimate > lim then
      if own then new.approval := 'approved'; new.approved_by := auth.uid(); new.approved_at := now();
      else new.approval := 'waiting'; new.approved_by := null; new.approved_at := null; end if;
    else new.approval := 'none'; new.approved_by := null; new.approved_at := null; end if;
  elsif new.approval is distinct from old.approval then
    if not own then raise exception 'Only the owner approves work orders over the limit.'; end if;
    if new.approval in ('approved', 'declined') then new.approved_by := auth.uid(); new.approved_at := now(); end if;
  end if;
  if new.approval = 'waiting' and new.status in ('working', 'parts', 'done', 'signed') and not own then
    raise exception 'This work order waits for the owner''s OK first.';
  end if;
  if tg_op = 'INSERT' and new.approval = 'waiting' then
    select a.tail into tail from aircraft a where a.id = new.aircraft_id;
    for m in select user_id from members where school_id = new.school_id and active and role = 'admin' loop
      perform public.notify(new.school_id, m.user_id, 'request', 'Approve a work order: ' || coalesce(tail, '') || ' ' || new.title,
        coalesce(nullif(new.vendor, ''), 'In-house') || ' · $' || to_char(new.estimate, 'FM999999990.00') || ' estimate', jsonb_build_object('work_order', new.id));
    end loop;
  end if;
  return new;
end $$;
drop trigger if exists work_orders_approval on public.work_orders;
create trigger work_orders_approval before insert or update on public.work_orders for each row execute function public.work_orders_approval();
drop policy if exists wo_update on public.work_orders;
create policy wo_update on public.work_orders for update to authenticated using (public.is_maint(school_id) or public.is_admin(school_id)) with check (public.is_maint(school_id) or public.is_admin(school_id));

-- ---------- refunds and credits
alter table public.charges add column if not exists adjustment_id uuid;
create table if not exists public.adjustments (
  id           uuid primary key default gen_random_uuid(),
  school_id    uuid not null references public.schools(id) on delete cascade,
  student_id   uuid not null references public.students(id) on delete cascade,
  kind         text not null check (kind in ('credit', 'refund')),
  amount       numeric(10,2) not null check (amount > 0 and amount <= 100000),
  reason       text not null check (char_length(reason) between 2 and 200),
  about        text not null default '' check (char_length(about) <= 120),
  status       text not null default 'waiting' check (status in ('waiting', 'approved', 'done', 'declined', 'failed')),
  payment_ref  text not null default '' check (char_length(payment_ref) <= 80),
  stripe_refund text not null default '' check (char_length(stripe_refund) <= 80),
  note         text not null default '' check (char_length(note) <= 300),
  asked_by     uuid not null default auth.uid(),
  asked_at     timestamptz not null default now(),
  decided_by   uuid,
  decided_at   timestamptz
);
create index if not exists adjustments_school_idx on public.adjustments (school_id, asked_at desc);
alter table public.adjustments enable row level security;
revoke all on public.adjustments from anon;
grant select, insert, update on public.adjustments to authenticated;
drop policy if exists adj_select on public.adjustments;
drop policy if exists adj_insert on public.adjustments;
drop policy if exists adj_update on public.adjustments;
create policy adj_select on public.adjustments for select to authenticated using (public.is_admin(school_id) or public.is_billing(school_id) or public.is_office(school_id));
create policy adj_insert on public.adjustments for insert to authenticated with check ((public.is_admin(school_id) or public.is_billing(school_id) or public.is_office(school_id)) and asked_by = auth.uid()
  and public.student_in_school(student_id, school_id));
create policy adj_update on public.adjustments for update to authenticated using (public.is_admin(school_id)) with check (public.is_admin(school_id));
create or replace function public.refund_office_max(p_school uuid) returns numeric
language sql stable security definer set search_path = public as $$
  select coalesce(nullif(settings->'refunds'->>'officeMax', '')::numeric, 100) from schools where id = p_school;
$$;
revoke all on function public.refund_office_max(uuid) from public, anon;
grant execute on function public.refund_office_max(uuid) to authenticated;
-- a credit becomes a negative line on the account as soon as it's approved; a refund waits for Stripe (adjust_refund_done)
create or replace function public.adjustments_guard() returns trigger
language plpgsql security definer set search_path = public as $$
declare own boolean := public.is_admin(new.school_id); m record; nm text;
begin
  if tg_op = 'INSERT' then
    new.decided_by := null; new.decided_at := null; new.stripe_refund := '';
    if own or new.amount <= public.refund_office_max(new.school_id) then new.status := 'approved'; new.decided_by := auth.uid(); new.decided_at := now();
    else new.status := 'waiting';
      select name into nm from students where id = new.student_id;
      for m in select user_id from members where school_id = new.school_id and active and role = 'admin' loop
        perform public.notify(new.school_id, m.user_id, 'request', 'Approve a ' || new.kind || ' of $' || to_char(new.amount, 'FM999999990.00') || ' for ' || coalesce(nm, 'someone'), new.reason, jsonb_build_object('adjustment', new.id));
      end loop;
    end if;
  else
    if new.student_id <> old.student_id or new.kind <> old.kind or new.amount <> old.amount or new.asked_by <> old.asked_by then raise exception 'That can''t change'; end if;
    if old.status in ('done', 'declined') and new.status <> old.status then raise exception 'That one is already settled.'; end if;
    if new.status in ('approved', 'declined') and old.status = 'waiting' then new.decided_by := auth.uid(); new.decided_at := now(); end if;
  end if;
  if new.kind = 'credit' and new.status = 'approved' then
    insert into charges (school_id, student_id, description, qty, rate, amount, adjustment_id) values (new.school_id, new.student_id, left('Credit: ' || new.reason, 120), 1, -new.amount, -new.amount, new.id);
    new.status := 'done';
  end if;
  return new;
end $$;
drop trigger if exists adjustments_guard on public.adjustments;
create trigger adjustments_guard before insert or update on public.adjustments for each row execute function public.adjustments_guard();
-- the payments function calls these: which Stripe payment to refund, and the result
create or replace function public.adjust_refund_start(p_adj uuid) returns jsonb
language plpgsql security definer set search_path = public as $$
declare a adjustments; acct text; pay payments;
begin
  select * into a from adjustments where id = p_adj; if a.id is null then raise exception 'No such refund'; end if;
  if not (public.is_admin(a.school_id) or public.is_billing(a.school_id) or public.is_office(a.school_id)) then raise exception 'Not allowed'; end if;
  if a.kind <> 'refund' or a.status <> 'approved' then raise exception 'This refund isn''t approved yet.'; end if;
  select account_id into acct from stripe_accounts where school_id = a.school_id; if acct is null then raise exception 'Link Stripe first (Settings, Payments).'; end if;
  select * into pay from payments where school_id = a.school_id and student_id = a.student_id and method in ('stripe', 'stripe_bank') and not voided and amount >= a.amount
    and (a.payment_ref = '' or ref = a.payment_ref) order by day desc, created_at desc limit 1;
  if pay.id is null then raise exception 'There''s no card payment from this person big enough to refund. Give a credit instead.'; end if;
  return jsonb_build_object('account', acct, 'payment_intent', pay.ref, 'cents', round(a.amount * 100));
end $$;
revoke all on function public.adjust_refund_start(uuid) from public, anon;
grant execute on function public.adjust_refund_start(uuid) to authenticated;
create or replace function public.adjust_refund_done(p_adj uuid, p_refund text, p_ok boolean, p_note text) returns void
language plpgsql security definer set search_path = public as $$
declare a adjustments;
begin
  select * into a from adjustments where id = p_adj; if a.id is null then return; end if;
  if p_ok then
    insert into charges (school_id, student_id, description, qty, rate, amount, adjustment_id) values
      (a.school_id, a.student_id, left('Refund: ' || a.reason, 120), 1, -a.amount, -a.amount, a.id),
      (a.school_id, a.student_id, 'Refunded to card', 1, a.amount, a.amount, a.id);
    update adjustments set status = 'done', stripe_refund = left(coalesce(p_refund, ''), 80) where id = p_adj;
  else update adjustments set status = 'failed', note = left(coalesce(p_note, ''), 300) where id = p_adj; end if;
end $$;
revoke all on function public.adjust_refund_done(uuid, text, boolean, text) from public, anon, authenticated;
-- the office asks one instructor directly to take an open flight (Who Can Fly When)
create or replace function public.offer_open_flight(p_flight uuid, p_to uuid) returns void
language plpgsql security definer set search_path = public as $$
declare f flight_requests;
begin
  select * into f from flight_requests where id = p_flight; if f.id is null then raise exception 'No such flight'; end if;
  if not (public.is_office(f.school_id) or public.is_admin(f.school_id)) then raise exception 'Only the office can do that.'; end if;
  if f.status <> 'open' then raise exception 'Someone already took this flight.'; end if;
  if not exists (select 1 from members where school_id = f.school_id and user_id = p_to and active) then raise exception 'That instructor isn''t at this school.'; end if;
  perform public.notify(f.school_id, p_to, 'request', 'Can you fly this one? ' || to_char(f.day, 'Dy Mon DD') || coalesce(' at ' || f.start_time, ''),
    coalesce(nullif(f.who, ''), 'An open flight') || ' · tap to take it', jsonb_build_object('flight', f.id, 'gap', true));
end $$;
revoke all on function public.offer_open_flight(uuid, uuid) from public, anon;
grant execute on function public.offer_open_flight(uuid, uuid) to authenticated;
-- deposits: a discovery-flight deposit paid from the prospect's own link, and a sign-up deposit on a new student's account
alter table public.prospects add column if not exists deposit_amount numeric;
alter table public.prospects add column if not exists deposit_ref text not null default '';
alter table public.prospects add column if not exists deposit_paid_at timestamptz;
alter table public.prospects add column if not exists deposit_refunded_at timestamptz;
alter table public.prospects add column if not exists deposit_refund_ref text not null default '';
create or replace function public.prospect_followup_page(p_token uuid) returns jsonb
language sql stable security definer set search_path = public as $$
  select jsonb_build_object('name', split_part(p.name, ' ', 1), 'school', s.name, 'logo', s.logo, 'answered', p.answer <> '',
    'q', coalesce(s.settings->'prospect'->'fu', '{}'::jsonb),
    'deposit', case when p.deposit_paid_at is null and coalesce((s.settings->'deposits'->>'discovery')::numeric, 0) > 0
      and exists (select 1 from stripe_accounts a where a.school_id = s.id and a.charges_enabled) then (s.settings->'deposits'->>'discovery')::numeric else 0 end,
    'deposit_paid', p.deposit_paid_at is not null and p.deposit_refunded_at is null, 'deposit_amount', p.deposit_amount,
    'refund', coalesce((s.settings->'deposits'->>'refund')::boolean, true), 'refund_hours', coalesce((s.settings->'deposits'->>'refundHours')::int, 48),
    'expect', coalesce(s.settings->'firstFlight', '{}'::jsonb) || case when coalesce((s.settings->'firstFlight'->>'perCfi')::boolean, false)
      and coalesce((select ip.data->>'expect' from instructor_prefs ip where ip.user_id = p.instructor), '') <> ''
      then jsonb_build_object('expect', (select ip.data->>'expect' from instructor_prefs ip where ip.user_id = p.instructor)) else '{}'::jsonb end)
  from prospects p join schools s on s.id = p.school_id where p.fu_token = p_token;
$$;
revoke all on function public.prospect_followup_page(uuid) from public;
grant execute on function public.prospect_followup_page(uuid) to anon, authenticated;
-- the server only (payments function): what to charge for a deposit link
create or replace function public.deposit_start(p_token uuid) returns jsonb
language plpgsql security definer set search_path = public as $$
declare p prospects; s schools; a stripe_accounts; amt numeric;
begin
  select * into p from prospects where fu_token = p_token; if p.id is null then raise exception 'This link isn''t right.'; end if;
  if p.deposit_paid_at is not null and p.deposit_refunded_at is null then raise exception 'Your deposit is already paid.'; end if;
  select * into s from schools where id = p.school_id; amt := coalesce((s.settings->'deposits'->>'discovery')::numeric, 0);
  if amt <= 0 then raise exception 'This school doesn''t take deposits.'; end if;
  select * into a from stripe_accounts where school_id = s.id; if a.account_id is null or not a.charges_enabled then raise exception 'This school can''t take card payments yet. Call them instead.'; end if;
  return jsonb_build_object('school_id', s.id, 'school', s.name, 'prospect_id', p.id, 'name', p.name, 'email', p.email, 'account', a.account_id, 'cents', round(amt * 100));
end $$;
revoke all on function public.deposit_start(uuid) from public, anon, authenticated;
create or replace function public.deposit_paid(p_school uuid, p_prospect uuid, p_amount numeric, p_ref text) returns void
language plpgsql security definer set search_path = public as $$
begin
  update prospects set deposit_amount = p_amount, deposit_ref = coalesce(p_ref, ''), deposit_paid_at = now(), deposit_refunded_at = null, deposit_refund_ref = ''
    where id = p_prospect and school_id = p_school and (deposit_ref is distinct from p_ref);
  perform public.notify(p_school, m.user_id, 'request', 'Deposit paid: ' || (select name from prospects where id = p_prospect), '$' || p_amount || ' for a discovery flight', jsonb_build_object('prospect', p_prospect))
    from members m where m.school_id = p_school and m.active and (m.role in ('admin', 'office'));
end $$;
revoke all on function public.deposit_paid(uuid, uuid, numeric, text) from public, anon, authenticated;
create or replace function public.deposit_refund_start(p_prospect uuid) returns jsonb
language plpgsql security definer set search_path = public as $$
declare p prospects; a stripe_accounts;
begin
  select * into p from prospects where id = p_prospect; if p.id is null then raise exception 'No such person.'; end if;
  if not (public.is_office(p.school_id) or public.is_admin(p.school_id)) then raise exception 'Only the office or the owner can refund a deposit.'; end if;
  if p.deposit_paid_at is null or p.deposit_refunded_at is not null then raise exception 'There''s no deposit to refund.'; end if;
  select * into a from stripe_accounts where school_id = p.school_id;
  return jsonb_build_object('payment_intent', p.deposit_ref, 'account', a.account_id, 'cents', round(p.deposit_amount * 100));
end $$;
revoke all on function public.deposit_refund_start(uuid) from public, anon;
grant execute on function public.deposit_refund_start(uuid) to authenticated;
create or replace function public.deposit_refund_done(p_prospect uuid, p_ref text) returns void
language sql security definer set search_path = public as $$ update prospects set deposit_refunded_at = now(), deposit_refund_ref = coalesce(p_ref, '') where id = p_prospect; $$;
revoke all on function public.deposit_refund_done(uuid, text) from public, anon, authenticated;
-- a student who signs up gets the school's sign-up deposit on their account, once
create or replace function public.signup_deposit() returns trigger
language plpgsql security definer set search_path = public as $$
declare sc uuid; amt numeric;
begin
  select school_id into sc from students where id = new.student_id; if sc is null then return new; end if;
  amt := coalesce((select (settings->'deposits'->>'signup')::numeric from schools where id = sc), 0);
  if amt > 0 and not exists (select 1 from charges where student_id = new.student_id and description = 'Sign-up deposit') then
    insert into charges (school_id, student_id, description, qty, rate, amount, created_by) values (sc, new.student_id, 'Sign-up deposit', 1, amt, amt, null);
  end if; return new;
end $$;
drop trigger if exists student_accounts_signup_deposit on public.student_accounts;
create trigger student_accounts_signup_deposit after insert on public.student_accounts for each row execute function public.signup_deposit();

-- close-out: ground instruction from the flight's logbook entry is billed with the flight
create or replace function public.charge_booking(p_id uuid) returns void
language plpgsql security definer set search_path = public as $$
declare b bookings; r rates; hrs numeric; billing boolean; sid uuid;
begin
  select * into b from bookings where id = p_id;
  if exists (select 1 from charges where booking_id = p_id and not coalesce(voided, false)) then return; end if;
  billing := coalesce((select (settings->'features'->>'billing')::boolean from schools where id = b.school_id), coalesce((select settings->>'kind' from schools where id = b.school_id), 'full') in ('school', 'full'));
  if not billing then return; end if;
  sid := coalesce(b.student_id, case when b.person_id is not null then public.person_account_int(b.person_id) end);
  if sid is null then return; end if;
  hrs := coalesce(b.hobbs_in - b.hobbs_out, b.tach_in - b.tach_out);
  if b.aircraft_id is not null and hrs is not null then
    select * into r from rates where school_id = b.school_id and kind = 'aircraft' and ref_id = b.aircraft_id;
    if found and r.basis <> 'none' then
      insert into charges (school_id, student_id, booking_id, day, description, qty, rate, amount, created_by)
      values (b.school_id, sid, b.id, (b.starts at time zone 'UTC')::date, left(r.name || ' (' || case r.basis when 'tach' then 'tach' when 'flat' then 'flat' else 'Hobbs' end || ')', 120),
        case when r.basis = 'flat' then 1 when r.basis = 'tach' and b.tach_in is not null then b.tach_in - b.tach_out else hrs end, r.per_hour,
        round(r.per_hour * case when r.basis = 'flat' then 1 when r.basis = 'tach' and b.tach_in is not null then b.tach_in - b.tach_out else hrs end, 2), auth.uid());
    end if;
  end if;
  -- ground instruction logged at close-out (the booking's logbook entry, gnd): the ground rate, else the instructor's rate
  if b.instructor_id is not null and coalesce(nullif(b.log->>'gnd', '')::numeric, 0) > 0 then
    select * into r from rates where school_id = b.school_id and kind = 'ground' and ref_id = b.instructor_id;
    if not found then select * into r from rates where school_id = b.school_id and kind = 'ground' and ref_id is null; end if;
    if not found then select * into r from rates where school_id = b.school_id and kind = 'instructor' and ref_id = b.instructor_id; end if;
    if not found then select * into r from rates where school_id = b.school_id and kind = 'instructor' and ref_id is null; end if;
    if found then
      insert into charges (school_id, student_id, booking_id, day, description, qty, rate, amount, created_by)
      values (b.school_id, sid, b.id, (b.starts at time zone 'UTC')::date, left('Instruction: ground, ' || r.name, 120), (b.log->>'gnd')::numeric, r.per_hour, round(r.per_hour * (b.log->>'gnd')::numeric, 2), auth.uid());
    end if;
  end if;
  if b.instructor_id is not null and coalesce(b.instr_hours, 0) > 0 then
    select * into r from rates where school_id = b.school_id and kind = 'instructor' and ref_id = b.instructor_id;
    if not found then select * into r from rates where school_id = b.school_id and kind = 'instructor' and ref_id is null; end if;
    if found then
      insert into charges (school_id, student_id, booking_id, day, description, qty, rate, amount, created_by)
      values (b.school_id, sid, b.id, (b.starts at time zone 'UTC')::date, left('Instruction: ' || r.name, 120), b.instr_hours, r.per_hour, round(r.per_hour * b.instr_hours, 2), auth.uid());
    end if;
  end if;
end $$;
revoke all on function public.charge_booking(uuid) from public, anon, authenticated;
-- a discovery flight's instructor can see and follow up the prospect it's for (matched by name, only when nobody has them yet)
create or replace function public.discovery_claims_prospect() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if new.kind = 'discovery' and new.instructor_id is not null and coalesce(new.who, '') <> '' then
    update prospects set instructor = new.instructor_id where school_id = new.school_id and instructor is null and lower(name) = lower(new.who);
  end if; return new;
end $$;
drop trigger if exists bookings_discovery_prospect on public.bookings;
create trigger bookings_discovery_prospect after insert or update of instructor_id, who on public.bookings for each row execute function public.discovery_claims_prospect();
update prospects p set instructor = b.instructor_id from bookings b where b.kind = 'discovery' and b.instructor_id is not null and b.school_id = p.school_id and p.instructor is null and lower(p.name) = lower(coalesce(b.who, ''));

-- =====================================================================================
-- 2.4: an instructor sees the documents their own students send (ID, medical, certificates, other), so they can check
-- them before ticking them off. Billing files and agreements stay with the office. Read-only: nothing new can be changed.
-- =====================================================================================
create or replace function public.stu_doc_file_ok(p_school uuid, p_person uuid, p_cat text) returns boolean
language sql stable security definer set search_path = public as $$
  select coalesce(p_cat, '') in ('id', 'medical', 'certificate', 'other') and exists (
    select 1 from people p where p.id = p_person and p.school_id = p_school and p.student_id is not null and public.can_see_student(p.student_id));
$$;
revoke all on function public.stu_doc_file_ok(uuid, uuid, text) from public, anon;
grant execute on function public.stu_doc_file_ok(uuid, uuid, text) to authenticated;
drop policy if exists pf_select on public.person_files;
create policy pf_select on public.person_files for select to authenticated using (public.is_office(school_id) or (person_id = public.my_person() and uploaded_by = auth.uid())
  or (not hidden and public.stu_doc_file_ok(school_id, person_id, category)));
create or replace function public.student_doc_files(p_student uuid) returns setof public.person_files
language plpgsql stable security definer set search_path = public as $$
begin
  if not public.can_see_student(p_student) then raise exception 'Not allowed'; end if;
  return query select f.* from person_files f join people p on p.id = f.person_id
    where p.student_id = p_student and not f.hidden and f.category in ('id', 'medical', 'certificate', 'other') order by f.uploaded_at desc;
end $$;
revoke all on function public.student_doc_files(uuid) from public, anon;
grant execute on function public.student_doc_files(uuid) to authenticated;
do $$ begin
  execute 'drop policy if exists people_files_read on storage.objects';
  execute $p$create policy people_files_read on storage.objects for select to authenticated using (bucket_id = 'people' and exists (
    select 1 from public.person_files f where f.path = objects.name and (public.is_office(f.school_id) or (f.person_id = public.my_person() and f.uploaded_by = auth.uid())
      or (not f.hidden and public.stu_doc_file_ok(f.school_id, f.person_id, f.category)))))$p$;
exception when insufficient_privilege then raise notice 'Storage policies need the dashboard: skipped';
end $$;
