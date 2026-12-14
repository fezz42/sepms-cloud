-- Run once on a NEW Supabase project. Never run on a production database without review.
begin;
create table public.users (
 id uuid primary key references auth.users(id) on delete restrict,
 full_name text not null check(char_length(full_name) between 1 and 150),
 email text not null unique,
 role text not null check(role in ('Lecturer','Moderator','HOD','Admin')),
 college text check(college in ('CCI','COE','COBA')),
 registration text not null default 'pending' check(registration in ('pending','approved','rejected')),
 status text not null default 'active' check(status in ('active','blocked')),
 created_at timestamptz not null default now(),
 check(role='Admin' or college is not null)
);
create table public.subjects (
 id uuid primary key default gen_random_uuid(), subject_code text not null unique,
 subject_name text not null, college text not null check(college in ('CCI','COE','COBA')),
 moderator_id uuid not null references public.users(id), status text not null default 'active' check(status in ('active','inactive')),
 created_at timestamptz not null default now()
);
create table public.papers (
 id uuid primary key, lecturer_id uuid not null references public.users(id), subject_id uuid not null references public.subjects(id),
 moderator_id uuid not null references public.users(id), college text not null check(college in ('CCI','COE','COBA')),
 hod_id uuid references public.users(id), paper_name text not null, paper_description text not null default '',
 status text not null default 'Pending Moderator Review' check(status in ('Pending Moderator Review','Pending HOD Review','Approved','Rejected by Moderator','Rejected by HOD')),
 printed_status text not null default 'Pending' check(printed_status in ('Pending','Printed')),
 version integer not null default 1 check(version>0), submission_date timestamptz not null default now(), updated_at timestamptz not null default now(), approval_date timestamptz
);
create table public.paper_files (
 id uuid primary key, paper_id uuid not null references public.papers(id), version integer not null,
 stored_name text not null unique, original_name text not null, mime_type text not null,
 file_size integer not null check(file_size between 1 and 3145728), uploaded_at timestamptz not null default now(), unique(paper_id,version)
);
create table public.paper_actions (
 id bigint generated always as identity primary key, paper_id uuid not null references public.papers(id),
 actor_id uuid not null references public.users(id), actor_role text not null, action text not null,
 feedback text not null default '', version integer not null, created_at timestamptz not null default now()
);
create table public.action_logs (
 id bigint generated always as identity primary key, user_id uuid not null references public.users(id),
 paper_id uuid references public.papers(id), action_type text not null, description text not null default '', created_at timestamptz not null default now()
);
create index on public.papers(lecturer_id); create index on public.papers(moderator_id); create index on public.papers(college,status);
create index on public.paper_actions(paper_id); create index on public.action_logs(created_at desc);
-- All application data is server-only. Browser users get no direct database or bucket access.
do $$ declare t text; begin foreach t in array array['users','subjects','papers','paper_files','paper_actions','action_logs'] loop
 execute format('alter table public.%I enable row level security',t);
 execute format('revoke all on public.%I from public, anon, authenticated',t);
 execute format('grant select, insert, update, delete on public.%I to service_role',t);
end loop; end $$;
grant usage, select on all sequences in schema public to service_role;
insert into storage.buckets(id,name,public,file_size_limit,allowed_mime_types) values('exam-papers','exam-papers',false,3145800,array['application/octet-stream']);
-- No Storage policies are created for anon/authenticated; only the server accesses ciphertext.
create function public.sepms_new_user() returns trigger language plpgsql security definer set search_path='' as $$
declare r text; c text; n text; begin
 r:=new.raw_user_meta_data->>'role'; c:=new.raw_user_meta_data->>'college'; n:=left(trim(coalesce(new.raw_user_meta_data->>'full_name','')),150);
 if r is null or r not in ('Lecturer','Moderator','HOD') then r:='Lecturer'; end if;
 if c is null or c not in ('CCI','COE','COBA') then c:='CCI'; end if;
 if n='' then n:='New user'; end if;
 insert into public.users(id,full_name,email,role,college) values(new.id,n,new.email,r,c);
 insert into public.action_logs(user_id,action_type,description) values(new.id,'Registration','Pending administrator approval');
 return new;
end $$;
revoke all on function public.sepms_new_user() from public,anon,authenticated;
create trigger sepms_auth_user_created after insert on auth.users for each row execute function public.sepms_new_user();
-- Atomic server-only workflow; checks actor and paper state under row locks.
create function public.sepms_workflow(actor uuid, operation text, payload jsonb) returns jsonb language plpgsql set search_path='' as $$
declare u public.users%rowtype; p public.papers%rowtype; s public.subjects%rowtype; target public.users%rowtype; pid uuid; next_status text; event text; note text; v integer; fid uuid; begin
 select * into u from public.users where id=actor for share;
 if not found or u.registration<>'approved' or u.status<>'active' then raise exception 'Access denied'; end if;
 note:=left(coalesce(payload->>'feedback',''),2000);
 if operation in ('approve_user','reject_user','block_user','unblock_user') then
  if u.role<>'Admin' then raise exception 'Access denied'; end if;
  select * into target from public.users where id=(payload->>'user_id')::uuid for update;
  if not found or target.role='Admin' then raise exception 'Invalid target'; end if;
  if operation='approve_user' and target.registration='pending' then update public.users set registration='approved' where id=target.id;
  elsif operation='reject_user' and target.registration='pending' then update public.users set registration='rejected' where id=target.id;
  elsif operation='block_user' then update public.users set status='blocked' where id=target.id;
  elsif operation='unblock_user' then update public.users set status='active' where id=target.id;
  else raise exception 'Invalid account state'; end if;
  insert into public.action_logs(user_id,action_type,description) values(actor,operation,target.id::text); return '{}'::jsonb;
 elsif operation in ('add_subject','disable_subject') then
  if u.role<>'Admin' then raise exception 'Access denied'; end if;
  if operation='add_subject' then
   select * into target from public.users where id=(payload->>'moderator_id')::uuid for share;
   if not found or target.role<>'Moderator' or target.status<>'active' or target.registration<>'approved' or target.college<>payload->>'college' then raise exception 'Invalid moderator'; end if;
   insert into public.subjects(subject_code,subject_name,college,moderator_id) values(left(trim(payload->>'subject_code'),30),left(trim(payload->>'subject_name'),150),payload->>'college',target.id);
  else update public.subjects set status='inactive' where id=(payload->>'subject_id')::uuid; if not found then raise exception 'Unknown subject'; end if; end if;
  insert into public.action_logs(user_id,action_type,description) values(actor,operation,'Subject management'); return '{}'::jsonb;
 end if;
 pid:=(payload->>'paper_id')::uuid;
 if operation='submit' then
  if u.role<>'Lecturer' then raise exception 'Access denied'; end if;
  select * into s from public.subjects where id=(payload->>'subject_id')::uuid for share;
  if not found or s.status<>'active' or s.college<>u.college then raise exception 'Invalid subject'; end if;
  select * into target from public.users where id=s.moderator_id for share;
  if not found or target.role<>'Moderator' or target.registration<>'approved' or target.status<>'active' then raise exception 'Moderator unavailable'; end if;
  insert into public.papers(id,lecturer_id,subject_id,moderator_id,college,paper_name,paper_description) values(pid,actor,s.id,s.moderator_id,s.college,s.subject_code||' - '||s.subject_name,left(coalesce(payload->>'description',''),2000));
  v:=1; event:='Submitted';
 else
  select * into p from public.papers where id=pid for update;
  if not found then raise exception 'Paper unavailable'; end if;
  if p.version is distinct from (payload->>'version')::integer then raise exception 'Stale paper version; reload'; end if;
  v:=p.version;
  if operation='resubmit' then
   if u.role<>'Lecturer' or p.lecturer_id<>actor or p.status not in ('Rejected by Moderator','Rejected by HOD') then raise exception 'Access denied'; end if;
   v:=v+1; event:='Resubmitted';
   -- Require moderation of every changed version, including HOD-requested revisions.
   update public.papers set version=v,status='Pending Moderator Review',hod_id=null,approval_date=null,printed_status='Pending',paper_description=left(coalesce(payload->>'description',''),2000),updated_at=now() where id=pid;
  elsif operation in ('approve','reject') then
   if not ((u.role='Moderator' and p.moderator_id=actor and p.status='Pending Moderator Review') or (u.role='HOD' and p.college=u.college and p.status='Pending HOD Review')) then raise exception 'Access denied'; end if;
   if not exists(select 1 from public.paper_actions where paper_id=pid and actor_id=actor and version=v and action='Viewed' and created_at>=p.updated_at) then raise exception 'View the current version before reviewing'; end if;
   if operation='reject' and trim(note)='' then raise exception 'Feedback required'; end if;
   event:=case when operation='approve' then 'Approved' else 'Rejected' end;
   next_status:=case when operation='reject' then 'Rejected by '||u.role when u.role='Moderator' then 'Pending HOD Review' else 'Approved' end;
   update public.papers set status=next_status,hod_id=case when u.role='HOD' then actor else hod_id end,approval_date=case when next_status='Approved' then now() else null end,updated_at=now() where id=pid;
  elsif operation='view' then
   if not ((u.role='Lecturer' and p.lecturer_id=actor) or (u.role='Moderator' and p.moderator_id=actor) or (u.role='HOD' and p.college=u.college and p.status in ('Pending HOD Review','Approved','Rejected by HOD')) or (u.role='Admin' and p.status='Approved')) then raise exception 'Access denied'; end if;
   event:='Viewed';
  elsif operation='print' then
   if u.role<>'Admin' or p.status<>'Approved' or p.printed_status<>'Pending' then raise exception 'Access denied'; end if;
   if not exists(select 1 from public.paper_actions where paper_id=pid and actor_id=actor and version=v and action='Viewed' and created_at>=p.updated_at) then raise exception 'Open the approved version first'; end if;
   update public.papers set printed_status='Printed',updated_at=now() where id=pid; event:='Printed';
  else raise exception 'Unknown operation'; end if;
 end if;
 if operation in ('submit','resubmit') then
  fid:=(payload->>'file_id')::uuid;
  insert into public.paper_files(id,paper_id,version,stored_name,original_name,mime_type,file_size) values(fid,pid,v,fid::text||'.enc',payload->>'original_name',payload->>'mime_type',(payload->>'file_size')::integer);
 end if;
 insert into public.paper_actions(paper_id,actor_id,actor_role,action,feedback,version) values(pid,actor,u.role,event,note,v);
 insert into public.action_logs(user_id,paper_id,action_type,description) values(actor,pid,event,'Version '||v);
 return jsonb_build_object('paper_id',pid,'version',v);
end $$;
revoke all on function public.sepms_workflow(uuid,text,jsonb) from public,anon,authenticated;
grant execute on function public.sepms_workflow(uuid,text,jsonb) to service_role;
commit;
