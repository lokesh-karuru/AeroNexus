-- Run after schema.sql. Roles are never sourced from user_metadata.
create table public.account_access (
 user_id uuid primary key references auth.users(id) on delete cascade,
 role text not null default 'user' check (role in ('user','admin')),
 suspended boolean not null default false
);
alter table public.account_access enable row level security;
revoke all on public.account_access from public, anon, authenticated;
grant all on public.account_access to service_role;
insert into public.account_access(user_id) select id from auth.users on conflict do nothing;
create function public.create_default_access() returns trigger language plpgsql security definer set search_path='' as $$
begin insert into public.account_access(user_id,role) values(new.id,'user'); return new; end; $$;
revoke all on function public.create_default_access() from public;
create trigger default_user_access after insert on auth.users for each row execute function public.create_default_access();
create table public.admin_audit (
 id bigint generated always as identity primary key,
 actor uuid references auth.users(id) on delete set null,
 target uuid references auth.users(id) on delete set null,
 action text not null,
 created_at timestamptz not null default now()
);
create table public.user_presence (
 user_id uuid primary key references auth.users(id) on delete cascade,
 last_seen timestamptz not null default now()
);
alter table public.admin_audit enable row level security;
alter table public.user_presence enable row level security;
revoke all on public.admin_audit, public.user_presence from public, anon, authenticated;
grant all on public.admin_audit, public.user_presence to service_role;
grant usage, select on sequence public.admin_audit_id_seq to service_role;
create function public.account_is_active() returns boolean language sql stable security definer set search_path='' as $$
 select exists(select 1 from public.account_access where user_id=(select auth.uid()) and not suspended);
$$;
revoke all on function public.account_is_active() from public;
grant execute on function public.account_is_active() to authenticated;
create policy "Active accounts only" on public.profiles as restrictive for all to authenticated using (public.account_is_active()) with check (public.account_is_active());
-- Authoritative Supabase login events, not browser-supplied notifications.
create function public.capture_login() returns trigger language plpgsql security definer set search_path='' as $$
begin
 if new.last_sign_in_at is distinct from old.last_sign_in_at then
  insert into public.admin_audit(actor,target,action) values(new.id,new.id,'user.login');
 end if;
 return new;
end; $$;
revoke all on function public.capture_login() from public;
create trigger capture_user_login after update of last_sign_in_at on auth.users for each row execute function public.capture_login();
create function public.admin_set_suspension(actor_id uuid,target_id uuid,suspend boolean) returns void language plpgsql security definer set search_path='' as $$
begin
 if not exists(select 1 from public.account_access where user_id=actor_id and role='admin' and not suspended) or actor_id=target_id then raise exception 'Denied'; end if;
 -- Protect all admin accounts from this console's suspension operation.
 update public.account_access set suspended=suspend where user_id=target_id and role='user';
 if not found then raise exception 'Account not found or protected'; end if;
 insert into public.admin_audit(actor,target,action) values(actor_id,target_id,case when suspend then 'account.suspend' else 'account.reactivate' end);
end; $$;
revoke all on function public.admin_set_suspension(uuid,uuid,boolean) from public,anon,authenticated;
grant execute on function public.admin_set_suspension(uuid,uuid,boolean) to service_role;
