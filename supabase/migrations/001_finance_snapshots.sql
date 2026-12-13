-- Soares Financeiro: snapshots privados e controle de revisões.
-- Aplicar somente no projeto Supabase dedicado ao aplicativo.
begin;
create table public.finance_snapshots (
  user_id uuid not null references auth.users(id) on delete cascade,
  revision bigint not null check (revision > 0),
  payload jsonb not null check (jsonb_typeof(payload) = 'object' and payload->>'version' = '1' and octet_length(payload::text) <= 2000000),
  created_at timestamptz not null default now(),
  primary key (user_id, revision)
);
alter table public.finance_snapshots enable row level security;
revoke all on public.finance_snapshots from public, anon, authenticated;
grant select, insert on public.finance_snapshots to authenticated;
create policy finance_read_own on public.finance_snapshots for select to authenticated using ((select auth.uid()) = user_id);
create policy finance_insert_own on public.finance_snapshots for insert to authenticated with check ((select auth.uid()) = user_id);

-- Cada escrita gera uma revisão imutável. Revisões concorrentes não
-- substituem os dados existentes. O cliente deve tratar conflitos.
create function public.finance_save(p_expected_revision bigint, p_payload jsonb)
returns bigint
language plpgsql security invoker set search_path = ''
as $$
declare
  v_user uuid := auth.uid();
  v_current bigint;
  v_new bigint;
begin
  if v_user is null then raise exception 'Authentication required' using errcode = '42501'; end if;
  if p_expected_revision is null or p_expected_revision < 0 or p_payload is null
     or jsonb_typeof(p_payload) <> 'object'
     or p_payload->>'version' is distinct from '1'
     or jsonb_typeof(p_payload->'months') is distinct from 'object'
     or jsonb_typeof(p_payload->'sales') is distinct from 'array'
     or jsonb_typeof(p_payload->'catalog') is distinct from 'array'
     or octet_length(p_payload::text) > 2000000 then
    raise exception 'Invalid financial data' using errcode = '22023';
  end if;
  select coalesce(max(revision),0) into v_current
    from public.finance_snapshots where user_id = v_user;
  if v_current <> p_expected_revision then
    raise exception 'Revision conflict' using errcode = '40001';
  end if;
  insert into public.finance_snapshots(user_id,revision,payload)
    values(v_user,v_current+1,p_payload)
    on conflict (user_id,revision) do nothing returning revision into v_new;
  if v_new is null then
    raise exception 'Revision conflict' using errcode = '40001';
  end if;
  return v_new;
end;
$$;
revoke all on function public.finance_save(bigint,jsonb) from public, anon, authenticated;
grant execute on function public.finance_save(bigint,jsonb) to authenticated;
commit;
