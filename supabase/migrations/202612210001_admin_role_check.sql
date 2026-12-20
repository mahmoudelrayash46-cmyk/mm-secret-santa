-- M&M Secret Santa: expose a safe admin-role check to signed-in clients
create or replace function public.is_mm_admin()
returns boolean
language sql
stable
security definer
set search_path = pg_catalog, public
as $$
  select exists (
    select 1
    from public.admin_allowlist a
    where a.user_id = auth.uid()
  );
$$;

revoke all on function public.is_mm_admin() from public, anon;
grant execute on function public.is_mm_admin() to authenticated;
