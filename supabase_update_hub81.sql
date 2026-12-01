-- v373: ธรรมาภิบาลข้อมูล — บันทึกการใช้งาน (Audit log) · ความยินยอม/ประกาศความเป็นส่วนตัว
-- · Audit log: บันทึกการส่งออกข้อมูล และการเปลี่ยนสิทธิ์/ผู้อนุมัติ (ทริกเกอร์ฝั่งฐานข้อมูล — บันทึกได้แม้แก้ผ่าน SQL/แอป) · แก้ไข/ลบไม่ได้ · อ่านได้เฉพาะ Super Admin
-- · ความยินยอม: เก็บว่าใครรับทราบประกาศความเป็นส่วนตัวฉบับไหน เมื่อไร
-- รันใน Supabase > SQL Editor หนึ่งครั้ง (หลัง supabase_update_hub80.sql) — รันซ้ำได้

-- ===== 1) Audit log =====
create table if not exists public.promo_audit (
  id bigserial primary key,
  at timestamptz not null default now(),
  actor text, actor_email text,
  action text not null, target text, detail jsonb not null default '{}'::jsonb
);
create index if not exists promo_audit_at_idx on public.promo_audit (at desc);
create index if not exists promo_audit_action_idx on public.promo_audit (action, at desc);
alter table public.promo_audit enable row level security;
drop policy if exists promo_audit_sel on public.promo_audit;
create policy promo_audit_sel on public.promo_audit for select to authenticated using (public.is_super_admin());
-- ไม่มีนโยบาย insert/update/delete: เขียนได้เฉพาะผ่านฟังก์ชันด้านล่าง/ทริกเกอร์ · แก้ไขหรือลบย้อนหลังไม่ได้
revoke all on public.promo_audit from anon, authenticated;
grant select on public.promo_audit to authenticated;
revoke all on sequence public.promo_audit_id_seq from anon, authenticated;

create or replace function public.promo_audit_add(p_action text, p_target text default null, p_detail jsonb default '{}'::jsonb) returns void
language plpgsql security definer set search_path = public as $$
begin
  if auth.uid() is null then return; end if;
  insert into public.promo_audit (actor, actor_email, action, target, detail)
  values (public.promo_emp_id(), nullif(auth.jwt() ->> 'email', ''), left(coalesce(p_action, ''), 60), left(p_target, 200), coalesce(p_detail, '{}'::jsonb));
end $$;
revoke all on function public.promo_audit_add(text, text, jsonb) from public, anon;
grant execute on function public.promo_audit_add(text, text, jsonb) to authenticated;

-- ทริกเกอร์: การเปลี่ยนสิทธิ์ (module_access) และผู้อนุมัติ (promo_flow_approvers)
create or replace function public.promo_audit_trg() returns trigger
language plpgsql security definer set search_path = public as $$
declare r jsonb; act text;
begin
  if tg_op = 'DELETE' then r := to_jsonb(old); else r := to_jsonb(new); end if;
  if tg_table_name = 'module_access' then
    if coalesce(r ->> 'module', '') <> 'promo' then if tg_op = 'DELETE' then return old; end if; return new; end if;
    act := case tg_op when 'INSERT' then 'perm_grant' when 'UPDATE' then 'perm_change' else 'perm_revoke' end;
    insert into public.promo_audit (actor, actor_email, action, target, detail)
    values (public.promo_emp_id(), nullif(auth.jwt() ->> 'email', ''), act, r ->> 'emp_id',
            jsonb_build_object('perm', r ->> 'perm', 'scope', r -> 'scope'));
  else
    act := case tg_op when 'INSERT' then 'approver_add' when 'UPDATE' then 'approver_change' else 'approver_remove' end;
    insert into public.promo_audit (actor, actor_email, action, target, detail)
    values (public.promo_emp_id(), nullif(auth.jwt() ->> 'email', ''), act, r ->> 'emp_id',
            jsonb_build_object('step_no', r ->> 'step_no', 'scope_key', r ->> 'scope_key'));
  end if;
  if tg_op = 'DELETE' then return old; end if;
  return new;
end $$;
revoke all on function public.promo_audit_trg() from public, anon, authenticated;

drop trigger if exists promo_audit_module_access on public.module_access;
create trigger promo_audit_module_access after insert or update or delete on public.module_access
  for each row execute function public.promo_audit_trg();
drop trigger if exists promo_audit_flow_approvers on public.promo_flow_approvers;
create trigger promo_audit_flow_approvers after insert or update or delete on public.promo_flow_approvers
  for each row execute function public.promo_audit_trg();

-- ===== 2) ความยินยอม / รับทราบประกาศความเป็นส่วนตัว =====
create table if not exists public.promo_privacy_consent (
  emp_id text not null, version text not null, accepted_at timestamptz not null default now(),
  primary key (emp_id, version)
);
alter table public.promo_privacy_consent enable row level security;
drop policy if exists promo_privacy_consent_sel on public.promo_privacy_consent;
create policy promo_privacy_consent_sel on public.promo_privacy_consent for select to authenticated
  using (public.is_super_admin() or emp_id = public.promo_emp_id());
revoke all on public.promo_privacy_consent from anon, authenticated;
grant select on public.promo_privacy_consent to authenticated;

create or replace function public.promo_consent_ok(p_version text) returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.promo_privacy_consent c where c.emp_id = public.promo_emp_id() and c.version = p_version)
$$;
revoke all on function public.promo_consent_ok(text) from public, anon;
grant execute on function public.promo_consent_ok(text) to authenticated;

create or replace function public.promo_consent_add(p_version text) returns void
language plpgsql security definer set search_path = public as $$
declare v text := public.promo_emp_id();
begin
  if v is null then raise exception 'NO_MEMBER'; end if;
  insert into public.promo_privacy_consent (emp_id, version) values (v, left(p_version, 40)) on conflict do nothing;
  perform public.promo_audit_add('privacy_accept', v, jsonb_build_object('version', p_version));
end $$;
revoke all on function public.promo_consent_add(text) from public, anon;
grant execute on function public.promo_consent_add(text) to authenticated;

select (select count(*) from public.promo_audit) as audit_rows, (select count(*) from public.promo_privacy_consent) as consents;
