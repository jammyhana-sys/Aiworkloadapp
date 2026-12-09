-- v401: ข้อมูลเงินเดือนรายพนักงาน (ลับ) สำหรับระบบ Promotion — ตารางแยกจากข้อมูลพนักงาน
-- รันใน Supabase > SQL Editor หนึ่งครั้ง (หลัง supabase_update_hub83.sql) — รันซ้ำได้
-- สิทธิ์: อ่าน/นำเข้า/แก้ไข/ลบ ได้เฉพาะผู้มีสิทธิ์จัดการ (manage) และขอบเขตข้อมูลทั้งหมด (promo_scope_all)
--         ผู้อนุมัติและผู้ใช้อื่นอ่านไม่ได้แม้อยู่ในขอบเขต

create table if not exists public.promo_salary (
  emp_id text primary key,
  data jsonb not null,          -- {salary, posAl, other, eff}
  file text,
  updated_at timestamptz not null default now()
);
alter table public.promo_salary enable row level security;
drop policy if exists promo_salary_sel on public.promo_salary;
create policy promo_salary_sel on public.promo_salary for select to authenticated
  using (public.can_promo('manage') and public.promo_scope_all());
drop policy if exists promo_salary_ins on public.promo_salary;
create policy promo_salary_ins on public.promo_salary for insert to authenticated
  with check (public.can_promo('manage') and public.promo_scope_all());
drop policy if exists promo_salary_upd on public.promo_salary;
create policy promo_salary_upd on public.promo_salary for update to authenticated
  using (public.can_promo('manage') and public.promo_scope_all()) with check (public.can_promo('manage') and public.promo_scope_all());
drop policy if exists promo_salary_del on public.promo_salary;
create policy promo_salary_del on public.promo_salary for delete to authenticated
  using (public.can_promo('manage') and public.promo_scope_all());
revoke all on public.promo_salary from anon;
grant select, insert, update, delete on public.promo_salary to authenticated;

select count(*) as salary_rows from public.promo_salary;
