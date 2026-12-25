-- VENDORA Phase 1. Run once in the Supabase SQL editor.
create type app_role as enum ('shopper','merchant','super_admin','platform_admin','merchant_support','moderator','finance_admin');

create table countries (
  code text primary key, name text not null, dial_code text not null,
  currency text not null, enabled boolean not null default true
);
create table profiles (
  id uuid primary key references auth.users on delete cascade,
  full_name text not null check (char_length(full_name) <= 120),
  phone text check (char_length(phone) <= 30),
  country_code text references countries,
  status text not null default 'active' check (status in ('active','suspended','disabled')),
  created_at timestamptz not null default now()
);
create table user_roles (
  user_id uuid references profiles on delete cascade,
  role app_role not null,
  primary key (user_id, role)
);
create table categories (
  id bigint generated always as identity primary key,
  parent_id bigint references categories,
  name text not null unique, enabled boolean not null default true
);

insert into countries (code,name,dial_code,currency) values
 ('SS','South Sudan','+211','SSP'),('UG','Uganda','+256','UGX'),('KE','Kenya','+254','KES'),
 ('TZ','Tanzania','+255','TZS'),('RW','Rwanda','+250','RWF'),('NG','Nigeria','+234','NGN'),
 ('ZA','South Africa','+27','ZAR');
insert into categories (name) values
 ('Electronics'),('Fashion and Clothing'),('Phones and Accessories'),('Beauty and Personal Care'),
 ('Food and Groceries'),('Home and Furniture'),('Automotive'),('Agriculture'),('Construction Materials'),
 ('Health and Wellness'),('Sports and Fitness'),('Books and Education'),('Services');

create function handle_new_user() returns trigger
language plpgsql security definer set search_path = '' as $$
begin
  insert into public.profiles (id, full_name, phone, country_code)
  values (new.id, coalesce(new.raw_user_meta_data->>'full_name',''),
          new.raw_user_meta_data->>'phone', new.raw_user_meta_data->>'country_code');
  return new;
end $$;
create trigger on_auth_user_created after insert on auth.users
for each row execute function handle_new_user();

alter table countries enable row level security;
alter table profiles enable row level security;
alter table user_roles enable row level security;
alter table categories enable row level security;

revoke all on countries, profiles, user_roles, categories from anon, authenticated;
grant select on countries, categories to anon, authenticated;
grant select on profiles, user_roles to authenticated;
grant update (full_name, phone, country_code) on profiles to authenticated; -- never status
grant insert on user_roles to authenticated;

create policy "public countries" on countries for select using (enabled);
create policy "public categories" on categories for select using (enabled);
create policy "read own profile" on profiles for select using (id = auth.uid());
create policy "edit own profile" on profiles for update
  using (id = auth.uid() and status = 'active') with check (id = auth.uid());
create policy "read own roles" on user_roles for select using (user_id = auth.uid());
-- Public users can only give themselves shopper or merchant, never an admin role.
create policy "add own public role" on user_roles for insert with check (
  user_id = auth.uid() and role in ('shopper','merchant')
  and exists (select 1 from profiles p where p.id = auth.uid() and p.status = 'active'));
