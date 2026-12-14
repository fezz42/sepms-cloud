-- First create your own verified user in Authentication > Users > Add user.
-- Replace the example email with the same address (never use a demo/shared password).
-- Run once in the SQL Editor after schema.sql. This must update exactly ONE row.
update public.users
set full_name='SEPMS Administrator', role='Admin', college=null, registration='approved', status='active'
where email='replace-with-your-email@example.com'
returning id,email,role,registration,status;
