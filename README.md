# SEPMS 2.0.1 — Cloud Edition

A cloud migration of the Secure Examination Paper Management System (SEPMS), originally developed as a UNITEN cyber security degree FYP using PHP, MySQL and XAMPP. The original logo and four-role workflow are retained. The PHP application has been ported to vanilla JavaScript, Vercel Node.js functions, Supabase Auth, PostgreSQL, and private Supabase Storage. No old database rows, test passwords, PHP configuration, encrypted files, or Git history are included.

**Status:** deployment candidate for a fictional-data portfolio demonstration, not an independently audited institutional system. Seven automated tests pass locally; the live SQL migration, Supabase authentication and storage, and full four-account workflow must still be tested on your own deployment.

## V2.0.1 performance update

Parallel dashboard and paper-detail reads, processing labels and duplicate-action protection, immediate account status updates only after successful server writes followed by reconciliation, and Vercel Functions configured for Singapore (`sin1`). Existing deployments need only a source update and redeployment; do not rerun SQL or change environment variables. Live response times still need to be measured.

## 1. Create a new Supabase project

1. Open https://supabase.com/dashboard and create a NEW project called `sepms-cloud`. Do not reuse the database of your other website. Singapore is a sensible region for Malaysia if offered. Choose a strong database password and store it privately.
2. Open SQL Editor > New query. Open `supabase/schema.sql` from this folder, copy all of its contents into the editor and run it once. This creates the six tables, server-only permissions, auth trigger, workflow function and private `exam-papers` bucket. Do not import the old MySQL dump.
3. Go to Authentication > Providers > Email. Enable Email, keep email confirmation enabled for genuine accounts, and set the minimum password length to 12 if available. Configure email delivery and rate limits as needed. If you use fictional addresses, create and auto-confirm them manually in the Auth dashboard instead of switching off confirmation on a public deployment.
4. Go to Authentication > Users > Add user. Create your own administrator account with a strong unique password and verified email. Select auto-confirm if you control the address and are creating it manually. In SQL Editor, open `supabase/bootstrap-admin.sql`, replace the sample email with your new account's exact email address and run it. Verify the returned row shows `Admin`, `approved`, `active`. Never promote a public sign-up you do not control.
5. From project Connect or Settings > API Keys, obtain the Project URL, Publishable key (`sb_publishable_...`) and Secret key (`sb_secret_...`). Legacy anon/service_role keys are also accepted. Keep secret keys and database passwords out of GitHub and chat.

## 2. Create a private GitHub repository

1. Open https://github.com/new. Repository name: `sepms-cloud`. Choose Private. Create the repository empty.
2. Extract this ZIP. Open the `sepms-cloud` folder in VS Code. Open its terminal and run:

```sh
git init
git add .
git commit -m "Migrate SEPMS to cloud architecture"
git branch -M main
git remote add origin https://github.com/YOUR_USERNAME/sepms-cloud.git
git push -u origin main
```

Alternatively upload the extracted folder's contents using GitHub's Add file > Upload files or GitHub Desktop. Ensure `api`, `lib`, `public`, `supabase`, `package.json`, `build.mjs`, `vercel.json` and `.gitignore` are at repository root, not nested inside an extra folder. Do not upload the original archive/report or `.env` files.

## 3. Deploy with Vercel

1. Open https://vercel.com/new, connect GitHub, import `sepms-cloud` and select **Other** as the framework preset. Root directory is repository root. Node.js 22.x. Build command: `npm run build`. Output directory: `dist`. These are also set by `vercel.json`.
2. Before deploying, add these environment variables in Vercel Project Settings > Environment Variables (Production and any deliberately used test environment):

| Name | Value |
|---|---|
| SUPABASE_URL | Project URL from Supabase |
| SUPABASE_PUBLIC_KEY | Publishable key (or legacy anon key) |
| SUPABASE_SECRET_KEY | Secret key (or legacy service_role key), server only |
| SEPMS_MASTER_KEY | 64 random hexadecimal characters, server only |

Generate the encryption key on your own computer, not in a public website or chat. In Windows PowerShell:

```powershell
$b = New-Object byte[] 32
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
$rng.GetBytes($b)
-join ($b | ForEach-Object { $_.ToString('x2') })
$rng.Dispose()
```

Store a protected backup of that key separately. Losing it makes existing documents unreadable. Changing it without re-encrypting all stored versions will also make them unreadable. Never prefix server variables with `VITE_` or `NEXT_PUBLIC_`.

3. Click Deploy. Use your generated `https://...vercel.app` address. In Supabase Authentication > URL Configuration, set Site URL to the exact production URL and add the exact production URL as a redirect URL as needed. Do not use wildcard redirect URLs for the public deployment. Redeploy if you changed environment variables after a build.
4. Test Admin login. Register fictional Lecturer, Moderator and HOD accounts (using verified mailboxes you own, or create and auto-confirm manually in Auth). Approve them in Admin > Users. Use the same college for all three for your first test. Create a fictional subject and assign the Moderator. The website runs in the cloud; your laptop need not stay on.

## 4. Smoke test

Use only fictional materials. Open separate browser profiles for the four roles.

- Register a new account; pending account cannot sign in; Admin approves; approved account can sign in. Block a test account and verify its existing session loses access on the next API request.
- Admin creates a subject assigned to an active Moderator in the same college.
- Lecturer submits a PDF (and a DOCX separately), up to 3 MiB. Check Storage shows random `.enc` files in the private bucket, not plaintext. Try a renamed TXT, an oversized file and a wrong extension: all must be rejected.
- Assigned Moderator opens the current file; attempt approval without opening first, then open it and approve. HOD of another college cannot see the paper. Same-college HOD opens it and rejects with feedback. Rejection without feedback must fail.
- Lecturer resubmits; version increments, old metadata/history retained, paper returns to Moderator even after HOD rejection. Moderator and HOD approve current version. Admin opens approved file and confirms actual printing. Admin cannot open unapproved files.
- Verify audit log and reporting pages; user data is isolated, no direct anon/authenticated queries to application tables or Storage. A second Lecturer must not see the first Lecturer's paper. Try direct API requests with another paper ID and no session.
- Verify logout, stale-version rejection, HTTPS, mobile view, and browser console. Supabase SQL and Vercel logs are useful for debugging; never share secret values or confidential exam content.

## Features and changes versus original

- Email/password authentication via Supabase Auth; accounts approved by Admin. No public Admin registration. One-hour session, HttpOnly Secure SameSite cookie; exact same-origin POST check. Re-login after expiry. Supabase's Auth rate limits apply; custom monitoring and CAPTCHA are recommended before any public open registration.
- Role- and record-level checks on every API request; privileged access server-only, no browser access to application tables or ciphertext bucket. SQL transactions enforce transitions and record audit events; old paper versions retained. Account blocking/deactivation replaces hard deletion to preserve accountability. Subject creation and deactivation included; reassignment/reactivation not included in this version.
- AES-256-GCM (integrity/authentication), random salt and IV, HKDF per-file derived key and file identity bound as associated data. No shared manual decryption passphrase; server manages keys. This is server-side encryption, not end-to-end encryption. A compromised server/master key can expose papers. Manual recovery procedures and key rotation are not implemented.
- All resubmissions require moderation, including after HOD rejection, unlike original direct-to-HOD route. This prevents unmoderated changes from receiving final approval.
- PDF preview/download; DOCX download for review in trusted local office software. Browser printing remains manual, confirmed by Admin. A view event records release of the file, not proof of reading it or printing it. No attempt is made to prevent screenshots or authorised users saving a copy.
- 3 MiB cap instead of original 20 MB: JSON/base64 transfer must fit the default Vercel request and response payload limits. Larger-file support will need a redesigned upload/download protocol. File checks include PDF header/trailer and DOCX ZIP directory structure; not full semantic validation or malware scanning.
- Responsive dashboards, search, visible version history, audit logs and approved-paper summary by college. Dashboard shows up to 500 visible papers/accounts/subjects and latest 250 audit entries; report reflects those loaded records. No automatic notifications, MFA, password recovery UI, advanced analytics, external SSO, backup scheduler or malware scanner yet.
- No old MySQL records or encrypted files migrated. Import would require a separate mapping process, original decryption keys and a carefully tested decrypt/re-encrypt migration. Keep original project offline as version 1.0.
- Storage upload occurs before SQL workflow commit; interrupted or rejected commits may leave encrypted orphan objects. Reconcile unused file IDs with `paper_files` before deletion. Back up database, Storage and encryption key separately, and test recovery. Limit public access and perform external security testing before real use.

## Local verification

No dependencies required for build and automated tests. Node.js 22:

```sh
npm test
npm run build
```

The static build is in `dist`. For actual API testing use Vercel deployment (or Vercel CLI with a correctly configured HTTPS development proxy). The strict cookie/origin checks intentionally do not support ordinary HTTP localhost. The automated API tests mock Supabase; they do not validate real SQL, storage or auth integration.

## Platform docs
- https://vercel.com/docs/git
- https://vercel.com/docs/functions/limitations
- https://vercel.com/docs/environment-variables
- https://supabase.com/docs/guides/getting-started/api-keys
- https://supabase.com/docs/guides/auth/managing-user-data
- https://supabase.com/docs/guides/storage/buckets/fundamentals
