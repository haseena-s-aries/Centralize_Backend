# Local test Admin (Development + localhost only)

Employee code `AG00009999` (form: prefix `AG0000` + `9999`), role Admin, name "Local Test Admin".
Stateless: no database row, no HR/employee lookup, no external calls.

## Set up (once per machine)
```bash
cd Centralize_Backend
dotnet user-secrets set "LocalTestAuth:Password" "<choose a password>"
```
Run with `ASPNETCORE_ENVIRONMENT=Development` and open the app on `http://localhost:<port>`.

## What guards it (all enforced in the API)
- Environment must be `Development`; `LocalTestAuth:Enabled` true; password present (User Secrets only).
- Connection must be loopback and Host / Origin / Referer must be localhost / 127.0.0.1 / ::1.
- Otherwise `AG00009999` is treated like any unknown code: 401 "Invalid credentials".
- A test token/cookie is refused (401) whenever the gate is closed, so a Production build on localhost rejects it.

## Isolation
Requests carrying a test token never reach controllers/DB. They are answered from `LocalTest/testdata.json`
(`"GET /auth/pending-users": [...]`, `*` matches one path segment). Missing GET => 404, any write => 403.
Add fixtures there for more Admin screens.

Non-secret settings: `appsettings.LocalTest.json`. Both it and `LocalTest/` are excluded from publish.
