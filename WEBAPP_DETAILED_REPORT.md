# SecurityWebapp Complete Technical Report

## 1. Executive Summary

`SecurityWebapp` is an ASP.NET Core 10 full-stack security-focused web application that combines:

- MVC + Razor Pages UI
- REST APIs
- SignalR real-time messaging
- ASP.NET Core Identity + role-based authorization
- JWT access tokens + rotating refresh tokens
- PostgreSQL persistence (EF Core + Npgsql)
- Audit logging, alerting, and runtime crypto/PQC verification

The system currently implements three roles with enforced privilege boundaries:

- `Admin`: full create/read/update/delete + user/role administration
- `User`: create/read work data
- `Security`: audit and security runtime visibility

## 2. Technology Stack

- Runtime: `.NET 10` (`net10.0`)
- Web: `ASP.NET Core MVC`, `Razor Pages`, `Web API`
- Real-time: `SignalR`
- Authentication: `ASP.NET Core Identity` (cookie) + `JWT Bearer`
- Authorization: role-based policies (`Admin`, `User`, `Security`)
- Data access: `Entity Framework Core 10`
- Database: `PostgreSQL` (`Npgsql.EntityFrameworkCore.PostgreSQL`)
- Security support:
- `Microsoft.AspNetCore.Authentication.JwtBearer`
- `Microsoft.AspNetCore.DataProtection.EntityFrameworkCore`
- HSTS, CSP, cookie hardening, rate limiting, forwarded headers

Reference: `src/SecurityWebapp/SecurityWebapp.csproj`

## 3. Solution Structure

- Solution: `SecurityWebapp.sln`
- Application: `src/SecurityWebapp`
- Main startup: `src/SecurityWebapp/Program.cs`
- Data context: `src/SecurityWebapp/Data/ApplicationDbContext.cs`
- Seed logic: `src/SecurityWebapp/Data/SeedData.cs`
- API controllers: `src/SecurityWebapp/Controllers/Api`
- MVC controllers: `src/SecurityWebapp/Controllers`
- Security services: `src/SecurityWebapp/Services`
- Models: `src/SecurityWebapp/Models`
- SignalR hub: `src/SecurityWebapp/Hubs/NotificationsHub.cs`
- Security views: `src/SecurityWebapp/Views/Security`
- Work item views: `src/SecurityWebapp/Views/WorkItems`

## 4. Runtime Architecture

### 4.1 Service Registration

`Program.cs` configures:

- `ApplicationDbContext` with PostgreSQL connection
- ASP.NET Core Identity with roles and hardened password/lockout settings
- Data Protection key persistence to DB (`DataProtectionKeys`)
- Forwarded headers handling for reverse-proxy deployments
- HSTS (1 year, preload, include subdomains)
- Cookie security:
- `HttpOnly = true`
- `SecurePolicy = Always`
- `SameSite = Strict`
- Expiration `60 minutes`, sliding enabled
- Rate limiter policy `auth`: `5 requests/minute/IP`
- JWT configuration + key ring materialization (`JwtKeyMaterial`)
- Authorization policies for role boundaries
- SignalR hub and MVC/Razor/API endpoints

### 4.2 Middleware Pipeline

Current order:

1. `UseForwardedHeaders`
2. `PqcTlsEnforcementMiddleware`
3. `UseHttpsRedirection`
4. `UseRouting`
5. `UseRateLimiter`
6. Security-header middleware (`CSP`, `X-Frame-Options`, etc.)
7. `UseAuthentication`
8. `UseAuthorization`
9. Endpoint maps (`MapControllers`, `MapHub`, MVC route, Razor pages)

## 5. Authentication and Identity Model

### 5.1 Auth Types

- Cookie auth for MVC + Razor Pages (Identity UI)
- JWT bearer auth for API endpoints

### 5.2 Identity Security Settings

Configured in `Program.cs`:

- Confirmed account required
- Password policy:
- minimum length `12`
- uppercase/lowercase/digit/non-alphanumeric required
- Lockout:
- max failures: `5`
- lockout duration: `10 minutes`

### 5.3 API Login Flow (`POST /api/auth/login`)

1. Find user by email
2. Require confirmed email
3. Validate password with lockout support
4. Enforce 2FA for `Admin` and `Security` roles
5. Issue JWT access token
6. Issue refresh token (DB hashed)
7. Set refresh cookie (`HttpOnly`, `Secure`, `SameSite=Strict`, path `/api/auth`)
8. Audit event logged

### 5.4 JWT Design

Implemented via `JwtTokenService` + `JwtKeyMaterial`:

- Claims: `sub`, `jti`, `nameidentifier`, `email`, `name`, role claims
- `kid` header set from active key id
- Access token lifetime from `Jwt:AccessTokenMinutes` (default `15`)
- Validation supports key ring and accepted algorithms list
- Clock skew: `1 minute`

### 5.5 Refresh Token Design

Implemented via `RefreshTokenService`:

- Random 64-byte token value, base64url encoded
- Only SHA-256 hash stored in DB (`TokenHash`)
- Rotation on refresh (`POST /api/auth/refresh`)
- Revocation supported (`POST /api/auth/revoke`)
- IP metadata stored for create/revoke actions

## 6. Authorization Model

### 6.1 Roles

Defined in `src/SecurityWebapp/Security/AppRoles.cs`:

- `Admin`
- `User`
- `Security`

### 6.2 Policies

Defined in `src/SecurityWebapp/Security/AppPolicies.cs`:

- `CanAddAndRead`: `Admin` or `User`
- `CanModifyAndDelete`: `Admin`
- `CanViewAudit`: `Admin` or `Security`

### 6.3 Effective Permission Matrix

- `Admin`
- Create users: yes
- Assign roles: yes
- Work items create/read/update/delete: yes
- Audit APIs and security dashboards: yes
- Crypto runtime API/UI: yes

- `User`
- Create users: no
- Assign roles: no
- Work items create/read: yes
- Work items update/delete: no
- Audit APIs and security dashboards: no

- `Security`
- Create users: no
- Assign roles: no
- Work item CRUD: no
- Audit APIs and security dashboards: yes

### 6.4 Admin-Only User Creation

Enforced in two places:

- API registration endpoint is policy-protected:
- `POST /api/auth/register` requires `CanModifyAndDelete` (`Admin`)
- Identity UI registration page restricted:
- Razor Pages convention authorizes `/Identity/Account/Register` with policy `AdminOnly`

References:

- `src/SecurityWebapp/Controllers/Api/AuthController.cs`
- `src/SecurityWebapp/Program.cs`

## 7. Endpoint Catalog

## 7.1 API Endpoints

### Auth (`/api/auth`)

- `POST /api/auth/register` (Admin only)
- Creates a new user and assigns default `User` role
- Sends email confirmation link via `IEmailSender`

- `POST /api/auth/login`
- Returns access token + refresh lifetime; sets refresh cookie

- `GET /api/auth/me` (JWT required)
- Returns current user identity + roles

- `POST /api/auth/refresh`
- Rotates refresh token and returns new access token

- `POST /api/auth/revoke` (JWT required)
- Revokes refresh token

- `POST /api/auth/assign-role` (Admin only)
- Adds `Admin`/`User`/`Security` role to a target user

### Secure Data (`/api/securedata`)

- `GET /api/securedata/secret` (`CanAddAndRead`)
- `GET /api/securedata/admin` (`CanModifyAndDelete`)

### Work Items (`/api/workitems`)

- `GET /api/workitems` (`CanAddAndRead`)
- `GET /api/workitems/{id}` (`CanAddAndRead`)
- `POST /api/workitems` (`CanAddAndRead`)
- `PUT /api/workitems/{id}` (`CanModifyAndDelete`)
- `DELETE /api/workitems/{id}` (`CanModifyAndDelete`)

### Security Audit (`/api/securityaudit`)

- `GET /api/securityaudit/recent` (`CanViewAudit`)
- `GET /api/securityaudit/recent-by-user` (`CanViewAudit`)
- `GET /api/securityaudit/runtime-crypto` (`CanViewAudit`)
- Returns active JWT `kid`, accepted algorithms, observed PQC/TLS header and related runtime checks

## 7.2 MVC Pages and Routes

- `/` -> `Home/Index`
- `/Home/Privacy`
- `/Home/Chat` (authenticated)
- `/WorkItems/*` (`CanAddAndRead` with admin-only edit/delete actions)
- `/Security/UserActivity` (`CanViewAudit`)
- `/Security/CryptoRuntime` (`CanViewAudit`)
- Identity pages in `/Identity/*` (Register restricted to Admin)

## 7.3 SignalR

- Hub route: `/hubs/notifications`
- Hub class: `NotificationsHub`
- Authorization: authenticated users only
- Method: `SendMessage(string message)` -> broadcasts `ReceiveMessage(user, message, sentAt)`

## 8. UI Behavior by Role

Navigation logic in `src/SecurityWebapp/Views/Shared/_Layout.cshtml`:

- Authenticated `Admin` or `User` sees `Work Items`
- Any authenticated user sees `Secure Chat`
- `Admin` or `Security` sees:
- `User Activity`
- `Crypto Runtime`

Work item UI behavior:

- Create is available to `Admin` + `User`
- Edit/Delete buttons shown only to `Admin`

Security UI:

- `User Activity` page shows per-user action counts and detailed audit timeline
- `Crypto Runtime` page shows JWT and PQC runtime verification values from current request context

## 9. Data Model and Database

## 9.1 Provider and Connection

- EF provider: PostgreSQL (`UseNpgsql`)
- Default production-like connection (`appsettings.json`):
- database `security_webapp`
- `SSL Mode=Require;Trust Server Certificate=true`
- Development connection (`appsettings.Development.json`):
- database `security_webapp_dev`

## 9.2 Application Tables

- `WorkItems`
- business records for CRUD module
- indexed by `CreatedAt`

- `AuditLogs`
- security and activity event journal
- indexed by `OccurredAt`, `UserId`

- `RefreshTokens`
- hashed refresh token records + lifecycle metadata
- unique index on `TokenHash`
- index on `UserId`

- `DataProtectionKeys`
- ASP.NET Data Protection key ring persistence

### Identity tables

Standard ASP.NET Identity tables are present (`AspNetUsers`, `AspNetRoles`, etc.).

## 9.3 Migrations

Current migrations:

- `20260209160831_InitialPostgres`
- `20260211165621_AddHighImpactSecurity`

Reference folder: `src/SecurityWebapp/Migrations`

## 10. Security Controls Implemented

### 10.1 HTTP and Browser Security

Per-request headers set in middleware:

- `X-Content-Type-Options: nosniff`
- `X-Frame-Options: DENY`
- `Referrer-Policy: no-referrer`
- `Permissions-Policy` denies camera/mic/geolocation
- Content Security Policy with strict `self` defaults and `object-src 'none'`

### 10.2 Transport Security

- HTTPS redirection enabled
- HSTS in non-development environments
- Forwarded headers accepted for proxy scenarios

### 10.3 Abuse Resistance

- Rate limiter on auth controller traffic (`5/min/IP`)

### 10.4 Audit and Alerting

- Audit entries generated for auth, role, work-item, and security-view events
- High-risk actions trigger alert email logic
- Alerts currently dispatched via logging sender (`LoggingEmailSender`), not external SMTP/API provider

### 10.5 Cookie and Token Hardening

- Cookies are secure, HTTP-only, strict same-site
- Refresh token plaintext not persisted
- JWT key-id and algorithm constraints support crypto agility

## 11. Crypto Agility and PQC TLS-First Posture

### 11.1 JWT Crypto Agility

Config supports key rotation and algorithm control:

- `Jwt:KeyRing[]` entries with `KeyId`, `Secret`, `Algorithm`, `IsActive`
- `Jwt:ActiveKeyId` determines active signer
- `Jwt:AcceptedAlgorithms` constrains validator
- Runtime exposes active `kid` and accepted alg list

### 11.2 PQC TLS-First Enforcement

`PqcTlsEnforcementMiddleware` can require reverse proxy supplied hybrid negotiation evidence:

- Checks forwarded proto is HTTPS (if enabled)
- Requires configured negotiation header (default `X-Tls-Kem`)
- Allows only configured hybrid groups
- Example configured groups:
- `X25519MLKEM768`
- `X25519Kyber768Draft00`

Config section: `PqcTls` in `appsettings*.json`

### 11.3 Runtime Verification Surfaces

For admin/security verification in runtime:

- API: `GET /api/securityaudit/runtime-crypto`
- UI: `/Security/CryptoRuntime`

These show:

- active JWT key id
- accepted JWT algorithms
- observed PQC header name/value
- allowed group match status
- forwarded proto and HTTPS status
- whether PQC enforcement is currently effective

## 12. Startup Seeding and Default Accounts

`SeedData.InitializeAsync` performs:

- DB migrations at startup in development
- Role creation for `Admin`, `User`, `Security`
- Optional seeded accounts from config:
- `SeedAdmin:Email` / `SeedAdmin:Password`
- `SeedSecurity:Email` / `SeedSecurity:Password`

Emails default to `admin@example.com` and `security@example.com` in
`appsettings.Development.json`. The passwords are intentionally empty there and
must be supplied through user secrets, so no usable credential is committed:

```bash
dotnet user-secrets set "SeedAdmin:Password" "<a strong password>" --project src/SecurityWebapp
```

The same applies to `Jwt:SigningKey` and `Jwt:KeyRing:0:Secret`, which are also
empty in `appsettings.json`. `JwtKeyMaterial` requires at least 32 bytes and
throws at startup if either is missing, so a misconfigured deployment fails
fast rather than signing tokens with a known key. Outside Development, supply
them as environment variables (`Jwt__KeyRing__0__Secret`).

## 13. Local Runbook

## 13.1 Start PostgreSQL

Your app expects PostgreSQL on `localhost:5432`. If not running, `dotnet run` will fail with connection refused.

Option A: local PostgreSQL service

- ensure service is running
- ensure user/password/database match `appsettings.Development.json`

Option B: Docker quick start

```powershell
docker run --name securitywebapp-pg \
  -e POSTGRES_PASSWORD=postgres \
  -e POSTGRES_DB=security_webapp_dev \
  -p 5432:5432 -d postgres:16
```

## 13.2 Apply Migrations

```powershell
dotnet ef database update --project src/SecurityWebapp/SecurityWebapp.csproj --startup-project src/SecurityWebapp/SecurityWebapp.csproj
```

## 13.3 Run Application

```powershell
dotnet run --project src/SecurityWebapp
```

Default launch URLs (`launchSettings.json`):

- `https://localhost:7294`
- `http://localhost:5071`

Important:

- `localhost:5432` is PostgreSQL TCP port, not a browser web page.
- Open browser at app URL above, not DB port.

## 14. Operational Verification Checklist

- `dotnet build src/SecurityWebapp/SecurityWebapp.csproj` succeeds
- Can sign in with seeded admin/security account
- `Admin` can call `POST /api/auth/register` and create users
- `User` cannot access admin-only endpoints
- `Security` can access `/Security/UserActivity` and `/Security/CryptoRuntime`
- `GET /api/securityaudit/runtime-crypto` returns runtime status for Admin/Security
- `WorkItems` UI enforces create/read for `User` and edit/delete for `Admin`

## 15. Known Gaps and Production Hardening Priorities

Current high-impact next steps:

1. Replace `LoggingEmailSender` with real email delivery provider.
2. Move secrets (`JWT keys`, DB passwords, seed passwords) out of config files into secure secret management.
3. Enforce `PqcTls:EnforceHybridOnForwardedRequests=true` only behind trusted proxy that sets verified headers.
4. Add explicit trusted proxy IP restrictions for forwarded headers in production.
5. Add integration tests for role authorization and refresh-token rotation/revocation behavior.
6. Add SIEM export/stream for `AuditLogs` for centralized monitoring.

## 16. Key File Map

- Startup and middleware: `src/SecurityWebapp/Program.cs`
- DB context: `src/SecurityWebapp/Data/ApplicationDbContext.cs`
- Seed logic: `src/SecurityWebapp/Data/SeedData.cs`
- Auth API: `src/SecurityWebapp/Controllers/Api/AuthController.cs`
- Work item API: `src/SecurityWebapp/Controllers/Api/WorkItemsController.cs`
- Security audit API: `src/SecurityWebapp/Controllers/Api/SecurityAuditController.cs`
- MVC work items: `src/SecurityWebapp/Controllers/WorkItemsController.cs`
- Security MVC: `src/SecurityWebapp/Controllers/SecurityController.cs`
- JWT issuer: `src/SecurityWebapp/Services/JwtTokenService.cs`
- JWT key ring material: `src/SecurityWebapp/Services/JwtKeyMaterial.cs`
- Refresh token service: `src/SecurityWebapp/Services/RefreshTokenService.cs`
- Audit service: `src/SecurityWebapp/Services/AuditLogService.cs`
- Security alerts: `src/SecurityWebapp/Services/SecurityAlertService.cs`
- PQC middleware: `src/SecurityWebapp/Services/PqcTlsEnforcementMiddleware.cs`
- Runtime crypto status service: `src/SecurityWebapp/Services/CryptoRuntimeStatusService.cs`
- Security runtime UI: `src/SecurityWebapp/Views/Security/CryptoRuntime.cshtml`
- Activity UI: `src/SecurityWebapp/Views/Security/UserActivity.cshtml`

## 17. Date and Scope

Report generated from current workspace implementation on `2026-02-11`.

This report reflects code-level behavior present in the project files listed above.
