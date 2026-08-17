# SecurityWebapp

A security-focused ASP.NET Core 10 full-stack application: MVC + Razor Pages UI, REST
APIs, SignalR real-time messaging, and PostgreSQL persistence, built around a
role-based authorization model with JWT access tokens and rotating refresh tokens.

The point of the project is the security posture rather than the CRUD surface — crypto
agility, audit logging, abuse resistance, and a TLS-first stance on post-quantum key
exchange.

## Stack

| Concern | Choice |
|---|---|
| Runtime | .NET 10 (`net10.0`) |
| Web | ASP.NET Core MVC, Razor Pages, Web API |
| Real-time | SignalR (`Hubs/NotificationsHub.cs`) |
| Authentication | ASP.NET Core Identity (cookie) + JWT Bearer |
| Authorization | Role-based policies — `Admin`, `User`, `Security` |
| Data | EF Core 10 + Npgsql on PostgreSQL |
| Key management | Data Protection keys persisted to the database |

## Security controls

- **Transport** — HSTS (1 year, preload, subdomains), forwarded-header handling for
  reverse-proxy deployments, and optional enforcement of hybrid post-quantum TLS groups
  (`X25519MLKEM768`) on forwarded requests.
- **Cookies and tokens** — `HttpOnly`, `SameSite=Strict`, `SecurePolicy=Always`,
  15-minute access tokens, 14-day rotating refresh tokens.
- **Crypto agility** — JWT signing runs off a key ring with a key id and an accepted
  algorithm list, so keys rotate without invalidating in-flight tokens.
- **Abuse resistance** — rate limiter on the auth path at 5 requests/minute/IP, plus
  Identity lockout settings.
- **Audit** — security event logging with alerting, and runtime crypto visibility at
  `GET /api/securityaudit/runtime-crypto` for `Admin` and `Security`.

### No secrets in this repository

`Jwt:SigningKey`, `Jwt:KeyRing:0:Secret`, and the seed account passwords are
deliberately empty in the committed config. `JwtKeyMaterial` requires at least 32 bytes
and throws at startup if they are missing, so a misconfigured deployment fails fast
instead of signing tokens with a known key.

Supply them locally with user secrets:

```bash
dotnet user-secrets set "Jwt:KeyRing:0:Secret" "<32+ byte random value>" --project src/SecurityWebapp
```

Outside Development, use environment variables (`Jwt__KeyRing__0__Secret`).

## Roles

| Role | Capability |
|---|---|
| `Admin` | Full CRUD plus user and role administration |
| `User` | Create and read work data |
| `Security` | Audit trail and security runtime visibility |

## Running locally

PostgreSQL on `localhost:5432` is required:

```bash
docker run --name securitywebapp-pg -e POSTGRES_PASSWORD=postgres -e POSTGRES_DB=security_webapp_dev -p 5432:5432 -d postgres:16
```

Apply migrations and run:

```bash
dotnet ef database update --project src/SecurityWebapp/SecurityWebapp.csproj --startup-project src/SecurityWebapp/SecurityWebapp.csproj
```

```bash
dotnet run --project src/SecurityWebapp
```

The app listens on `https://localhost:7294` and `http://localhost:5071`. Port 5432 is
PostgreSQL's TCP port, not a web page.

## Documentation

- **[WEBAPP_DETAILED_REPORT.md](WEBAPP_DETAILED_REPORT.md)** — full technical report:
  runtime architecture, middleware pipeline, auth and authorization model, endpoint
  catalog, data model, security controls, known gaps.
- **[PQC_TLS_EDGE_GUIDE.md](PQC_TLS_EDGE_GUIDE.md)** — hybrid post-quantum TLS at the
  edge: rationale, settings, rollout sequence, reverse-proxy configuration.

## License

MIT — see [LICENSE](LICENSE).
