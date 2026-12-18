# Docker deployment

This setup runs the existing FastAPI application on port 8000 and stores its SQLite database in the repository's existing `data` directory. The published port is bound to host loopback (`127.0.0.1`); it is not exposed on public interfaces.

## Prerequisites

- Docker Engine with the Docker Compose plugin (`docker compose`)
- A local checkout of this repository
- For production use: a TLS terminating reverse proxy and a trusted HTTPS origin

## Environment configuration

Compose defaults to production mode. In production, set `AITM_PUBLIC_ORIGIN` to the exact external HTTPS origin (scheme and host, with an optional port and no path), for example `https://sentinel.example`. The application refuses production startup without it. If TLS terminates at a reverse proxy, set `AITM_TRUSTED_PROXY_HOSTS` to the exact proxy address(es) trusted by Uvicorn; configure the proxy to overwrite forwarded headers. Never use `*` for this value.

For local-only use, set `AITM_ENV=development`. This allows HTTP and disables Secure cookies and HSTS, so do not use development mode for a production deployment. There are no default accounts. Provision application users interactively from the host with `python -m module3_hardening.provision_user --role admin`; this initializes missing schema objects and stores the account in `./data/aitm_sentinel.db`.

The mock IdP and lab proxy are not Compose services and their ports (5001 and 5002) are not exposed or published. The mock IdP additionally refuses production startup, requires both `AITM_ENV=development` (or `lab`) and `AITM_MOCK_IDP_ENABLED=1`, and binds only to loopback. For an authorized local demonstration, configure the required synthetic-only values `AITM_MOCK_IDP_USER`, `AITM_MOCK_IDP_PASSWORD`, and `AITM_MOCK_IDP_OTP`; the mock IdP has no built-in credentials. These are separate from application accounts and must never be reused.

PowerShell local development setup:

```powershell
$env:AITM_ENV = "development"
docker compose up --build -d
```

For production, use a protected environment file or deployment secret manager rather than committing values to source control. Set `AITM_ENV=production`, `AITM_PUBLIC_ORIGIN=https://your-trusted-host`, and, when applicable, `AITM_TRUSTED_PROXY_HOSTS` before running Compose.

## Build and start

From the repository root:

```sh
docker compose config --quiet
docker compose build
docker compose up -d
docker compose ps
```

The image uses the Python 3.12 Debian Bookworm slim tag, installs the pinned `requirements.txt`, and starts `module3_hardening/api.py`. Inside Docker it binds to `0.0.0.0:8000`; local direct execution remains bound to `127.0.0.1:8000` by default. Only port 8000 is used. The host mapping is restricted to loopback. The base image tag is stable by Python minor release and Debian suite, but is not pinned to an immutable digest.

## Health check

The image checks `/api/defense/health` every 30 seconds from container loopback. This one loopback-only health probe may use HTTP in production; other production HTTP requests still redirect to the configured HTTPS origin. The endpoint returns healthy only when the API responds and the required SQLite schema is accessible. The image health check requires HTTP 200 and the explicit healthy/database-ready response; redirects, errors, and unavailable schema fail the probe.

This check verifies application/database readiness only. It does not test detection accuracy, event ingestion, incident creation, or containment. Inspect the status and recent probe output with:

```sh
docker compose ps
docker inspect --format='{{json .State.Health}}' $(docker compose ps -q aitm-defense-platform)
```

To make a manual health request during local development:

```sh
curl --fail http://127.0.0.1:8000/api/defense/health
```

The Compose host port is bound to `127.0.0.1`. In production, use the external HTTPS origin through the configured TLS proxy for normal application traffic; do not expose the container port publicly.

## Database persistence

The application keeps its existing path, `/app/data/aitm_sentinel.db`, inside the container. Compose bind mounts host `./data` at `/app/data`, so the existing `./data/aitm_sentinel.db` is used directly and remains intact across container recreation. SQLite initialization runs in the FastAPI lifespan and creates missing schema objects; it does not replace an existing database. Importing the application or database module does not initialize or mutate the persistent database. The image creates `/app/data` with ownership for its non-root runtime user. The host `data` directory is excluded from the build context so database contents are not embedded in the image.

On Linux, ensure the host `data` directory is writable by container UID 10001 while preserving its existing database file. Docker Desktop handles host sharing through its VM; if SQLite reports a permissions error, check directory and file write access. Back up `data/aitm_sentinel.db` using a SQLite-consistent backup procedure before maintenance.

## Shutdown

```sh
docker compose down
```

This stops and removes the container while retaining database data in `./data`.

## Security limits and production requirements

- The Compose port is host-loopback only. Keep it that way unless a reviewed private network or TLS proxy design requires a different binding; do not publish this service directly to the public internet.
- Production HTTPS enforcement, Secure authentication cookies, HSTS, CSRF validation, session validation, and login throttling remain application controls. Configure a trusted TLS reverse proxy or terminate TLS directly at the app, and set the public origin accurately.
- SOC mutation endpoints require explicit operator or administrator roles. No default administrator credentials are created; create privileged accounts only through the trusted local provisioning workflow. Ordinary accounts are read-only.
- Application sessions use one-hour expiry, revocation, salted scrypt password hashes, hashed session/CSRF tokens, and session-bound CSRF checks. Login origin validation is enforced against the configured public origin. Security response headers are applied by the API.
- The proxy must be reachable only from trusted clients and must overwrite forwarded headers. Trust only its explicit address in `AITM_TRUSTED_PROXY_HOSTS`.
- SQLite is suitable for a single application instance using durable local storage. This Compose setup does not provide a clustered database, automated backups, host hardening, TLS termination, or operational monitoring.
- Docker packaging and passing tests do not establish production readiness. Review proxy, host, backup, account provisioning, and monitoring arrangements before production use.
