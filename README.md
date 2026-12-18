# Biznest iQueue — Connected MVP 2.1

Static, mobile-responsive frontend + FastAPI/SQLite backend. FIFO tickets are ordered by server creation sequence. This package is a deployment-ready starting point, not a live hosted service.

## Run locally
1. Install Python 3.10+.
2. In this folder run `python -m venv .venv` and activate it.
3. Run `pip install -r requirements.txt`.
4. Set `SECRET_KEY` and `ADMIN_PASSWORD` to unique strong values (never use the example defaults in production).
5. Run `uvicorn main:app --host 0.0.0.0 --port 8000`.
6. Open `http://localhost:8000`.

The initial administrator username is `admin`; its password is the value of `ADMIN_PASSWORD` at first database initialization. Change it before deployment. The database is created as `iqueue.db`.

## Deployment checklist
- Use a managed host with persistent disk or managed PostgreSQL (SQLite is for pilot/single-instance use).
- Configure `SECRET_KEY`, `ADMIN_PASSWORD`, `DATABASE_PATH` and a restrictive `CORS_ORIGINS`.
- Enable HTTPS, backups, monitoring, rate limiting and database migrations.
- Create SACCOs, branches, routes, termini, vehicles and named staff accounts after first sign-in.
- Do not publish the administrator password or collect live passenger information until security review and privacy notices are complete.

## API
Interactive API documentation is at `/docs` after the server starts. Health check: `/health`.
