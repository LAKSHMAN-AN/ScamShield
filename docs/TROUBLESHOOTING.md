# SCAMSHIELD Troubleshooting Guide (macOS)

## 1. Connection Refused (`localhost:8088`)
1. Run `./scripts/status.sh` to check whether the server is running and inspect the health output.
2. Inspect recent logs:
   ```bash
   tail -n 60 logs/scamshield.log
   tail -n 60 logs/launchd-stderr.log
   ```
3. Restart the service: `./scripts/restart.sh`

## 2. Database Connection Failure (`DB Degraded` / HTTP 503)
- Confirm MySQL is running on `127.0.0.1:3306`:
  ```bash
  lsof -nP -iTCP:3306 -sTCP:LISTEN
  ```
- Verify `DB_USERNAME`, `DB_PASSWORD`, and `DB_NAME` in `.env` match your MySQL user.
- Start MySQL if stopped: `brew services start mysql`

## 3. Port Already in Use
- SCAMSHIELD uses port **`8088`** by default to avoid conflicting with Docker/services on `8080`.
- Find what occupies a port: `lsof -nP -iTCP:8088 -sTCP:LISTEN`
- Either stop the conflicting app or update `SERVER_PORT` in `.env`, then run `./scripts/restart.sh`.

## 4. Backend Startup Failure
- Confirm `.env` exists and `JWT_SECRET` is at least 32 bytes (use `openssl rand -base64 48`).
- Check Java version: `/Library/Java/JavaVirtualMachines/jdk-22.jdk/Contents/Home/bin/java -version`
- Rebuild cleanly: `./scripts/start.sh --rebuild`

## 5. Missing Dependencies
- Ensure internet access during the first Maven build (`mvn package`) so dependencies cache into `~/.m2/repository`.
- Frontend libraries (Bootstrap 5 & Chart.js) are already vendored locally under `src/main/resources/static/vendor/` so the UI works offline.

## 6. Resetting / Backing Up Data Safely
- Backup anytime: `./scripts/backup-db.sh`
- Restore from backup: `./scripts/restore-db.sh backups/<backup-file>.sql`
- Restarts and Flyway migrations **never** silently delete existing user or scan data.
