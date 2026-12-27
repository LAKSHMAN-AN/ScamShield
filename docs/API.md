# SCAMSHIELD REST API Documentation

Base URL: `http://localhost:8088/api`

All protected endpoints require header:
```http
Authorization: Bearer <jwt_token>
```

Standard JSON envelope:
```json
{ "success": true, "code": "SUCCESS", "message": "OK", "data": { }, "timestamp": "..." }
```

## Health (Public)
- `GET /api/health` — Returns backend status (`UP` / `DEGRADED`), MySQL connectivity & latency, uptime, and app version.

## Authentication
- `GET /api/auth/otp-status` *(public)* — Returns `{ emailOtpEnabled, transport, smsOtpEnabled, smsSender, expiryMinutes, resendCooldownSeconds }`.
- `POST /api/auth/phone/send-otp` *(public)* — `{ phoneNumber, password, fullName?, organization? }` → Sends a real 6-digit SMS OTP via Brevo Transactional SMS API (`BREVO_SMS_ENABLED=true`).
- `POST /api/auth/phone/verify-otp` *(public)* — `{ phoneNumber, otp }` → Verifies SHA-256 OTP hash (10-min expiry, max 5 attempts), signs in existing user or creates new user, returns JWT + profile.
- `POST /api/auth/register/send-otp` *(public)* — `{ fullName, email, password, organization? }` → Sends a real 6-digit OTP via SMTP (when `MAIL_USERNAME`/`MAIL_PASSWORD` are configured).
- `POST /api/auth/register/verify-otp` *(public)* — `{ email, otp }` → Verifies SHA-256 OTP hash (10-min expiry, max 5 attempts), creates user, returns `201` with JWT + profile.
- `POST /api/auth/register` *(public)* — Direct registration fallback when SMTP is not configured (returns `403` when OTP is enabled).
- `POST /api/auth/login` *(public)* — `{ email, password }` → `200` with JWT + profile.
- `POST /api/auth/logout` *(auth)* — Records logout audit event.
- `GET /api/auth/me` *(auth)* — Current session identity.
- `GET /api/auth/setup-status` *(public)* — Reports whether an ADMIN exists & if token bootstrap is enabled.
- `POST /api/auth/setup-admin` *(public, one-time)* — `{ setupToken, fullName, email, password }`. Locked permanently once any admin exists.

## Threat Scanners (Authenticated)
- `POST /api/scans/url` — `{ url }` → Explainable URL analysis, external reputation status, `WHY IS THIS DANGEROUS?` explainer.
- `POST /api/scans/sms` — `{ message, sender? }` → SMS scam detection + highlighted keyword list.
- `POST /api/scans/email` — `{ sender?, subject?, body, mentionedAttachments? }` → Phishing report + defanged embedded URL analyses.
- `POST /api/scans/qr` *(multipart/form-data)* — Field `file` (PNG/JPG/GIF/WEBP/BMP, max 5 MB) → ZXing offline decode & risk analysis.

## Scan History (Authenticated)
- `GET /api/scans?q=&type=&riskLevel=&fromDate=&toDate=&page=0&size=12` — Paginated search & filter.
- `GET /api/scans/{id}` — Full scan detail + triggered indicators.
- `DELETE /api/scans/{id}` — Permanently deletes scan record (owner or admin).

## Dashboard & Threat Intelligence
- `GET /api/dashboard` *(auth)* — Real DB KPIs, 7-day analytics, risk distribution, category breakdown, Personal Security Awareness Score, recent activity.
- `GET /api/intel/status` *(public)* — Honest configuration status of VirusTotal & Google Safe Browsing API keys.
- `GET /api/intel/overview` *(auth)* — Global DB threat trends, top triggered rules, analyzed domain intelligence, recent high-risk detections.

## PDF Reports (Authenticated)
- `GET /api/reports?page=0&size=12` — Lists generated PDF report records.
- `GET /api/reports/scan/{scanId}/pdf` — Streams branded `application/pdf` generated via Apache PDFBox.
- `DELETE /api/reports/{id}` — Removes report metadata entry.

## User Profile (Authenticated)
- `GET /api/users/profile`
- `PUT /api/users/profile` — `{ fullName, organization? }`
- `PUT /api/users/password` — `{ currentPassword, newPassword }`

## Admin Control Center (`ROLE_ADMIN` Only)
- `GET /api/admin/overview` — Platform metrics, scans by type, risk distribution, recent scans.
- `GET /api/admin/users?q=&page=0&size=15` — Search registered users.
- `PATCH /api/admin/users/{id}` — `{ enabled?, locked?, role? }` (self-lockout/self-demotion prevented).
- `GET /api/admin/audit-logs?action=&q=&page=0&size=25` — Security & admin audit trail.
