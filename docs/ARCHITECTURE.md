# SCAMSHIELD System Architecture

## Layered Backend Design

```mermaid
flowchart LR
  UI["14 HTML/JS Pages (Bootstrap 5 + Chart.js)"] -->|REST + JWT| SEC["SecurityFilterChain (Headers, RateLimit, JWT)"]
  SEC --> CTRL["Controllers (REST + Page Routing)"]
  CTRL --> SVC["Services (URL, SMS, Email, QR, Explainer, PDF, Admin)"]
  SVC --> REPO["Spring Data JPA Repositories"]
  REPO --> DB[("MySQL 9 / Flyway Migrations")]
  SVC -.->|Optional, when API keys set| EXT["VirusTotal / Google Safe Browsing"]
```

## Database Entity-Relationship Diagram

```mermaid
erDiagram
  ROLES ||--o{ USERS : assigns
  USERS ||--o{ SCANS : performs
  SCANS ||--o{ THREAT_INDICATORS : triggers
  SCANS ||--o{ SCAN_REPORTS : exports
  USERS ||--o{ SCAN_REPORTS : owns
  USERS ||--o{ AUDIT_LOGS : logs
```

## Heuristic Risk Scoring Rubric

| Score | Level | Guidance |
|---|---|---|
| 0–29 | LOW RISK | No major heuristic red flags; verify context independently. |
| 30–59 | MEDIUM RISK | Caution signals detected; confirm source via an official channel. |
| 60–79 | HIGH RISK | Strong fraud/phishing indicators; avoid interaction. |
| 80–100 | CRITICAL RISK | Severe threat indicators; block and report immediately. |

Scores are **explainable rule-based heuristic assessments**, not statistically validated probabilities.

## Security Hardening

- **Authentication**: Stateless JWT (HMAC-SHA, env-provided 256-bit+ secret) + BCrypt password hashing (strength 12).
- **Authorization**: Route-level + `@PreAuthorize("hasRole('ADMIN')")` RBAC with self-lockout protection.
- **Injection & XSS**: Parameterized JPQL queries, Bean Validation, CSP headers, `nosniff`, `X-Frame-Options: DENY`, client-side HTML escaping (`UI.esc()`).
- **Rate Limiting**: Per-IP sliding-minute buckets (`AUTH: 30/m`, `SCAN: 60/m`, `GEN: 240/m`).
- **Safe Inspection**: Zero HTTP requests to submitted URLs or QR targets; strict extension + MIME + magic-byte validation on QR uploads.
- **Secrets Management**: All DB passwords, JWT secrets, bootstrap admin credentials, and optional API keys live in `.env` (gitignored).
