# MedVault: Security-Hardened Clinic Management System

A security engineering project that takes an open-source React + Firebase clinic
app ([upstream, MIT](https://github.com/dhruvpatel16120/clinic-management-system))
and hardens it end to end. The work covers cryptography for patient data,
digital signatures, a SET-style payment protocol, least-privilege Firestore
rules, a hardened container, and a CI/CD pipeline with security gates.

**What is new here vs. upstream:** everything under `src/utils/` (security
layer), `src/__tests__/`, `rules-tests/`, `firestore-rules.txt`, `nginx/`,
`Dockerfile`, `docker-compose.yml`, `.github/workflows/`, `docs/`, and the
security-related changes to the auth flow and role pages.

![Login screen](preview/login.png)

<sub>UI from the upstream base application.</sub>

## Security controls

| Area | Control | Where |
|---|---|---|
| **Data at rest** | AES-256-GCM field-level encryption of PHI (fresh 96-bit IV per field, PBKDF2-SHA256 600k iterations). Fails closed: no key means no write | `src/utils/crypto.js` |
| **Integrity / non-repudiation** | ECDSA P-256 signatures on prescriptions and invoices over canonical JSON. Private keys stay in IndexedDB, public keys in Firestore | `src/utils/digitalSignature.js` |
| **Payments** | SET dual signature `SHA-256(SHA-256(OI) ‖ SHA-256(PI))` separates order info from payment info, plus an HMAC-SHA256 record hash | `src/utils/setProtocol.js`, `integrityHash.js` |
| **Access control** | Role-based Firestore rules with an **admin-approval model**: self-signup can't grant privileges, PHI is readable only by approved staff, payments and audit logs are append-only, signatures can't be stripped or re-attributed | `firestore-rules.txt` |
| **Auditability** | Append-only audit trail; entries must use the caller's own uid and the server clock | `src/utils/auditLog.js` |
| **Input handling** | Validation (names, phone, email, amounts, 12+ char passwords), DOMPurify/escaping in print views (XSS), quoted and formula-neutralised CSV exports | `validation.js`, `sanitize.js` |
| **Privacy in UI** | PHI masking in list views; no PHI or secrets in logs | `dataMasking.js`, `secureLogger.js` |
| **Session** | Email verification before login; inactivity timeout; keys cleared on logout | `AuthContext.jsx` |
| **Transport / browser** | nginx: HSTS, strict CSP (no inline scripts), X-Frame-Options DENY, COOP/CORP, Permissions-Policy, no source maps | `nginx/` |
| **Container** | Multi-stage build, non-root user, read-only FS, `cap_drop: ALL`, `no-new-privileges`, healthcheck | `Dockerfile`, `docker-compose.yml` |
| **Supply chain** | Exact-pinned dependencies, `npm audit` gate (0 known vulnerabilities), Trivy image scan, actions pinned to commit SHAs | `.github/workflows/` |

Per-role design notes: [shared security](docs/SHARED-SECURITY-MODULE.md) ·
[doctor](docs/DOCTOR-MODULE.md) · [receptionist](docs/RECEPTIONIST-MODULE.md)

## Testing

```bash
npm ci
npm test             # 100 unit tests: crypto, signatures, SET, validation, XSS, CSV injection, RBAC
npm run test:rules   # 29 Firestore security-rules tests on the local emulator (JDK 21+)
```

The rules tests were written as attacks first. Run against the previous rules,
**17 of the 29 fail**, and each failure was a real hole:

- a signed-in account with no staff record could read patient records;
- a self-registered, unapproved "doctor" could write prescriptions;
- a signed invoice could be re-signed under another user's name, or have its
  signature deleted so it showed as "unsigned" rather than "tampered";
- an account with an unverified email could read PHI (verification was only
  checked in the UI; it is now enforced in the rules);
- audit entries could be forged in another user's name or backdated;
- an invoice could be marked paid with a partial payment, or none at all, and
  paid twice (payment + invoice are now one atomic batch the rules cross-check);
- legitimate signup was blocked, because the profile write was denied
  outright rather than constrained.

The same review also fixed stored XSS in the print views: numeric fields were
interpolated unescaped, and `escapeHTML` passed non-strings (e.g. arrays)
through unchanged. Patient names were removed from the unencrypted audit log,
the PHI key is now derived only for approved staff, all encrypt/decrypt calls
share one per-collection PHI field registry (`src/utils/phiFields.js`, which
also closed plaintext `patientEmail` / `instructions` / `notes` on
prescriptions), and login / password-reset responses no longer reveal whether
an email has an account (also enable Firebase *email enumeration protection*).
Signature checks fail closed: if a signature exists but can't be verified (no
public key, malformed data), the record shows as failed, never as "unsigned",
and the badge names exactly which fields the signature covers.

CI runs lint, build, both test suites, the dependency audit, and a Docker build
on every push.

## Threat model and known limitations

Being explicit about what this does **not** protect against:

1. **Shared PHI key is client-derived.** All staff derive the same AES key from
   a passphrase that ships in the JS bundle. Encryption therefore protects
   against a leaked database export, not against someone holding the
   front-end bundle. *Production fix:* wrap a data key with Cloud KMS behind
   an authenticated Cloud Function, serve it only to approved staff, then
   **rotate the key and re-encrypt existing records**: the current passphrase
   has to be treated as public.
2. **Payment HMAC key is derivable.** It is derived from the transaction ID,
   which is stored with the record, so it detects accidental corruption but
   not a tamperer with database write access. Tampering is mitigated instead
   by rules that make payments immutable. *Fix:* server-side HMAC with a
   secret key.
3. **Role approval is manual.** An admin sets `approved: true` from the
   console or Admin SDK. A small admin Cloud Function with custom claims would
   remove the extra Firestore `get()` per rule evaluation.
4. Private signing keys live in the browser's IndexedDB. Clearing site data
   means re-issuing a key pair.

## Running locally

```bash
cp .env.example .env         # fill in your own Firebase web config
npm ci && npm run dev
# production-like:
./ssl/generate-cert.sh && docker compose up --build
```

Deploy rules with `firebase deploy --only firestore:rules`. The CD workflow
(`cd.yml`) is manual-only and needs `DEPLOY_*` secrets.

## Credits and license

Base application © 2025 Dhruv Patel, MIT. See
[LICENSE-UPSTREAM-MIT](LICENSE-UPSTREAM-MIT).
Security hardening © 2026 Kareem Zakaria, all rights reserved. See
[LICENSE](LICENSE).
