# Shared Security Module — Design, Implementation & Testing

## 1. Module Design

### 1.1 Scope
The Shared Security module provides cryptographic primitives, validation, sanitization, masking, authentication, and session management used by both Doctor and Receptionist roles. It is the security foundation that all role-specific modules depend on.

### 1.2 Architecture

```
┌─────────────────────────────────────────────────┐
│                  Shared Security                 │
│                                                  │
│  ┌──────────┐ ┌─────────────┐ ┌──────────────┐ │
│  │ crypto.js│ │digitalSig.js│ │setProtocol.js│ │
│  │ AES-256  │ │  ECDSA P256 │ │  SET Dual Sig│ │
│  └────┬─────┘ └──────┬──────┘ └──────┬───────┘ │
│       │              │               │          │
│  ┌────┴─────┐ ┌──────┴──────┐ ┌─────┴────────┐ │
│  │sanitize  │ │validation.js│ │integrityHash │ │
│  │DOMPurify │ │Input checks │ │ HMAC-SHA256  │ │
│  └──────────┘ └─────────────┘ └──────────────┘ │
│                                                  │
│  ┌──────────┐ ┌─────────────┐ ┌──────────────┐ │
│  │auditLog  │ │dataMasking  │ │secureLogger  │ │
│  │Firestore │ │Phone/Email  │ │Prod-safe log │ │
│  └──────────┘ └─────────────┘ └──────────────┘ │
│                                                  │
│  ┌──────────────────────────────────────────┐   │
│  │         AuthContext.jsx                    │   │
│  │  Session mgmt, encryption key lifecycle,  │   │
│  │  inactivity timeout, email verification   │   │
│  └──────────────────────────────────────────┘   │
│                                                  │
│  ┌──────────────────────────────────────────┐   │
│  │         ProtectedRoute.jsx                │   │
│  │  Role-based route gating (doctor/recep)   │   │
│  └──────────────────────────────────────────┘   │
└─────────────────────────────────────────────────┘
         │                        │
    ┌────┴────┐             ┌────┴──────────┐
    │ Doctor  │             │ Receptionist  │
    │ Module  │             │    Module     │
    └─────────┘             └───────────────┘
```

### 1.3 Interfaces Exposed to Role Modules

| Function | Module | Used By |
|----------|--------|---------|
| `encryptFields(data, fields, key)` | crypto.js | Both |
| `decryptFields(data, fields, key)` | crypto.js | Both |
| `signData(privateKey, data)` | digitalSignature.js | Both |
| `verifySignature(publicKey, sig, data)` | digitalSignature.js | Both |
| `createDualSignature(oi, pi)` | setProtocol.js | Receptionist |
| `computePaymentHash(data)` | integrityHash.js | Receptionist |
| `sanitizeInput(dirty)` | sanitize.js | Both |
| `escapeHTML(str)` | sanitize.js | Receptionist |
| `validatePatientName(name)` | validation.js | Both |
| `validatePhone(phone)` | validation.js | Both |
| `validateEmail(email)` | validation.js | Both |
| `validateAmount(amount)` | validation.js | Receptionist |
| `validatePasswordStrength(pw)` | validation.js | Auth (shared) |
| `maskPhone(phone)` | dataMasking.js | Receptionist |
| `maskEmail(email)` | dataMasking.js | Receptionist |
| `logAuditEvent(action, details)` | auditLog.js | Both |
| `logError(context, error)` | secureLogger.js | Both |

---

## 2. Security Implementation

### 2.1 Cryptographic Algorithms

| Purpose | Algorithm | Parameters |
|---------|-----------|------------|
| PHI Encryption | AES-256-GCM | 600k PBKDF2 iterations, 16-byte salt, 12-byte IV |
| Document Signing | ECDSA P-256 | SHA-256 hash, deep-sorted canonical JSON |
| Payment Integrity | HMAC-SHA256 | Keyed with transactionId |
| SET Dual Signature | SHA-256 | `SHA-256(SHA-256(OI) \|\| SHA-256(PI))` |
| Password Hashing | Firebase Auth | bcrypt (server-side, managed by Firebase) |

### 2.2 Authentication Flow

```
Signup → createUserWithRole()
  ├── Firebase createUserWithEmailAndPassword
  ├── sendEmailVerification (must verify before login)
  ├── Generate ECDSA key pair
  │   ├── Public key → Firestore staffData
  │   └── Private key → IndexedDB (client only)
  ├── Generate encryption salt → Firestore staffData
  └── Log USER_SIGNUP audit event

Login → login()
  ├── Firebase signInWithEmailAndPassword
  ├── CHECK: emailVerified? (if false → signOut + throw)
  ├── Derive AES-256-GCM key from password + salt
  ├── Generate sessionId (crypto.randomUUID)
  └── Log USER_LOGIN audit event

Session Active
  ├── 30-min inactivity timeout (mousedown/keydown/scroll/touch reset)
  ├── Encryption key in React state only
  └── SessionId in sessionStorage

Logout / Timeout
  ├── Clear encryption key (null)
  ├── Clear sessionId
  ├── Clear inactivity timer
  ├── Log USER_LOGOUT audit event
  └── Firebase signOut
```

### 2.3 Route Protection

| Check | Action |
|-------|--------|
| Not authenticated | Redirect → `/login` |
| Role mismatch | Redirect → correct dashboard |
| Loading state | Show spinner (prevents unauthorized flash) |
| Email not verified | Block at login (throw before setting state) |

---

## 3. Functional Testing

**Test File**: `src/__tests__/shared-security.test.js`

### Test Coverage

| Test Suite | Tests | Status |
|------------|-------|--------|
| AES-256-GCM Encryption | 10 | PASS |
| ECDSA P-256 Digital Signatures | 6 | PASS |
| HMAC-SHA256 Payment Integrity | 4 | PASS |
| SET Dual Signature | 4 | PASS |
| Input Validation (all validators) | 17 | PASS |
| XSS Sanitization | 4 | PASS |
| PHI Data Masking | 3 | PASS |
| **Total** | **48** | **ALL PASS** |

### Test Highlights

- **Encryption round-trip**: encrypt → decrypt → matches original
- **Fresh IV**: Same plaintext produces different ciphertext each time
- **Wrong key rejection**: Decryption with wrong key returns ciphertext (no crash)
- **Null key handling**: `encryptFields()` / `decryptFields()` pass data through unchanged
- **Signature tamper detection**: Modified data fails verification
- **Deep sort**: Nested objects with different key order produce same signature
- **HMAC vs SHA-256**: HMAC keyed with transactionId prevents recomputation
- **XSS payloads**: `<script>`, `<img onerror>`, `<svg onload>` all stripped/escaped
- **Unicode names**: Accepted by validation regex
- **Null-safe password**: `validatePasswordStrength(null)` returns valid:false without crash

---

## 4. File Locations

```
src/utils/
├── crypto.js              — AES-256-GCM (encrypt/decrypt/key derivation)
├── digitalSignature.js    — ECDSA P-256 (sign/verify/key management)
├── integrityHash.js       — HMAC-SHA256 (payment integrity)
├── setProtocol.js         — SET dual signature protocol
├── sanitize.js            — DOMPurify + HTML escaping
├── validation.js          — Input validators (name/phone/email/amount/password)
├── dataMasking.js         — PHI masking (phone/email)
├── auditLog.js            — Firestore audit trail
├── secureLogger.js        — Production-safe error logging
└── authUtils.js           — Firebase auth + key generation

src/contexts/AuthContext.jsx     — Session management, key lifecycle
src/components/ProtectedRoute.jsx — Role-based route gating
src/hooks/useAuth.js             — Auth context hook

src/__tests__/shared-security.test.js — Shared module functional tests
```
