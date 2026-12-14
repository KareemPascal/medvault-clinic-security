# Doctor Role Module — Design, Implementation & Testing

## 1. Module Design

### 1.1 Scope
The Doctor module handles clinical operations: prescriptions, medicines, patient consultation flow, and appointment management. It is the only role authorized to create and modify medical records.

### 1.2 Pages & Routes

| Route | Component | Purpose |
|-------|-----------|---------|
| `/doctor` | `Doctor.jsx` | Dashboard — appointment count, recent prescriptions |
| `/doctor/appointments` | `Appointments.jsx` | View appointments, update status (complete/cancel) |
| `/doctor/tokens` | `TokenQueue.jsx` | Real-time patient queue, call next patient |
| `/doctor/prescriptions` | `Prescriptions.jsx` | List all prescriptions by this doctor |
| `/doctor/prescriptions/create` | `CreatePrescription.jsx` | Create new prescription with digital signature |
| `/doctor/prescriptions/create/:id` | `CreatePrescription.jsx` | Create from appointment (pre-fill patient data) |
| `/doctor/prescriptions/view/:id` | `ViewPrescription.jsx` | View prescription with signature verification badge |
| `/doctor/prescriptions/edit/:id` | `CreatePrescription.jsx` | Edit existing prescription (re-sign) |
| `/doctor/prescriptions/medicines` | `Medicines.jsx` | CRUD operations on medicine database |

### 1.3 Interface Boundaries

```
Doctor Module
├── CAN: Create/edit/view prescriptions (own only)
├── CAN: Manage medicines (create/update/delete)
├── CAN: View appointments and update status
├── CAN: View patient token queue
├── CANNOT: Create appointments
├── CANNOT: Create/edit invoices
├── CANNOT: Process payments
├── CANNOT: Generate patient tokens
└── CANNOT: Delete prescriptions or appointments
```

### 1.4 Module Interface (Shared Utilities Used)

| Utility | How Doctor Module Uses It |
|---------|--------------------------|
| `crypto.js` | Encrypts patientName, patientPhone, diagnosis, symptoms on prescription write; decrypts on read |
| `digitalSignature.js` | Signs prescriptions on create/edit; verifies on view |
| `sanitize.js` | `sanitizeInput()` on all text fields before Firestore write |
| `validation.js` | Validates patientName, phone, email before submission |
| `secureLogger.js` | `logError()` replaces all `console.error()` calls |
| `auditLog.js` | Logs `PRESCRIPTION_CREATED` event |

---

## 2. Security Implementation

### 2.1 Cryptography — Prescription Signing (ECDSA P-256)

**Flow**: Create Prescription → Sign → Encrypt → Store → Decrypt → Verify

```
Doctor creates prescription
        │
        ▼
Validate inputs (name, phone, email)
        │
        ▼
Sanitize all text fields (DOMPurify)
        │
        ▼
Sign critical fields with ECDSA P-256 private key
  Fields signed: patientName, diagnosis, medicines, doctorId
  Stored as: digitalSignature, signedFields
        │
        ▼
Encrypt PHI fields with AES-256-GCM
  Fields encrypted: patientName, patientPhone, diagnosis, symptoms
        │
        ▼
Write to Firestore (encrypted + signed)
        │
        ▼
Log PRESCRIPTION_CREATED audit event
```

**Verification Flow** (ViewPrescription.jsx):
```
Read from Firestore
        │
        ▼
Decrypt PHI fields (AES-256-GCM)
        │
        ▼
Fetch doctor's public key from staffData
        │
        ▼
Verify ECDSA signature against decrypted plaintext
        │
        ▼
Display badge: ✅ Verified | ❌ Tampered | ⚪ Unsigned
```

### 2.2 Access Control — Firestore Rules

```javascript
// prescriptions collection
allow create: if isDoctor() && request.resource.data.doctorId == request.auth.uid;
allow update: if isDoctor() && request.resource.data.doctorId == request.auth.uid;
allow delete: if false; // Immutable medical records

// medicines collection
allow read: if isAuthenticated();
allow write: if isDoctor(); // Only doctors manage medicines

// services collection
allow write: if isDoctor(); // Only doctors define services
```

**Key enforcement**: `doctorId == request.auth.uid` ensures a doctor can only sign/edit their OWN prescriptions. This is enforced server-side by Firebase — cannot be bypassed by client code.

### 2.3 PHI Encryption

| Field | Encrypted | Where |
|-------|-----------|-------|
| patientName | Yes | CreatePrescription, ViewPrescription |
| patientPhone | Yes | CreatePrescription, ViewPrescription |
| diagnosis | Yes | CreatePrescription, ViewPrescription |
| symptoms | Yes | CreatePrescription, ViewPrescription |
| medicines | No | Contains dosage info (searchable) |
| doctorId | No | Used for ownership checks |

### 2.4 Input Validation & Sanitization

All form fields are validated BEFORE submission and sanitized BEFORE Firestore write:
- `validatePatientName()` — Unicode-safe, 2-100 chars
- `validatePhone()` — 7-20 chars, digits/spaces/hyphens
- `validateEmail()` — RFC format, max 254 chars
- `sanitizeInput()` — Strips all HTML (DOMPurify with zero allowed tags)

---

## 3. Functional Testing

**Test File**: `src/__tests__/doctor-role.test.js`

### Test Coverage

| Test Suite | Tests | Status |
|------------|-------|--------|
| Prescription Digital Signature Workflow | 3 | PASS |
| Prescription PHI Encryption | 2 | PASS |
| Prescription Input Validation | 4 | PASS |
| RBAC Boundary Tests | 5 | PASS |
| **Total** | **14** | **ALL PASS** |

### Key Tests

**Signature Integrity**:
- Full round-trip: sign → export public key → import → verify
- Detects medicine dosage tampering (5mg → 50mg)
- Detects doctorId impersonation

**Encryption**:
- PHI fields encrypted, non-PHI unchanged
- Sign-before-encrypt workflow verified (sign plaintext, encrypt for storage, decrypt for verify)

**RBAC Boundaries**:
- Doctor CAN create prescriptions (isDoctor + ownership)
- Doctor CANNOT create invoices (isReceptionist required)
- Doctor CANNOT process payments
- Doctor CAN manage medicines
- Payments are immutable (no delete)

---

## 4. File Locations

```
src/pages/doctor/
├── Doctor.jsx                          — Dashboard
├── appointment/Appointments.jsx        — View/manage appointments
├── prescriptions/
│   ├── CreatePrescription.jsx          — Create/edit with signing + encryption
│   ├── Prescriptions.jsx              — List prescriptions
│   ├── ViewPrescription.jsx           — View with signature verification
│   └── Medicines.jsx                  — Medicine CRUD
└── token/TokenQueue.jsx               — Patient queue view

src/__tests__/doctor-role.test.js       — Role-specific functional tests
```
