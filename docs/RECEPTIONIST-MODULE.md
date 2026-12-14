# Receptionist Role Module — Design, Implementation & Testing

## 1. Module Design

### 1.1 Scope
The Receptionist module handles patient-facing operations: appointment scheduling, token management, billing (invoices + payments), and prescription viewing. It is the only role authorized to handle financial transactions and patient intake.

### 1.2 Pages & Routes

| Route | Component | Purpose |
|-------|-----------|---------|
| `/receptionist` | `Receptionist.jsx` | Dashboard — today's stats, quick links |
| `/receptionist/appointments` | `Appointments.jsx` | Create/edit/cancel/reschedule appointments |
| `/receptionist/tokens` | `TokenManagement.jsx` | Generate tokens, print, track status |
| `/receptionist/prescriptions` | `Prescriptions.jsx` | View all prescriptions (read-only) |
| `/receptionist/prescriptions/view/:id` | `ViewPrescription.jsx` | View prescription with signature badge |
| `/receptionist/billing` | `BillingDashboard.jsx` | Billing overview, quick links |
| `/receptionist/billing/create` | `CreateInvoice.jsx` | Create invoice with signing + encryption |
| `/receptionist/billing/invoices` | `InvoiceList.jsx` | List all invoices |
| `/receptionist/billing/invoices/:id` | `InvoicePdfGenerator.jsx` | Invoice preview with signature verification |
| `/receptionist/billing/invoices/:id/edit` | `CreateInvoice.jsx` | Edit existing invoice |
| `/receptionist/billing/payments` | `PaymentProcessing.jsx` | Process payments (SET protocol) |
| `/receptionist/billing/history` | `PaymentHistory.jsx` | Payment history with integrity verification |
| `/receptionist/billing/reports` | `Reports.jsx` | Financial reporting |

### 1.3 Interface Boundaries

```
Receptionist Module
├── CAN: Create/edit/cancel appointments (with field validation)
├── CAN: Generate and print patient tokens
├── CAN: Create/edit invoices (with signing)
├── CAN: Process payments (with re-auth + SET + idempotency)
├── CAN: View payment history (with integrity verification)
├── CAN: View prescriptions (read-only, with signature verification)
├── CANNOT: Create/edit prescriptions
├── CANNOT: Manage medicines
├── CANNOT: Delete invoices or payments
└── CANNOT: Modify audit log entries
```

### 1.4 Module Interface (Shared Utilities Used)

| Utility | How Receptionist Module Uses It |
|---------|--------------------------------|
| `crypto.js` | Encrypts/decrypts PHI in appointments, invoices, payments |
| `digitalSignature.js` | Signs invoices; verifies prescription and invoice signatures |
| `setProtocol.js` | SET dual signature for payments |
| `integrityHash.js` | HMAC-SHA256 for payment record integrity |
| `sanitize.js` | `sanitizeInput()` on forms, `escapeHTML()` in print views |
| `validation.js` | Validates name, phone, email, amount |
| `dataMasking.js` | Masks phone/email in list views |
| `auditLog.js` | Logs INVOICE_CREATED, PAYMENT_PROCESSED |
| `secureLogger.js` | Production-safe error logging |

---

## 2. Security Implementation

### 2.1 SET Protocol — Payment Processing (Topic 6)

The payment workflow implements the SET (Secure Electronic Transaction) concept:

```
Receptionist selects pending invoice
        │
        ▼
Validate payment amount (strict numeric, max 2 decimals)
        │
        ▼
Warn if amount ≠ invoice total (requires confirmation)
        │
        ▼
RE-AUTHENTICATE: Password prompt (Firebase reauthenticateWithCredential)
        │
        ▼
IDEMPOTENCY CHECK: Query existing completed payments for this invoice
        │    └── If found → Block as duplicate
        │
        ▼
Generate transactionId (crypto.randomUUID)
        │
        ▼
Compute SET Dual Signature:
  OrderInfo  = { invoiceId, invoiceNumber, items, totalAmount }
  PaymentInfo = { amount, method, reference, processedBy, transactionId }
  DualSig = SHA-256( SHA-256(OI) || SHA-256(PI) )
        │
        ▼
Compute HMAC-SHA256 Integrity Hash (keyed with transactionId)
        │
        ▼
Encrypt PHI fields (patientName, patientPhone)
        │
        ▼
Store payment record:
  - processedBy: auth.currentUser.uid (actual UID, not "receptionist")
  - transactionId, integrityHash, dualSignature
  - orderInfoHash, paymentInfoHash
        │
        ▼
Log PAYMENT_PROCESSED audit event
```

### 2.2 Payment Verification (PaymentHistory.jsx)

```
Read payment from Firestore
        │
        ▼
Decrypt PHI fields (patientName, patientPhone)
        │
        ▼
Verify HMAC-SHA256 integrity hash
        │
        ▼
Display badges:
  ✅ Verified + "SET Signed"  — integrity confirmed
  ❌ Tampered                  — hash mismatch
  ⚪ N/A                      — pre-security payment (no hash)
```

### 2.3 Invoice Signing (ECDSA P-256)

```
Receptionist creates invoice
        │
        ▼
Validate + sanitize all inputs
        │
        ▼
Sign critical fields: { patientName, items, totalAmount }
  Stored: digitalSignature, signedFields, signedBy (UID)
        │
        ▼
Encrypt PHI: patientName, patientPhone, patientEmail, patientAddress
        │
        ▼
Generate secure invoice number: INV-{crypto.randomUUID().slice(0,8)}
        │
        ▼
Store in Firestore + log INVOICE_CREATED
```

**Verification** (InvoicePdfGenerator.jsx):
- Fetches signer's public key from `staffData/{signedBy}.publicKey`
- Verifies ECDSA signature against decrypted plaintext
- Shows green/red/gray badge

### 2.4 XSS Prevention in Print Views

Two components use `document.write()` which is vulnerable to XSS:

**TokenManagement.jsx** — `printToken()`:
All 8 interpolated values wrapped with `escapeHTML()`:
- tokenNumber, patientName, patientAge, patientGender
- patientPhone, appointmentDate, appointmentTime, doctorName

**InvoicePdfGenerator.jsx** — `generateInvoiceHTML()`:
All 12+ interpolated values wrapped with `escapeHTML()`:
- patientName, patientPhone, patientEmail, patientAddress
- invoiceNumber (including `<title>` tag), dates, status, item descriptions, notes

### 2.5 Access Control — Firestore Rules

```javascript
// appointments
allow create: if isReceptionist()
  && request.resource.data.patientName is string
  && request.resource.data.patientPhone is string
  && request.resource.data.appointmentDate is string
  && request.resource.data.doctorName is string;
allow update: if isAuthenticated();
allow delete: if false;

// invoices
allow create: if isReceptionist();
allow update: if isReceptionist();
allow delete: if false;

// payments — IMMUTABLE financial records
allow create: if isReceptionist() && request.resource.data.amount > 0;
allow update: if false;
allow delete: if false;

// auditLog — APPEND-ONLY
allow create: if isAuthenticated();
allow read, update, delete: if false;
```

### 2.6 PHI Encryption by Component

| Component | Encrypt on Write | Decrypt on Read | Fields |
|-----------|-----------------|-----------------|--------|
| Appointments.jsx | patientName, patientPhone, patientEmail | Same | 3 fields |
| CreateInvoice.jsx | patientName, patientPhone, patientEmail, patientAddress | — | 4 fields |
| InvoicePdfGenerator.jsx | — | patientName, patientPhone, patientEmail, patientAddress | 4 fields |
| PaymentProcessing.jsx | patientName, patientPhone | patientName, patientPhone, patientEmail, patientAddress | 2 write / 4 read |
| PaymentHistory.jsx | — | patientName, patientPhone | 2 fields |
| TokenManagement.jsx | — | patientName, patientPhone, patientEmail | 3 fields |
| ViewPrescription.jsx | — | patientName, patientPhone, diagnosis, symptoms | 4 fields |

### 2.7 Data Masking in List Views

| Component | Masked Fields |
|-----------|--------------|
| Appointments.jsx | `maskPhone()`, `maskEmail()` |
| TokenManagement.jsx | `maskPhone()`, `maskEmail()` |
| PaymentProcessing.jsx | `maskPhone()` |
| PaymentHistory.jsx | `maskPhone()` |

Full data is only visible in detail/print views after decryption.

---

## 3. Functional Testing

**Test File**: `src/__tests__/receptionist-role.test.js`

### Test Coverage

| Test Suite | Tests | Status |
|------------|-------|--------|
| SET Payment Processing (Full Workflow) | 3 | PASS |
| Invoice Digital Signature | 2 | PASS |
| PHI Encryption (Appointments) | 1 | PASS |
| PHI Encryption (Invoices) | 1 | PASS |
| PHI Encryption (Payments) | 1 | PASS |
| XSS Prevention in Print Views | 4 | PASS |
| Data Masking in List Views | 3 | PASS |
| Form Input Validation | 3 | PASS |
| RBAC Boundary Tests | 8 | PASS |
| **Total** | **26** | **ALL PASS** |

### Key Tests

**SET Payment Workflow**:
- Full flow: validate → dual sign → hash → verify
- Detects payment amount tampering via HMAC
- Detects invoice item tampering via dual signature

**Invoice Signing**:
- Signs and verifies with exported/imported public key
- Detects totalAmount tampering

**XSS Prevention**:
- `escapeHTML()` blocks `<script>` injection in token printing
- `escapeHTML()` blocks `onerror` handler injection
- `sanitizeInput()` strips SVG/onload payloads
- Invoice number injection prevented

**RBAC Boundaries**:
- Receptionist CAN create appointments (with field validation)
- Receptionist CAN create invoices and payments
- Receptionist CANNOT create prescriptions
- Receptionist CANNOT modify medicines
- Payments are immutable
- Audit log is append-only

---

## 4. File Locations

```
src/pages/receptionist/
├── Receptionist.jsx                     — Dashboard
├── appointment/Appointments.jsx         — CRUD with encryption + validation
├── token/TokenManagement.jsx            — Token gen with XSS prevention
├── prescriptions/
│   ├── Prescriptions.jsx               — Read-only prescription list
│   ├── ViewPrescription.jsx            — View with signature verification
│   └── PrescriptionPdfGenerator.jsx    — PDF generation
└── billing/
    ├── BillingDashboard.jsx            — Billing overview
    ├── CreateInvoice.jsx               — Create with signing + encryption
    ├── InvoiceList.jsx                 — Invoice list
    ├── InvoicePdfGenerator.jsx         — Preview with signature verification
    ├── PaymentProcessing.jsx           — SET protocol payment flow
    ├── PaymentHistory.jsx              — History with integrity verification
    └── Reports.jsx                     — Financial reporting

src/__tests__/receptionist-role.test.js  — Role-specific functional tests
```
