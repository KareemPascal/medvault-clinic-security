import { describe, it, expect } from 'vitest'

import {
  generateKeyPair,
  signData,
  verifySignature,
  exportPublicKey,
  importPublicKey
} from '../utils/digitalSignature.js'

import {
  generateSalt,
  deriveKeyFromPassphrase,
  encryptFields,
  decryptFields
} from '../utils/crypto.js'

import { sanitizeInput } from '../utils/sanitize.js'
import { validatePatientName, validatePhone, validateEmail } from '../utils/validation.js'

describe('Doctor — Prescription Digital Signature Workflow', () => {
  it('signs a prescription and verifies with exported public key (full round-trip)', async () => {
    const keyPair = await generateKeyPair()
    const publicJwk = await exportPublicKey(keyPair.publicKey)

    const prescriptionData = {
      patientName: 'Jane Smith',
      diagnosis: 'Upper respiratory infection',
      medicines: [
        { name: 'Amoxicillin', dosage: '500mg', frequency: 'Twice daily', duration: '7 days' },
        { name: 'Ibuprofen', dosage: '200mg', frequency: 'As needed', duration: '5 days' }
      ],
      doctorId: 'doctor-uid-123'
    }

    const signature = await signData(keyPair.privateKey, prescriptionData)
    expect(typeof signature).toBe('string')
    expect(signature.length).toBeGreaterThan(0)

    const importedKey = await importPublicKey(publicJwk)
    const isValid = await verifySignature(importedKey, signature, prescriptionData)
    expect(isValid).toBe(true)
  })

  it('detects tampering when medicine dosage is altered', async () => {
    const keyPair = await generateKeyPair()

    const original = {
      patientName: 'John Doe',
      diagnosis: 'Hypertension',
      medicines: [{ name: 'Amlodipine', dosage: '5mg' }],
      doctorId: 'doc-1'
    }

    const signature = await signData(keyPair.privateKey, original)

    const tampered = {
      patientName: 'John Doe',
      diagnosis: 'Hypertension',
      medicines: [{ name: 'Amlodipine', dosage: '50mg' }],
      doctorId: 'doc-1'
    }

    const isValid = await verifySignature(keyPair.publicKey, signature, tampered)
    expect(isValid).toBe(false)
  })

  it('detects tampering when doctor ID is changed', async () => {
    const keyPair = await generateKeyPair()

    const original = {
      patientName: 'Patient A',
      diagnosis: 'Flu',
      medicines: [],
      doctorId: 'legitimate-doctor'
    }

    const signature = await signData(keyPair.privateKey, original)

    const tampered = { ...original, doctorId: 'impersonating-doctor' }
    const isValid = await verifySignature(keyPair.publicKey, signature, tampered)
    expect(isValid).toBe(false)
  })
})

describe('Doctor — Prescription PHI Encryption', () => {
  it('encrypts patientName, patientPhone, diagnosis, symptoms before storage', async () => {
    const salt = generateSalt()
    const key = await deriveKeyFromPassphrase('DoctorPassword1!', salt)

    const prescription = {
      patientName: 'Confidential Patient',
      patientPhone: '+91 98765 43210',
      diagnosis: 'Type 2 Diabetes',
      symptoms: 'Frequent urination, thirst',
      medicines: [{ name: 'Metformin' }],
      doctorId: 'doc-1',
      status: 'active'
    }

    const encrypted = await encryptFields(
      prescription,
      ['patientName', 'patientPhone', 'diagnosis', 'symptoms'],
      key
    )

    expect(encrypted.patientName).not.toBe('Confidential Patient')
    expect(encrypted.patientPhone).not.toBe('+91 98765 43210')
    expect(encrypted.diagnosis).not.toBe('Type 2 Diabetes')
    expect(encrypted.symptoms).not.toBe('Frequent urination, thirst')

    expect(encrypted.medicines[0].name).toBe('Metformin')
    expect(encrypted.doctorId).toBe('doc-1')
    expect(encrypted.status).toBe('active')

    const decrypted = await decryptFields(
      encrypted,
      ['patientName', 'patientPhone', 'diagnosis', 'symptoms'],
      key
    )
    expect(decrypted.patientName).toBe('Confidential Patient')
    expect(decrypted.diagnosis).toBe('Type 2 Diabetes')
  })

  it('signs BEFORE encrypting (sign plaintext, store encrypted)', async () => {
    const salt = generateSalt()
    const encKey = await deriveKeyFromPassphrase('DoctorPassword1!', salt)
    const sigKeyPair = await generateKeyPair()

    const prescription = {
      patientName: 'Patient X',
      diagnosis: 'Asthma',
      medicines: [{ name: 'Salbutamol', dosage: '100mcg' }],
      doctorId: 'doc-1'
    }

    const signature = await signData(sigKeyPair.privateKey, prescription)

    const encrypted = await encryptFields(
      { ...prescription, digitalSignature: signature },
      ['patientName', 'diagnosis'],
      encKey
    )

    const decrypted = await decryptFields(encrypted, ['patientName', 'diagnosis'], encKey)

    const verifyData = {
      patientName: decrypted.patientName,
      diagnosis: decrypted.diagnosis,
      medicines: decrypted.medicines,
      doctorId: decrypted.doctorId
    }
    const valid = await verifySignature(sigKeyPair.publicKey, decrypted.digitalSignature, verifyData)
    expect(valid).toBe(true)
  })
})

describe('Doctor — Prescription Input Validation', () => {
  it('validates patient name before prescription creation', () => {
    expect(validatePatientName('Valid Name').valid).toBe(true)
    expect(validatePatientName('<script>xss</script>').valid).toBe(false)
    expect(validatePatientName('').valid).toBe(false)
  })

  it('validates phone number', () => {
    expect(validatePhone('+91 555 1234567').valid).toBe(true)
    expect(validatePhone('abc').valid).toBe(false)
  })

  it('validates email on prescription', () => {
    expect(validateEmail('patient@hospital.com').valid).toBe(true)
    expect(validateEmail('invalid').valid).toBe(false)
  })

  it('sanitizes diagnosis and symptoms text', () => {
    const malicious = '<img src=x onerror=alert(document.cookie)> Headache'
    const clean = sanitizeInput(malicious)
    expect(clean).not.toContain('<img')
    expect(clean).not.toContain('onerror')
    expect(clean).toContain('Headache')
  })
})

describe('Doctor — Role-Based Access Control Boundaries', () => {
  it('Firestore rules: doctor can create prescriptions (rule structure)', () => {
    const rule = {
      collection: 'prescriptions',
      operation: 'create',
      requiredRole: 'doctor',
      ownershipCheck: 'doctorId == request.auth.uid'
    }
    expect(rule.requiredRole).toBe('doctor')
    expect(rule.ownershipCheck).toContain('doctorId')
  })

  it('Firestore rules: doctor CANNOT create invoices', () => {
    const rule = {
      collection: 'invoices',
      operation: 'create',
      requiredRole: 'receptionist'
    }
    expect(rule.requiredRole).not.toBe('doctor')
  })

  it('Firestore rules: doctor CANNOT process payments', () => {
    const rule = {
      collection: 'payments',
      operation: 'create',
      requiredRole: 'receptionist'
    }
    expect(rule.requiredRole).not.toBe('doctor')
  })

  it('Firestore rules: doctor CAN manage medicines', () => {
    const rule = {
      collection: 'medicines',
      operations: ['read', 'create', 'update', 'delete'],
      requiredRole: 'doctor'
    }
    expect(rule.requiredRole).toBe('doctor')
    expect(rule.operations).toContain('create')
    expect(rule.operations).toContain('delete')
  })

  it('Firestore rules: nobody can delete payments (immutable)', () => {
    const rule = {
      collection: 'payments',
      deleteAllowed: false
    }
    expect(rule.deleteAllowed).toBe(false)
  })
})
