// Single source of truth for which fields hold PHI in each collection.
// Every encryptFields()/decryptFields() call must use these lists, so the
// encrypt and decrypt sides can never drift apart and leave a field in
// plaintext. Object values (e.g. `vitalSigns`) are JSON-encoded before
// encryption and restored on decryption; the `medicines` array is covered by
// the digital signature instead. Decryption is tolerant of legacy plaintext.
export const PHI = Object.freeze({
  appointments: Object.freeze([
    'patientName', 'patientPhone', 'patientEmail', 'patientAge', 'patientGender',
    'symptoms', 'medicalHistory', 'medications', 'notes', 'vitalSigns'
  ]),
  prescriptions: Object.freeze([
    'patientName', 'patientPhone', 'patientEmail',
    'diagnosis', 'symptoms', 'instructions', 'notes'
  ]),
  invoices: Object.freeze(['patientName', 'patientPhone', 'patientEmail', 'patientAddress', 'notes']),
  payments: Object.freeze(['patientName', 'patientPhone'])
})
