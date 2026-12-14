import { describe, it, expect } from 'vitest'

import {
  generateSalt,
  deriveKeyFromPassphrase,
  encryptField,
  decryptField,
  encryptFields,
  decryptFields,
  saltToBase64,
  base64ToSalt
} from '../utils/crypto.js'

describe('AES-256-GCM Encryption (crypto.js)', () => {
  it('generates a 16-byte random salt', () => {
    const salt = generateSalt()
    expect(salt).toBeInstanceOf(Uint8Array)
    expect(salt.length).toBe(16)
  })

  it('generates different salts each time', () => {
    const salt1 = saltToBase64(generateSalt())
    const salt2 = saltToBase64(generateSalt())
    expect(salt1).not.toBe(salt2)
  })

  it('derives an AES-256-GCM key from passphrase + salt', async () => {
    const salt = generateSalt()
    const key = await deriveKeyFromPassphrase('TestPassword123!', salt)
    expect(key).toBeDefined()
    expect(key.type).toBe('secret')
    expect(key.algorithm.name).toBe('AES-GCM')
    expect(key.algorithm.length).toBe(256)
  })

  it('encrypts and decrypts a field correctly', async () => {
    const salt = generateSalt()
    const key = await deriveKeyFromPassphrase('TestPassword123!', salt)
    const plaintext = 'John Doe'
    const encrypted = await encryptField(plaintext, key)
    expect(encrypted).not.toBe(plaintext)
    expect(typeof encrypted).toBe('string')
    const decrypted = await decryptField(encrypted, key)
    expect(decrypted).toBe(plaintext)
  })

  it('produces different ciphertext for same plaintext (fresh IV)', async () => {
    const salt = generateSalt()
    const key = await deriveKeyFromPassphrase('TestPassword123!', salt)
    const enc1 = await encryptField('same data', key)
    const enc2 = await encryptField('same data', key)
    expect(enc1).not.toBe(enc2)
  })

  it('fails to decrypt with wrong key', async () => {
    const salt = generateSalt()
    const key1 = await deriveKeyFromPassphrase('CorrectPassword1!', salt)
    const key2 = await deriveKeyFromPassphrase('WrongPassword123!', salt)
    const encrypted = await encryptField('secret data', key1)
    const result = await decryptField(encrypted, key2)
    expect(result).not.toBe('secret data')
  })

  it('handles null/empty/undefined fields gracefully', async () => {
    const salt = generateSalt()
    const key = await deriveKeyFromPassphrase('TestPassword123!', salt)
    expect(await encryptField(null, key)).toBeNull()
    expect(await encryptField(undefined, key)).toBeUndefined()
    expect(await encryptField('', key)).toBe('')
  })

  it('encrypts/decrypts multiple fields with encryptFields/decryptFields', async () => {
    const salt = generateSalt()
    const key = await deriveKeyFromPassphrase('TestPassword123!', salt)
    const data = { patientName: 'Jane Doe', patientPhone: '555-1234', status: 'active' }
    const encrypted = await encryptFields(data, ['patientName', 'patientPhone'], key)
    expect(encrypted.patientName).not.toBe('Jane Doe')
    expect(encrypted.patientPhone).not.toBe('555-1234')
    expect(encrypted.status).toBe('active')
    const decrypted = await decryptFields(encrypted, ['patientName', 'patientPhone'], key)
    expect(decrypted.patientName).toBe('Jane Doe')
    expect(decrypted.patientPhone).toBe('555-1234')
  })


  it('converts salt to/from base64 correctly', () => {
    const salt = generateSalt()
    const b64 = saltToBase64(salt)
    const restored = base64ToSalt(b64)
    expect(Array.from(restored)).toEqual(Array.from(salt))
  })
})

import {
  generateKeyPair,
  signData,
  verifySignature,
  exportPublicKey,
  importPublicKey
} from '../utils/digitalSignature.js'

describe('ECDSA P-256 Digital Signatures (digitalSignature.js)', () => {
  it('generates an ECDSA P-256 key pair', async () => {
    const keyPair = await generateKeyPair()
    expect(keyPair.publicKey).toBeDefined()
    expect(keyPair.privateKey).toBeDefined()
    expect(keyPair.publicKey.algorithm.name).toBe('ECDSA')
    expect(keyPair.publicKey.algorithm.namedCurve).toBe('P-256')
  })

  it('signs data and verifies with correct key', async () => {
    const keyPair = await generateKeyPair()
    const data = { patientName: 'John', diagnosis: 'Flu', medicines: ['Aspirin'] }
    const signature = await signData(keyPair.privateKey, data)
    expect(typeof signature).toBe('string')
    const valid = await verifySignature(keyPair.publicKey, signature, data)
    expect(valid).toBe(true)
  })

  it('rejects tampered data', async () => {
    const keyPair = await generateKeyPair()
    const data = { patientName: 'John', diagnosis: 'Flu' }
    const signature = await signData(keyPair.privateKey, data)
    const tampered = { patientName: 'John', diagnosis: 'Cancer' }
    const valid = await verifySignature(keyPair.publicKey, signature, tampered)
    expect(valid).toBe(false)
  })

  it('rejects verification with wrong key', async () => {
    const keyPair1 = await generateKeyPair()
    const keyPair2 = await generateKeyPair()
    const data = { test: 'data' }
    const signature = await signData(keyPair1.privateKey, data)
    const valid = await verifySignature(keyPair2.publicKey, signature, data)
    expect(valid).toBe(false)
  })

  it('deep-sorts nested objects for consistent canonical form', async () => {
    const keyPair = await generateKeyPair()
    const data1 = { b: { z: 1, a: 2 }, a: 'hello' }
    const data2 = { a: 'hello', b: { a: 2, z: 1 } }
    const sig1 = await signData(keyPair.privateKey, data1)
    const valid = await verifySignature(keyPair.publicKey, sig1, data2)
    expect(valid).toBe(true)
  })

  it('exports and imports public key via JWK', async () => {
    const keyPair = await generateKeyPair()
    const jwk = await exportPublicKey(keyPair.publicKey)
    expect(jwk.kty).toBe('EC')
    expect(jwk.crv).toBe('P-256')
    const imported = await importPublicKey(jwk)
    const data = { test: 'roundtrip' }
    const sig = await signData(keyPair.privateKey, data)
    const valid = await verifySignature(imported, sig, data)
    expect(valid).toBe(true)
  })
})

import { computePaymentHash, verifyPaymentHash } from '../utils/integrityHash.js'

describe('HMAC-SHA256 Payment Integrity (integrityHash.js)', () => {
  it('computes a deterministic hash for same data', async () => {
    const data = { invoiceId: 'inv-1', amount: 500, method: 'cash', processedBy: 'uid-1', transactionId: 'tx-1' }
    const hash1 = await computePaymentHash(data)
    const hash2 = await computePaymentHash(data)
    expect(hash1).toBe(hash2)
  })

  it('produces different hashes for different amounts', async () => {
    const base = { invoiceId: 'inv-1', method: 'cash', processedBy: 'uid-1', transactionId: 'tx-1' }
    const hash1 = await computePaymentHash({ ...base, amount: 500 })
    const hash2 = await computePaymentHash({ ...base, amount: 501 })
    expect(hash1).not.toBe(hash2)
  })

  it('verifies valid hash', async () => {
    const data = { invoiceId: 'inv-1', amount: 500, method: 'cash', processedBy: 'uid-1', transactionId: 'tx-1' }
    const hash = await computePaymentHash(data)
    expect(await verifyPaymentHash(data, hash)).toBe(true)
  })

  it('rejects tampered data', async () => {
    const data = { invoiceId: 'inv-1', amount: 500, method: 'cash', processedBy: 'uid-1', transactionId: 'tx-1' }
    const hash = await computePaymentHash(data)
    const tampered = { ...data, amount: 9999 }
    expect(await verifyPaymentHash(tampered, hash)).toBe(false)
  })
})

import { createDualSignature, verifyDualSignature } from '../utils/setProtocol.js'

describe('SET Dual Signature (setProtocol.js)', () => {
  it('creates a dual signature with three components', async () => {
    const oi = { invoiceId: 'inv-1', items: ['Consultation'], totalAmount: 500 }
    const pi = { amount: 500, method: 'cash', transactionId: 'tx-1' }
    const result = await createDualSignature(oi, pi)
    expect(result.orderInfoHash).toBeDefined()
    expect(result.paymentInfoHash).toBeDefined()
    expect(result.dualSignature).toBeDefined()
    expect(typeof result.dualSignature).toBe('string')
  })

  it('verifies matching data', async () => {
    const oi = { invoiceId: 'inv-1', totalAmount: 500 }
    const pi = { amount: 500, method: 'card' }
    const { dualSignature } = await createDualSignature(oi, pi)
    expect(await verifyDualSignature(oi, pi, dualSignature)).toBe(true)
  })

  it('rejects tampered order info', async () => {
    const oi = { invoiceId: 'inv-1', totalAmount: 500 }
    const pi = { amount: 500, method: 'card' }
    const { dualSignature } = await createDualSignature(oi, pi)
    const tamperedOi = { invoiceId: 'inv-1', totalAmount: 9999 }
    expect(await verifyDualSignature(tamperedOi, pi, dualSignature)).toBe(false)
  })

  it('rejects tampered payment info', async () => {
    const oi = { totalAmount: 500 }
    const pi = { amount: 500, method: 'card' }
    const { dualSignature } = await createDualSignature(oi, pi)
    const tamperedPi = { amount: 500, method: 'cash' }
    expect(await verifyDualSignature(oi, tamperedPi, dualSignature)).toBe(false)
  })
})

import {
  validatePatientName,
  validatePhone,
  validateEmail,
  validateAge,
  validateAmount,
  validatePasswordStrength
} from '../utils/validation.js'

describe('Input Validation (validation.js)', () => {
  describe('validatePatientName', () => {
    it('accepts valid names', () => {
      expect(validatePatientName('John Doe').valid).toBe(true)
      expect(validatePatientName("O'Brien").valid).toBe(true)
      expect(validatePatientName('Jean-Pierre').valid).toBe(true)
    })
    it('accepts Unicode names', () => {
      expect(validatePatientName('Munoz').valid).toBe(true)
      expect(validatePatientName('Bjork').valid).toBe(true)
    })
    it('rejects empty/short names', () => {
      expect(validatePatientName('').valid).toBe(false)
      expect(validatePatientName('A').valid).toBe(false)
    })
    it('rejects names with script injection', () => {
      expect(validatePatientName('<script>alert(1)</script>').valid).toBe(false)
    })
    it('rejects null/undefined', () => {
      expect(validatePatientName(null).valid).toBe(false)
      expect(validatePatientName(undefined).valid).toBe(false)
    })
  })

  describe('validatePhone', () => {
    it('accepts valid phones', () => {
      expect(validatePhone('+91 98765 43210').valid).toBe(true)
      expect(validatePhone('555-1234').valid).toBe(true)
      expect(validatePhone('(555) 123-4567').valid).toBe(true)
    })
    it('rejects too short', () => {
      expect(validatePhone('123').valid).toBe(false)
    })
    it('rejects letters', () => {
      expect(validatePhone('555-CALL').valid).toBe(false)
    })
  })

  describe('validateEmail', () => {
    it('accepts valid emails', () => {
      expect(validateEmail('user@example.com').valid).toBe(true)
      expect(validateEmail('first.last@hospital.org').valid).toBe(true)
    })
    it('rejects invalid format', () => {
      expect(validateEmail('notanemail').valid).toBe(false)
      expect(validateEmail('@no-local.com').valid).toBe(false)
    })
  })

  describe('validateAge', () => {
    it('accepts valid ages', () => {
      expect(validateAge(25).valid).toBe(true)
      expect(validateAge(0).valid).toBe(true)
      expect(validateAge(150).valid).toBe(true)
    })
    it('rejects out of range', () => {
      expect(validateAge(-1).valid).toBe(false)
      expect(validateAge(151).valid).toBe(false)
    })
  })

  describe('validateAmount', () => {
    it('accepts valid amounts', () => {
      expect(validateAmount('500').valid).toBe(true)
      expect(validateAmount('99.99').valid).toBe(true)
    })
    it('rejects junk input like "10abc"', () => {
      expect(validateAmount('10abc').valid).toBe(false)
    })
    it('rejects negative amounts', () => {
      expect(validateAmount('-5').valid).toBe(false)
    })
    it('rejects more than 2 decimals', () => {
      expect(validateAmount('10.999').valid).toBe(false)
    })
  })

  describe('validatePasswordStrength', () => {
    it('accepts strong passwords', () => {
      const result = validatePasswordStrength('MyStr0ng!Pass')
      expect(result.valid).toBe(true)
      expect(result.score).toBe(5)
    })
    it('rejects short passwords', () => {
      expect(validatePasswordStrength('Short1!').valid).toBe(false)
    })
    it('accepts any non-alphanumeric as special', () => {
      expect(validatePasswordStrength('MyPassword12#').valid).toBe(true)
      expect(validatePasswordStrength('MyPassword12_').valid).toBe(true)
      expect(validatePasswordStrength('MyPassword12^').valid).toBe(true)
    })
    it('handles null/undefined without crashing', () => {
      expect(validatePasswordStrength(null).valid).toBe(false)
      expect(validatePasswordStrength(undefined).valid).toBe(false)
      expect(validatePasswordStrength('').valid).toBe(false)
    })
  })
})

import { sanitizeInput, escapeHTML } from '../utils/sanitize.js'

describe('XSS Sanitization (sanitize.js)', () => {
  it('strips HTML tags from input', () => {
    expect(sanitizeInput('<script>alert("xss")</script>')).toBe('')
    expect(sanitizeInput('<b>Bold</b> text')).toBe('Bold text')
    expect(sanitizeInput('<img src=x onerror=alert(1)>')).toBe('')
  })

  it('preserves plain text', () => {
    expect(sanitizeInput('John Doe')).toBe('John Doe')
    expect(sanitizeInput('Dr. Smith')).toBe('Dr. Smith')
  })

  it('escapes HTML entities', () => {
    expect(escapeHTML('<script>')).toBe('&lt;script&gt;')
    expect(escapeHTML('"quoted"')).toBe('&quot;quoted&quot;')
    expect(escapeHTML("it's")).toBe('it&#x27;s')
    expect(escapeHTML('a&b')).toBe('a&amp;b')
  })

  it('handles non-string input', () => {
    expect(sanitizeInput(123)).toBe(123)
    expect(escapeHTML(null)).toBe('') // always returns a safe string for HTML interpolation
  })
})

import { maskPhone, maskEmail } from '../utils/dataMasking.js'

describe('PHI Data Masking (dataMasking.js)', () => {
  it('masks phone numbers showing last 4 digits', () => {
    expect(maskPhone('+91 98765 43210')).toBe('***3210')
    expect(maskPhone('555-1234')).toBe('***1234')
  })

  it('masks email showing first char + domain', () => {
    expect(maskEmail('john@hospital.com')).toBe('j***@hospital.com')
    expect(maskEmail('alice.smith@clinic.org')).toBe('a***@clinic.org')
  })

  it('handles null/empty gracefully', () => {
    expect(maskPhone(null)).toBeNull()
    expect(maskPhone('')).toBe('')
    expect(maskEmail(null)).toBeNull()
    expect(maskEmail('')).toBe('')
  })
})

describe('escapeHTML / safeNumber hardening (sanitize.js)', async () => {
  const { escapeHTML, safeNumber } = await import('../utils/sanitize.js')

  it('escapes non-string values instead of passing them through', () => {
    // Array.prototype.toString() would emit raw HTML if left unescaped.
    expect(escapeHTML(['<img src=x onerror=alert(1)>'])).toBe('&lt;img src=x onerror=alert(1)&gt;')
    expect(escapeHTML(42)).toBe('42')
    expect(escapeHTML(null)).toBe('')
    expect(escapeHTML(undefined)).toBe('')
  })

  it('renders non-numeric "numbers" from the database as 0', () => {
    expect(safeNumber('<script>alert(1)</script>')).toBe('0')
    expect(safeNumber(undefined)).toBe('0')
    expect(safeNumber(1500)).toBe((1500).toLocaleString())
    expect(safeNumber('12')).toBe('12')
  })
})

describe('encryptFields fails closed (crypto.js)', async () => {
  const { encryptFields } = await import('../utils/crypto.js')
  it('refuses to return plaintext PHI when no key is available', async () => {
    await expect(encryptFields({ patientName: 'Jane' }, ['patientName'], null))
      .rejects.toThrow(/unencrypted/)
  })
})

describe('CSV export hardening (sanitize.js)', async () => {
  const { csvCell, toCSV } = await import('../utils/sanitize.js')
  it('neutralises spreadsheet formulas (CSV injection)', () => {
    expect(csvCell('=HYPERLINK("http://x","y")')).toBe(`"'=HYPERLINK(""http://x"",""y"")"`)
    for (const p of ['+1', '-1', '@SUM(A1)']) expect(csvCell(p).startsWith(`"'`)).toBe(true)
  })
  it('quotes cells so commas and newlines cannot break columns', () => {
    expect(toCSV([['Doe, Jane', 'a\nb', 5]])).toBe('"Doe, Jane","a\nb","5"')
  })
})

describe('Object PHI fields (vitalSigns) round-trip through encryption', async () => {
  const { encryptFields, decryptFields, deriveKeyFromPassphrase } = await import('../utils/crypto.js')
  const { PHI } = await import('../utils/phiFields.js')
  it('encrypts clinical appointment fields and restores objects', async () => {
    const key = await deriveKeyFromPassphrase('test-passphrase', new Uint8Array(16))
    const appt = { patientName: 'Jane', symptoms: 'cough', vitalSigns: { heartRate: '72', bloodPressure: '120/80' } }
    const enc = await encryptFields(appt, PHI.appointments, key)
    expect(enc.symptoms).not.toBe('cough')
    expect(typeof enc.vitalSigns).toBe('string')
    const dec = await decryptFields(enc, PHI.appointments, key)
    expect(dec).toEqual(appt)
  })
})
