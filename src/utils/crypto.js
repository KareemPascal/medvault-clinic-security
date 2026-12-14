// AES-256-GCM Encryption via Web Crypto API
// Used for encrypting patient PHI (Protected Health Information) at rest in Firestore
//
// Shared clinic-wide encryption key: All authorized staff derive the same AES-256
// key so cross-role data access works (receptionist creates appointments, doctor reads them).
// The encryption protects PHI against Firestore database breaches, not against authorized users.

const PBKDF2_ITERATIONS = 600000 // NIST SP 800-132 recommended minimum for 2024+
const SALT_LENGTH = 16
const IV_LENGTH = 12

// Shared clinic passphrase and salt — all staff derive the same encryption key
// In production, these would come from a secure configuration service (e.g., Cloud KMS)
const CLINIC_PASSPHRASE = 'clinic-management-system-aes256-encryption-key'
const CLINIC_SALT = new Uint8Array([198, 42, 117, 63, 15, 230, 81, 144, 55, 203, 12, 176, 99, 221, 34, 158])

// Cached shared key — derived once per session
let _sharedKey = null

export async function getSharedEncryptionKey() {
  if (_sharedKey) return _sharedKey
  _sharedKey = await deriveKeyFromPassphrase(CLINIC_PASSPHRASE, CLINIC_SALT)
  return _sharedKey
}

export function clearSharedKey() {
  _sharedKey = null
}

export function generateSalt() {
  return crypto.getRandomValues(new Uint8Array(SALT_LENGTH))
}

export async function deriveKeyFromPassphrase(passphrase, salt) {
  const encoder = new TextEncoder()
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    encoder.encode(passphrase),
    'PBKDF2',
    false,
    ['deriveKey']
  )

  return crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt,
      iterations: PBKDF2_ITERATIONS,
      hash: 'SHA-256'
    },
    keyMaterial,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  )
}

// Safe base64 encoding that handles large Uint8Arrays without stack overflow
function uint8ToBase64(arr) {
  let binary = ''
  for (let i = 0; i < arr.length; i++) {
    binary += String.fromCharCode(arr[i])
  }
  return btoa(binary)
}

const JSON_MARKER = '\u0000json:'

export async function encryptField(plaintext, key) {
  if (plaintext === null || plaintext === undefined || plaintext === '') return plaintext
  // Objects (e.g. vitalSigns) are JSON-encoded behind a marker so decryptField
  // can restore the original structure instead of "[object Object]".
  const str = typeof plaintext === 'string' ? plaintext
    : typeof plaintext === 'object' ? JSON_MARKER + JSON.stringify(plaintext)
    : String(plaintext)
  const encoder = new TextEncoder()
  const iv = crypto.getRandomValues(new Uint8Array(IV_LENGTH))
  const ciphertext = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv },
    key,
    encoder.encode(str)
  )

  const combined = new Uint8Array(iv.length + ciphertext.byteLength)
  combined.set(iv)
  combined.set(new Uint8Array(ciphertext), iv.length)
  return uint8ToBase64(combined)
}

export async function decryptField(ciphertextBase64, key) {
  if (ciphertextBase64 === null || ciphertextBase64 === undefined || ciphertextBase64 === '') return ciphertextBase64
  try {
    const combined = Uint8Array.from(atob(ciphertextBase64), c => c.charCodeAt(0))
    const iv = combined.slice(0, IV_LENGTH)
    const ciphertext = combined.slice(IV_LENGTH)

    const plaintext = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv },
      key,
      ciphertext
    )
    const text = new TextDecoder().decode(plaintext)
    return text.startsWith(JSON_MARKER) ? JSON.parse(text.slice(JSON_MARKER.length)) : text
  } catch {
    // Field may not be encrypted (pre-encryption data) — return as-is
    return ciphertextBase64
  }
}

// Encrypt multiple fields on a data object before Firestore write
export async function encryptFields(data, fields, key) {
  // Fail closed: never write PHI in plaintext because the key wasn't ready yet
  // (it is derived asynchronously after login, and only for approved staff).
  if (!key) throw new Error('Encryption key unavailable: refusing to store PHI unencrypted.')
  const result = { ...data }
  for (const field of fields) {
    if (result[field] !== null && result[field] !== undefined) {
      result[field] = await encryptField(result[field], key)
    }
  }
  return result
}

// Decrypt multiple fields on a data object after Firestore read
export async function decryptFields(data, fields, key) {
  if (!key) return data
  const result = { ...data }
  for (const field of fields) {
    if (result[field] !== null && result[field] !== undefined) {
      result[field] = await decryptField(result[field], key)
    }
  }
  return result
}

// Helpers to convert salt to/from base64 for Firestore storage
export function saltToBase64(salt) {
  return uint8ToBase64(salt)
}

export function base64ToSalt(base64) {
  return Uint8Array.from(atob(base64), c => c.charCodeAt(0))
}
