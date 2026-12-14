// ECDSA P-256 Digital Signatures via Web Crypto API
// Used to sign prescriptions and invoices for integrity verification

const ALGORITHM = { name: 'ECDSA', namedCurve: 'P-256' }
const SIGN_ALGORITHM = { name: 'ECDSA', hash: 'SHA-256' }
const DB_NAME = 'ClinicSecurityKeys'
const STORE_NAME = 'privateKeys'

// Deep-sort object keys recursively for canonical JSON
function deepSortKeys(obj) {
  if (Array.isArray(obj)) return obj.map(deepSortKeys)
  if (obj !== null && typeof obj === 'object') {
    return Object.keys(obj).sort().reduce((sorted, key) => {
      sorted[key] = deepSortKeys(obj[key])
      return sorted
    }, {})
  }
  return obj
}

function canonicalize(data) {
  if (typeof data === 'string') return data
  return JSON.stringify(deepSortKeys(data))
}

// Safe base64 encoding without stack overflow
function uint8ToBase64(arr) {
  let binary = ''
  for (let i = 0; i < arr.length; i++) {
    binary += String.fromCharCode(arr[i])
  }
  return btoa(binary)
}

export async function generateKeyPair() {
  return crypto.subtle.generateKey(ALGORITHM, true, ['sign', 'verify'])
}

export async function signData(privateKey, data) {
  const encoder = new TextEncoder()
  const signature = await crypto.subtle.sign(
    SIGN_ALGORITHM,
    privateKey,
    encoder.encode(canonicalize(data))
  )
  return uint8ToBase64(new Uint8Array(signature))
}

export async function verifySignature(publicKey, signatureBase64, data) {
  try {
    const encoder = new TextEncoder()
    const signature = Uint8Array.from(atob(signatureBase64), c => c.charCodeAt(0))
    return crypto.subtle.verify(
      SIGN_ALGORITHM,
      publicKey,
      signature,
      encoder.encode(canonicalize(data))
    )
  } catch {
    return false
  }
}

export async function exportPublicKey(key) {
  return crypto.subtle.exportKey('jwk', key)
}

export async function importPublicKey(jwk) {
  return crypto.subtle.importKey('jwk', jwk, ALGORITHM, true, ['verify'])
}

// IndexedDB storage for private keys (never sent to Firestore)
function openDB() {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(DB_NAME, 1)
    request.onupgradeneeded = () => {
      const db = request.result
      if (!db.objectStoreNames.contains(STORE_NAME)) {
        db.createObjectStore(STORE_NAME)
      }
    }
    request.onsuccess = () => resolve(request.result)
    request.onerror = () => reject(request.error)
  })
}

export async function storePrivateKey(uid, key) {
  const exported = await crypto.subtle.exportKey('jwk', key)
  const db = await openDB()
  try {
    return await new Promise((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, 'readwrite')
      tx.objectStore(STORE_NAME).put(exported, uid)
      tx.oncomplete = () => resolve()
      tx.onerror = () => reject(tx.error)
    })
  } finally {
    db.close()
  }
}

export async function loadPrivateKey(uid) {
  try {
    const db = await openDB()
    try {
      const jwk = await new Promise((resolve, reject) => {
        const tx = db.transaction(STORE_NAME, 'readonly')
        const request = tx.objectStore(STORE_NAME).get(uid)
        request.onsuccess = () => resolve(request.result)
        request.onerror = () => reject(request.error)
      })
      if (!jwk) return null
      return crypto.subtle.importKey('jwk', jwk, ALGORITHM, true, ['sign'])
    } finally {
      db.close()
    }
  } catch {
    return null
  }
}
