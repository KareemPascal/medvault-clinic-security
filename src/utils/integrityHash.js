// HMAC-SHA256 Integrity Hashing for Payment Records
// Uses HMAC with a key derived from the transaction ID to prevent hash recomputation
// by parties who don't know the transaction ID

const HMAC_ALGO = { name: 'HMAC', hash: 'SHA-256' }

function uint8ToBase64(arr) {
  let binary = ''
  for (let i = 0; i < arr.length; i++) {
    binary += String.fromCharCode(arr[i])
  }
  return btoa(binary)
}

export async function computePaymentHash(paymentData) {
  // Use JSON with sorted keys to avoid delimiter injection ambiguity
  const canonical = JSON.stringify({
    amount: String(paymentData.amount),
    invoiceId: String(paymentData.invoiceId || ''),
    method: String(paymentData.method || ''),
    processedBy: String(paymentData.processedBy || ''),
    transactionId: String(paymentData.transactionId || '')
  })

  // Derive HMAC key from transactionId (acts as a nonce/secret)
  const encoder = new TextEncoder()
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    encoder.encode(paymentData.transactionId || 'default'),
    HMAC_ALGO,
    false,
    ['sign']
  )

  const hmac = await crypto.subtle.sign(HMAC_ALGO, keyMaterial, encoder.encode(canonical))
  return uint8ToBase64(new Uint8Array(hmac))
}

export async function verifyPaymentHash(paymentData, storedHash) {
  try {
    const computedHash = await computePaymentHash(paymentData)
    return computedHash === storedHash
  } catch {
    return false
  }
}
