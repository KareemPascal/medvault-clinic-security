// SET (Secure Electronic Transaction) Dual Signature Protocol
// Implements the dual signature concept from SET for payment integrity:
// - Order Info (OI): invoice details the merchant sees
// - Payment Info (PI): payment details the payment processor sees
// - Dual Signature: SHA-256( SHA-256(OI) || SHA-256(PI) )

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

async function sha256(data) {
  const encoder = new TextEncoder()
  const canonical = typeof data === 'string' ? data : JSON.stringify(deepSortKeys(data))
  const hashBuffer = await crypto.subtle.digest('SHA-256', encoder.encode(canonical))
  return new Uint8Array(hashBuffer)
}

function uint8ToBase64(arr) {
  let binary = ''
  for (let i = 0; i < arr.length; i++) {
    binary += String.fromCharCode(arr[i])
  }
  return btoa(binary)
}

export async function createDualSignature(orderInfo, paymentInfo) {
  const oiHash = await sha256(orderInfo)
  const piHash = await sha256(paymentInfo)

  const combined = new Uint8Array(oiHash.length + piHash.length)
  combined.set(oiHash)
  combined.set(piHash, oiHash.length)

  const dualSigBuffer = await crypto.subtle.digest('SHA-256', combined)
  const dualSignature = uint8ToBase64(new Uint8Array(dualSigBuffer))

  return {
    orderInfoHash: uint8ToBase64(oiHash),
    paymentInfoHash: uint8ToBase64(piHash),
    dualSignature
  }
}

export async function verifyDualSignature(orderInfo, paymentInfo, storedDualSig) {
  try {
    const { dualSignature } = await createDualSignature(orderInfo, paymentInfo)
    return dualSignature === storedDualSig
  } catch {
    return false
  }
}
