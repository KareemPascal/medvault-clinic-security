// Input Validation Utilities
// Validates user input before Firestore writes to prevent injection and bad data

export function validatePatientName(name) {
  if (!name || typeof name !== 'string') return { valid: false, error: 'Name is required' }
  const trimmed = name.trim()
  if (trimmed.length < 2 || trimmed.length > 100) return { valid: false, error: 'Name must be 2-100 characters' }
  // Allow Unicode letters, spaces, hyphens, apostrophes, periods
  if (!/^[\p{L}\s\-'.]+$/u.test(trimmed)) return { valid: false, error: 'Name contains invalid characters' }
  return { valid: true, value: trimmed }
}

export function validatePhone(phone) {
  if (!phone || typeof phone !== 'string') return { valid: false, error: 'Phone is required' }
  const trimmed = phone.trim()
  if (trimmed.length < 7 || trimmed.length > 20) return { valid: false, error: 'Phone must be 7-20 characters' }
  if (!/^[\d\s\-+()]+$/.test(trimmed)) return { valid: false, error: 'Phone contains invalid characters' }
  return { valid: true, value: trimmed }
}

export function validateEmail(email) {
  if (!email || typeof email !== 'string') return { valid: false, error: 'Email is required' }
  const trimmed = email.trim()
  if (trimmed.length > 254) return { valid: false, error: 'Email is too long' }
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(trimmed)) return { valid: false, error: 'Invalid email format' }
  return { valid: true, value: trimmed }
}

export function validateAge(age) {
  const num = parseInt(age, 10)
  if (isNaN(num) || num < 0 || num > 150) return { valid: false, error: 'Age must be 0-150' }
  return { valid: true, value: num }
}

export function validateAmount(amount) {
  // Strict: only accept pure numeric strings or numbers
  const str = String(amount).trim()
  if (!/^\d+(\.\d{1,2})?$/.test(str)) return { valid: false, error: 'Amount must be a valid number with max 2 decimal places' }
  const num = parseFloat(str)
  if (isNaN(num) || num < 0) return { valid: false, error: 'Amount must be a positive number' }
  return { valid: true, value: num }
}

export function validatePasswordStrength(password) {
  if (!password || typeof password !== 'string') {
    return { valid: false, checks: {}, score: 0 }
  }
  const checks = {
    length: password.length >= 12,
    lowercase: /[a-z]/.test(password),
    uppercase: /[A-Z]/.test(password),
    digit: /\d/.test(password),
    special: /[^a-zA-Z0-9]/.test(password)
  }
  const score = Object.values(checks).filter(Boolean).length
  const valid = Object.values(checks).every(Boolean)
  return { valid, checks, score }
}
