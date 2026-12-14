// PHI Data Masking for List Views
// Masks sensitive patient data in list views, showing full data only on detail views

export function maskPhone(phone) {
  if (!phone || typeof phone !== 'string') return phone
  const digits = phone.replace(/\D/g, '')
  if (digits.length < 4) return '***'
  return '***' + digits.slice(-4)
}

export function maskEmail(email) {
  if (!email || typeof email !== 'string') return email
  const [local, domain] = email.split('@')
  if (!domain) return '***'
  const maskedLocal = local.charAt(0) + '***'
  return `${maskedLocal}@${domain}`
}
