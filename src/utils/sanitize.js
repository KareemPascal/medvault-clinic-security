// XSS Sanitization Utilities
// Prevents stored XSS attacks via form inputs and document.write() patterns

import DOMPurify from 'dompurify'

// Strip ALL HTML tags — use for database writes
export function sanitizeInput(dirty) {
  if (typeof dirty !== 'string') return dirty
  return DOMPurify.sanitize(dirty, { ALLOWED_TAGS: [], ALLOWED_ATTR: [] })
}

// Encode HTML entities — use for safe interpolation in document.write() / innerHTML
// Always coerces to string first: returning non-strings unchanged would let an
// array such as ['<img onerror=...>'] (whose toString() is raw HTML) bypass escaping.
export function escapeHTML(value) {
  const str = String(value ?? '')
  const map = {
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#x27;'
  }
  return str.replace(/[&<>"']/g, char => map[char])
}

// Format a stored numeric field for HTML output. Firestore does not enforce
// types, so coerce through Number(): anything non-numeric renders as 0.
export function safeNumber(value) {
  const n = Number(value)
  return escapeHTML(Number.isFinite(n) ? n.toLocaleString() : '0')
}

// CSV export: quote every cell (commas/quotes/newlines in names can't break
// columns) and neutralise spreadsheet formulas (CSV/formula injection), e.g. a
// payment reference of =HYPERLINK("http://evil","Click") would run in Excel.
export function csvCell(value) {
  let s = String(value ?? '')
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`
  return `"${s.replace(/"/g, '""')}"`
}

export function toCSV(rows) {
  return rows.map(row => row.map(csvCell).join(',')).join('\r\n')
}
