// Security Audit Trail
// Logs security-sensitive operations to Firestore auditLog collection
// Silently fails — audit logging must never break the application

import { collection, addDoc, serverTimestamp } from 'firebase/firestore'
import { db } from '../firebase/config'

export async function logAuditEvent(action, details = {}) {
  try {
    await addDoc(collection(db, 'auditLog'), {
      action,
      details,
      userId: details.userId || null,
      userEmail: details.userEmail || null,
      timestamp: serverTimestamp(),
      userAgent: navigator.userAgent,
      sessionId: sessionStorage.getItem('sessionId') || null
    })
  } catch {
    // Silently fail — never break the app for audit logging
  }
}
