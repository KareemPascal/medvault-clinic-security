// Production-Safe Error Logging
// Only logs full error details in development mode
// Production: logs context string only, no sensitive stack traces or data

export function logError(context, error) {
  if (import.meta.env.DEV) {
    console.error(`[${context}]`, error)
  } else {
    console.error(`[${context}] An error occurred`)
  }
}
