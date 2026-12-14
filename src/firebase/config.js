import { initializeApp } from 'firebase/app'
import { getAuth } from 'firebase/auth'
import { getFirestore } from 'firebase/firestore'

const firebaseConfig = {
  apiKey: import.meta.env.VITE_FIREBASE_API_KEY,
  authDomain: import.meta.env.VITE_FIREBASE_AUTH_DOMAIN,
  projectId: import.meta.env.VITE_FIREBASE_PROJECT_ID,
  storageBucket: import.meta.env.VITE_FIREBASE_STORAGE_BUCKET,
  messagingSenderId: import.meta.env.VITE_FIREBASE_MESSAGING_SENDER_ID,
  appId: import.meta.env.VITE_FIREBASE_APP_ID
}

// Initialize Firebase
const app = initializeApp(firebaseConfig)

// Initialize Firebase Authentication and get a reference to the service
export const auth = getAuth(app)

// Configure auth settings for better email delivery
auth.settings.appVerificationDisabledForTesting = false

// Initialize Cloud Firestore and get a reference to the service
export const db = getFirestore(app)

// Runtime HTTPS check — warn if served over plain HTTP (except localhost/dev)
if (typeof window !== 'undefined' &&
    window.location.protocol === 'http:' &&
    !['localhost', '127.0.0.1'].includes(window.location.hostname)) {
  console.warn(
    'SECURITY WARNING: Application is being served over plain HTTP. ' +
    'All data in transit is unencrypted. Use HTTPS in production.'
  )
}

// CSRF Note: Firebase SDK uses bearer tokens (ID tokens) sent via the SDK's
// own transport, not browser cookies. This architecture inherently mitigates
// CSRF attacks since the token is not automatically attached to requests by
// the browser. Firebase Auth tokens are stored in IndexedDB and explicitly
// attached to each request by the SDK, requiring JavaScript access that a
// CSRF attacker on a different origin cannot obtain.

export default app
