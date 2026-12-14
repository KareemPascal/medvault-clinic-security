import { createContext, useEffect, useState, useRef, useCallback } from 'react'
import { signOut, onAuthStateChanged } from 'firebase/auth'
import { auth } from '../firebase/config'
import {
  createUserWithRole,
  signInUser,
  resetUserPassword,
  fetchUserRoleFromFirestore,
  STAFF_ROLES
} from '../utils/authUtils'
import { getSharedEncryptionKey, clearSharedKey } from '../utils/crypto'
import { logError } from '../utils/secureLogger'
import toast from 'react-hot-toast'

const AuthContext = createContext()

const INACTIVITY_TIMEOUT = 30 * 60 * 1000 // 30 minutes

export { AuthContext }
export function AuthProvider({ children }) {
  const [currentUser, setCurrentUser] = useState(null)
  const [userRole, setUserRole] = useState(null)
  const [encryptionKey, setEncryptionKey] = useState(null)
  const [loading, setLoading] = useState(true)
  const initialLoadDone = useRef(false)
  const inactivityTimer = useRef(null)

  // Reset inactivity timer on user activity
  const resetInactivityTimer = useCallback(() => {
    if (inactivityTimer.current) clearTimeout(inactivityTimer.current)
    inactivityTimer.current = setTimeout(async () => {
      if (auth.currentUser) {
        await signOut(auth)
        setEncryptionKey(null)
        sessionStorage.removeItem('sessionId')
        toast.error('Session expired due to inactivity. Please log in again.')
      }
    }, INACTIVITY_TIMEOUT)
  }, [])

  // Set up activity listeners when user is authenticated
  useEffect(() => {
    if (!currentUser) return

    const events = ['mousedown', 'keydown', 'scroll', 'touchstart']
    events.forEach(e => window.addEventListener(e, resetInactivityTimer))
    resetInactivityTimer()

    return () => {
      events.forEach(e => window.removeEventListener(e, resetInactivityTimer))
      if (inactivityTimer.current) clearTimeout(inactivityTimer.current)
    }
  }, [currentUser, resetInactivityTimer])

  async function signup(email, password, fullName, role) {
    const user = await createUserWithRole(email, password, fullName, role)
    // Sign out immediately — user must verify email before they can log in
    await signOut(auth)
    return user
  }

  async function login(email, password) {
    let user
    try {
      user = await signInUser(email, password)
    } catch (error) {
      // signInUser can fail *after* Firebase authenticated the user (e.g. no
      // staff record): never leave that session signed in.
      if (auth.currentUser) await signOut(auth)
      throw error
    }

    // Check email verification BEFORE setting up session state
    // This prevents the race condition where an unverified user is briefly authenticated
    if (!user.emailVerified) {
      // Return user object with a flag — Login.jsx handles the UI
      // (offers resend verification email button)
      await signOut(auth)
      return { ...user, _emailNotVerified: true }
    }

    // The PHI key is derived later by onAuthStateChanged, and only once the
    // account's role resolves to an *approved* staff role.

    // Generate session ID
    const sessionId = crypto.randomUUID()
    sessionStorage.setItem('sessionId', sessionId)

    return user
  }

  async function logout() {
    setEncryptionKey(null)
    clearSharedKey()
    sessionStorage.removeItem('sessionId')
    if (inactivityTimer.current) clearTimeout(inactivityTimer.current)
    await signOut(auth)
  }

  async function resetPassword(email) {
    return await resetUserPassword(email)
  }

  async function fetchUserRole(uid) {
    try {
      return await fetchUserRoleFromFirestore(uid)
    } catch (error) {
      logError('fetchUserRole', error)
      return null
    }
  }

  useEffect(() => {
    const unsubscribe = onAuthStateChanged(auth, async (user) => {
      if (user) {
        setCurrentUser(user)
        const role = await fetchUserRole(user.uid)
        setUserRole(role)
        // Derive the shared PHI key only for approved staff (not pending or
        // unknown accounts). Survives page refresh.
        if (STAFF_ROLES.includes(role)) {
          try {
            const key = await getSharedEncryptionKey()
            setEncryptionKey(key)
          } catch (error) {
            logError('encryptionKeyDerivation', error)
          }
        } else {
          setEncryptionKey(null)
          clearSharedKey()
        }
      } else {
        setCurrentUser(null)
        setUserRole(null)
        setEncryptionKey(null)
        clearSharedKey()
      }
      // Only set loading=false on initial load — subsequent auth changes
      // must not unmount the entire app tree (breaks async signup/login handlers)
      if (!initialLoadDone.current) {
        initialLoadDone.current = true
        setLoading(false)
      }
    })

    return unsubscribe
  }, [])

  const value = {
    currentUser,
    userRole,
    encryptionKey,
    signup,
    login,
    logout,
    resetPassword,
    loading
  }

  return (
    <AuthContext.Provider value={value}>
      {!loading && children}
    </AuthContext.Provider>
  )
}
