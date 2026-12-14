import {
  createUserWithEmailAndPassword,
  signInWithEmailAndPassword,
  sendPasswordResetEmail,
  sendEmailVerification,
  updateProfile
} from 'firebase/auth'
import { doc, setDoc, getDoc, updateDoc } from 'firebase/firestore'
import { auth, db } from '../firebase/config'
import { generateKeyPair, exportPublicKey, storePrivateKey } from './digitalSignature'
import { generateSalt, saltToBase64 } from './crypto'
import { logAuditEvent } from './auditLog'
import { logError } from './secureLogger'

export const STAFF_ROLES = ['doctor', 'receptionist']
export const PENDING_ROLE = 'pending'

export async function createUserWithRole(email, password, fullName, role) {
  if (!STAFF_ROLES.includes(role)) {
    throw new Error('Invalid role.')
  }
  // Server-side password strength enforcement (defense-in-depth)
  if (!password || password.length < 12 || !/[a-z]/.test(password) || !/[A-Z]/.test(password) || !/\d/.test(password) || !/[^a-zA-Z0-9]/.test(password)) {
    throw new Error('Password must be at least 12 characters with uppercase, lowercase, digit, and special character.')
  }

  const userCredential = await createUserWithEmailAndPassword(auth, email, password)
  const user = userCredential.user

  await updateProfile(user, {
    displayName: fullName
  })

  // Send email verification — user must verify before they can log in
  await sendEmailVerification(user)

  // Generate ECDSA key pair for digital signatures
  const keyPair = await generateKeyPair()
  const publicKeyJwk = await exportPublicKey(keyPair.publicKey)
  // Store private key in IndexedDB (never sent to Firestore)
  await storePrivateKey(user.uid, keyPair.privateKey)

  // Generate encryption salt for this user
  const salt = generateSalt()

  await setDoc(doc(db, 'staffData', user.uid), {
    uid: user.uid,
    email: user.email,
    fullName: fullName,
    // The role is only a *request*: Firestore rules refuse any client write of
    // approved=true, so an administrator must approve the account before any
    // role-based permission applies (prevents self-assigned privileges).
    role: role,
    approved: false,
    emailVerified: false,
    publicKey: publicKeyJwk,
    encryptionSalt: saltToBase64(salt),
    createdAt: new Date().toISOString(),
    lastLogin: null,
  })

  await logAuditEvent('USER_SIGNUP', {
    userId: user.uid,
    userEmail: user.email,
    role
  })

  return user
}

export async function signInUser(email, password) {
  const userCredential = await signInWithEmailAndPassword(auth, email, password)
  const user = userCredential.user

  if (user.uid) {
    const userDocRef = doc(db, 'staffData', user.uid)
    const userDoc = await getDoc(userDocRef)

    if (userDoc.exists()) {
      await updateDoc(userDocRef, {
        lastLogin: new Date().toISOString()
      })
    } else {
      // No staff record found — do not create one with a default role
      // This prevents privilege escalation via unregistered accounts
      throw new Error('No staff record found. Contact an administrator.')
    }
  }

  await logAuditEvent('USER_LOGIN', {
    userId: user.uid,
    userEmail: user.email
  })

  return user
}

export async function resetUserPassword(email) {
  return await sendPasswordResetEmail(auth, email)
}


/**
 * Role the app should act on: the stored role only once an admin approved it.
 * Mirrors isApprovedStaff() in firestore-rules.txt (UI hint; rules enforce).
 */
export function resolveEffectiveRole(staffDoc) {
  if (!staffDoc || !STAFF_ROLES.includes(staffDoc.role)) return null
  return staffDoc.approved === true ? staffDoc.role : PENDING_ROLE
}

export async function fetchUserRoleFromFirestore(uid) {
  try {
    const userDoc = await getDoc(doc(db, 'staffData', uid))
    if (userDoc.exists()) {
      return resolveEffectiveRole(userDoc.data())
    }
    return null
  } catch (error) {
    logError('fetchUserRole', error)
    return null
  }
}
