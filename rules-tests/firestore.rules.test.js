// Firestore security-rules tests (run against the local emulator).
//   npm run test:rules
import { readFileSync } from 'node:fs'
import { afterAll, beforeAll, beforeEach, describe, it } from 'vitest'
import {
  assertFails,
  assertSucceeds,
  initializeTestEnvironment
} from '@firebase/rules-unit-testing'
import { doc, getDoc, setDoc, updateDoc, addDoc, collection, serverTimestamp, writeBatch } from 'firebase/firestore'

let env

const DOCTOR = 'doc-1'
const RECEPTION = 'rec-1'
const PENDING = 'pending-1'   // signed up, not yet approved
const STRANGER = 'stranger-1' // signed in, no staff record at all

const newStaff = (uid, role, extra = {}) => ({
  uid, email: `${uid}@example.com`, fullName: uid, role, approved: false,
  emailVerified: false, publicKey: {}, encryptionSalt: 'c2FsdA==',
  createdAt: '2026-01-01T00:00:00Z', lastLogin: null, ...extra
})

// Staff tokens carry a verified email; `unverified` simulates a modified client.
const db = (uid, { verified = true } = {}) =>
  env.authenticatedContext(uid, { email_verified: verified }).firestore()

beforeAll(async () => {
  env = await initializeTestEnvironment({
    projectId: 'demo-clinic-rules',
    firestore: { rules: readFileSync('firestore-rules.txt', 'utf8') }
  })
})

afterAll(async () => { await env?.cleanup() })

beforeEach(async () => {
  await env.clearFirestore()
  // Seed as an administrator would (bypasses rules).
  await env.withSecurityRulesDisabled(async (ctx) => {
    const admin = ctx.firestore()
    await setDoc(doc(admin, 'staffData', DOCTOR), newStaff(DOCTOR, 'doctor', { approved: true }))
    await setDoc(doc(admin, 'staffData', RECEPTION), newStaff(RECEPTION, 'receptionist', { approved: true }))
    await setDoc(doc(admin, 'staffData', PENDING), newStaff(PENDING, 'doctor'))
    await setDoc(doc(admin, 'patients', 'p1'), { name: 'ENCRYPTED' })
    await setDoc(doc(admin, 'prescriptions', 'rx1'), { doctorId: DOCTOR, items: [] })
    await setDoc(doc(admin, 'payments', 'pay1'), { amount: 100 })
    await setDoc(doc(admin, 'staffData', 'rec-2'), newStaff('rec-2', 'receptionist', { approved: true }))
    await setDoc(doc(admin, 'invoices', 'inv1'),
      { totalAmount: 100, status: 'pending', digitalSignature: 'sig-by-rec-1', signedBy: RECEPTION })
    await setDoc(doc(admin, 'prescriptions', 'rx-signed'), { doctorId: DOCTOR, digitalSignature: 'sig' })
  })
})

describe('Signup cannot self-assign privileges', () => {
  it('lets a new user create their own *unapproved* staff record', async () => {
    await assertSucceeds(setDoc(doc(db('new-1'), 'staffData', 'new-1'), newStaff('new-1', 'doctor')))
  })

  it('rejects self-approval at signup', async () => {
    await assertFails(setDoc(doc(db('new-1'), 'staffData', 'new-1'),
      newStaff('new-1', 'doctor', { approved: true })))
  })

  it('rejects unknown roles (e.g. "admin")', async () => {
    await assertFails(setDoc(doc(db('new-1'), 'staffData', 'new-1'), newStaff('new-1', 'admin')))
  })

  it('rejects creating a staff record for someone else', async () => {
    await assertFails(setDoc(doc(db('new-1'), 'staffData', 'victim'), newStaff('victim', 'doctor')))
  })

  it('rejects extra fields smuggled into the record', async () => {
    await assertFails(setDoc(doc(db('new-1'), 'staffData', 'new-1'),
      newStaff('new-1', 'doctor', { isAdmin: true })))
  })

  it('pending user cannot approve themselves or change role later', async () => {
    await assertFails(updateDoc(doc(db(PENDING), 'staffData', PENDING), { approved: true }))
    await assertFails(updateDoc(doc(db(DOCTOR), 'staffData', DOCTOR), { role: 'receptionist' }))
  })

  it('user may update their own lastLogin', async () => {
    await assertSucceeds(updateDoc(doc(db(PENDING), 'staffData', PENDING), { lastLogin: '2026-02-01' }))
  })
})

describe('Patient data is only readable by approved staff', () => {
  it('approved doctor and receptionist can read patients', async () => {
    await assertSucceeds(getDoc(doc(db(DOCTOR), 'patients', 'p1')))
    await assertSucceeds(getDoc(doc(db(RECEPTION), 'patients', 'p1')))
  })

  it('pending account cannot read patients or prescriptions', async () => {
    await assertFails(getDoc(doc(db(PENDING), 'patients', 'p1')))
    await assertFails(getDoc(doc(db(PENDING), 'prescriptions', 'rx1')))
  })

  it('approved staff with an unverified email are denied (enforced server-side)', async () => {
    await assertFails(getDoc(doc(db(DOCTOR, { verified: false }), 'patients', 'p1')))
  })

  it('signed-in account without a staff record cannot read patients', async () => {
    await assertFails(getDoc(doc(db(STRANGER), 'patients', 'p1')))
  })

  it('unauthenticated access is denied', async () => {
    await assertFails(getDoc(doc(env.unauthenticatedContext().firestore(), 'patients', 'p1')))
  })

  it('pending account can still read its own profile (to show "awaiting approval")', async () => {
    await assertSucceeds(getDoc(doc(db(PENDING), 'staffData', PENDING)))
    await assertFails(getDoc(doc(db(PENDING), 'staffData', DOCTOR)))
  })
})

describe('Role separation', () => {
  it('only doctors write prescriptions, and only as themselves', async () => {
    await assertSucceeds(setDoc(doc(db(DOCTOR), 'prescriptions', 'rx2'), { doctorId: DOCTOR }))
    await assertFails(setDoc(doc(db(DOCTOR), 'prescriptions', 'rx3'), { doctorId: 'someone-else' }))
    await assertFails(setDoc(doc(db(RECEPTION), 'prescriptions', 'rx4'), { doctorId: RECEPTION }))
    await assertFails(setDoc(doc(db(PENDING), 'prescriptions', 'rx5'), { doctorId: PENDING }))
  })

  it('payments are immutable and receptionist-only', async () => {
    await assertFails(updateDoc(doc(db(RECEPTION), 'payments', 'pay1'), { amount: 1 }))
    await assertFails(setDoc(doc(db(DOCTOR), 'payments', 'pay4'),
      { amount: 100, invoiceId: 'inv1', processedBy: DOCTOR }))
  })
})

// The client writes the payment and marks the invoice paid in one batch.
const payInvoice = (uid, payId, amount, { processedBy = uid, linkInvoice = true } = {}) => {
  const fs = db(uid)
  const batch = writeBatch(fs)
  batch.set(doc(fs, 'payments', payId), { amount, invoiceId: 'inv1', processedBy })
  if (linkInvoice) batch.update(doc(fs, 'invoices', 'inv1'), { status: 'paid', paymentId: payId })
  return batch.commit()
}

describe('Payments must settle the invoice in full', () => {
  it('a full payment committed with the invoice update succeeds', async () => {
    await assertSucceeds(payInvoice('rec-2', 'payA', 100))
  })

  it('a partial (or inflated) payment cannot mark the invoice paid', async () => {
    await assertFails(payInvoice(RECEPTION, 'payB', 1))
    await assertFails(payInvoice(RECEPTION, 'payC', 500))
  })

  it('an invoice cannot be marked paid without a matching payment', async () => {
    await assertFails(updateDoc(doc(db(RECEPTION), 'invoices', 'inv1'), { status: 'paid' }))
    await assertFails(updateDoc(doc(db(RECEPTION), 'invoices', 'inv1'), { status: 'paid', paymentId: 'pay1' }))
  })

  it('a stray payment not linked to the invoice is rejected', async () => {
    await assertFails(payInvoice(RECEPTION, 'payD', 100, { linkInvoice: false }))
  })

  it('a payment cannot be recorded in another receptionist’s name', async () => {
    await assertFails(payInvoice(RECEPTION, 'payE', 100, { processedBy: 'rec-2' }))
  })

  it('a paid invoice is final: no second payment, no edits', async () => {
    await assertSucceeds(payInvoice(RECEPTION, 'payF', 100))
    await assertFails(payInvoice(RECEPTION, 'payG', 100))
    await assertFails(updateDoc(doc(db(RECEPTION), 'invoices', 'inv1'), { totalAmount: 1 }))
  })
})

describe('Signatures cannot be stripped or spoofed', () => {
  it('another receptionist can update an invoice without touching the signature', async () => {
    await assertSucceeds(updateDoc(doc(db('rec-2'), 'invoices', 'inv1'), { dueDate: '2026-02-01' }))
  })

  it('re-signing must record the caller as signer', async () => {
    await assertSucceeds(updateDoc(doc(db('rec-2'), 'invoices', 'inv1'),
      { totalAmount: 120, digitalSignature: 'sig-by-rec-2', signedBy: 'rec-2' }))
    await assertFails(updateDoc(doc(db('rec-2'), 'invoices', 'inv1'),
      { totalAmount: 1, digitalSignature: 'forged', signedBy: RECEPTION }))
  })

  it('a signature cannot be deleted from an invoice or prescription', async () => {
    const { deleteField } = await import('firebase/firestore')
    await assertFails(updateDoc(doc(db(RECEPTION), 'invoices', 'inv1'),
      { totalAmount: 1, digitalSignature: deleteField() }))
    await assertFails(updateDoc(doc(db(DOCTOR), 'prescriptions', 'rx-signed'),
      { digitalSignature: deleteField() }))
  })

  it('cannot create an invoice signed in someone else’s name', async () => {
    await assertFails(setDoc(doc(db('rec-2'), 'invoices', 'inv2'),
      { totalAmount: 5, digitalSignature: 'x', signedBy: RECEPTION }))
    await assertSucceeds(setDoc(doc(db('rec-2'), 'invoices', 'inv3'),
      { totalAmount: 5, digitalSignature: 'x', signedBy: 'rec-2' }))
  })
})

describe('Audit log integrity', () => {
  const entry = (userId) => ({ action: 'X', details: {}, userId, timestamp: serverTimestamp() })

  it('accepts entries in your own name', async () => {
    await assertSucceeds(addDoc(collection(db(DOCTOR), 'auditLog'), entry(DOCTOR)))
  })

  it('rejects entries forged in another user’s name', async () => {
    await assertFails(addDoc(collection(db(DOCTOR), 'auditLog'), entry(RECEPTION)))
  })

  it('rejects backdated entries', async () => {
    await assertFails(addDoc(collection(db(DOCTOR), 'auditLog'),
      { ...entry(DOCTOR), timestamp: new Date('2020-01-01') }))
  })

  it('nobody can read the audit log from a client', async () => {
    await assertFails(getDoc(doc(db(DOCTOR), 'auditLog', 'any')))
  })
})
