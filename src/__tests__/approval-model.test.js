import { describe, it, expect, vi } from 'vitest'

// authUtils imports the Firebase app; stub it so this stays a pure unit test.
vi.mock('../firebase/config', () => ({ auth: {}, db: {} }))

import { resolveEffectiveRole } from '../utils/authUtils.js'

describe('Staff approval model (authUtils.resolveEffectiveRole)', () => {
  it('returns the role only once an administrator approved it', () => {
    expect(resolveEffectiveRole({ role: 'doctor', approved: true })).toBe('doctor')
    expect(resolveEffectiveRole({ role: 'receptionist', approved: true })).toBe('receptionist')
  })

  it('treats self-registered, unapproved accounts as pending', () => {
    expect(resolveEffectiveRole({ role: 'doctor', approved: false })).toBe('pending')
    expect(resolveEffectiveRole({ role: 'doctor' })).toBe('pending')
  })

  it('does not accept truthy non-boolean approval values', () => {
    expect(resolveEffectiveRole({ role: 'doctor', approved: 'true' })).toBe('pending')
  })

  it('rejects unknown roles and missing records', () => {
    expect(resolveEffectiveRole({ role: 'admin', approved: true })).toBeNull()
    expect(resolveEffectiveRole(null)).toBeNull()
  })
})
