import { useAuth } from '../hooks/useAuth'
import { FaArrowRightFromBracket } from 'react-icons/fa6'
import { logAuditEvent } from '../utils/auditLog'
import { logError } from '../utils/secureLogger'

export default function LogoutButton() {
  const { logout, currentUser } = useAuth()

  const handleLogout = async () => {
    try {
      await logAuditEvent('USER_LOGOUT', {
        userId: currentUser?.uid,
        userEmail: currentUser?.email
      })
      await logout()
    } catch (error) {
      logError('logout', error)
    }
  }

  return (
    <button
      onClick={handleLogout}
      className="inline-flex items-center px-4 py-2 bg-red-500 hover:bg-red-600 text-white font-medium rounded-lg transition-colors duration-200"
    >
      <FaArrowRightFromBracket className="w-4 h-4 mr-2" />
      Logout
    </button>
  )
}
