import { useState, useEffect } from 'react'
import { useAuth } from '../../../hooks/useAuth'
import { Link, useParams } from 'react-router-dom'
import toast from 'react-hot-toast'
import LogoutButton from '../../../components/LogoutButton'
import { downloadPrescriptionPDF, openPrescriptionPDF, printPrescriptionPDF } from '../../receptionist/prescriptions/PrescriptionPdfGenerator'
import { 
  User, 
  Calendar, 
  Clock, 
  Phone, 
  Mail, 
  ArrowLeft,
  Pill,
  FileText,
  Printer,
  Download,
  AlertTriangle,
  CheckCircle,
  Package,
  Activity
} from 'lucide-react'
import { doc, getDoc } from 'firebase/firestore'
import { db } from '../../../firebase/config'
import { importPublicKey, verifySignature } from '../../../utils/digitalSignature'
import { decryptFields } from '../../../utils/crypto'
import { logError } from '../../../utils/secureLogger'
import { PHI } from '../../../utils/phiFields'

export default function ViewPrescription() {
  const { currentUser: _, encryptionKey } = useAuth()
  const { id } = useParams()
  const [prescription, setPrescription] = useState(null)
  const [loading, setLoading] = useState(true)
  const [signatureStatus, setSignatureStatus] = useState(null) // null | 'verified' | 'tampered' | 'unsigned'
  const [signerName, setSignerName] = useState('')

  useEffect(() => {
    const fetchPrescription = async () => {
      if (!id) return

      try {
        const prescriptionDoc = await getDoc(doc(db, 'prescriptions', id))
        if (prescriptionDoc.exists()) {
          let data = { id: prescriptionDoc.id, ...prescriptionDoc.data() }
          // Decrypt PHI fields
          if (encryptionKey) {
            data = await decryptFields(data, PHI.prescriptions, encryptionKey)
          }
          setPrescription(data)

          // Verify digital signature
          if (data.digitalSignature && data.doctorId) {
            try {
              const doctorDoc = await getDoc(doc(db, 'staffData', data.doctorId))
              if (doctorDoc.exists() && doctorDoc.data().publicKey) {
                const publicKey = await importPublicKey(doctorDoc.data().publicKey)
                // Signer name comes from staffData (rules-protected), never from the
                // client-supplied doctorName stored on the prescription itself.
                setSignerName(doctorDoc.data().fullName || data.doctorId)
                const criticalData = {
                  patientName: data.patientName,
                  diagnosis: data.diagnosis,
                  medicines: data.medicines,
                  doctorId: data.doctorId
                }
                const valid = await verifySignature(publicKey, data.digitalSignature, criticalData)
                setSignatureStatus(valid ? 'verified' : 'tampered')
              } else {
                setSignatureStatus('tampered') // fail closed: a signature exists but can't be verified
              }
            } catch {
              setSignatureStatus('tampered') // fail closed: a signature exists but can't be verified
            }
          } else {
            setSignatureStatus('unsigned')
          }
        } else {
          toast.error('Prescription not found')
        }
      } catch (error) {
        logError('fetchPrescription', error)
        toast.error('Error loading prescription')
      } finally {
        setLoading(false)
      }
    }

    fetchPrescription()
  }, [id, encryptionKey])

  const getStatusColor = (status) => {
    switch (status) {
      case 'active': return 'text-green-400 bg-green-400/10'
      case 'completed': return 'text-blue-400 bg-blue-400/10'
      case 'discontinued': return 'text-red-400 bg-red-400/10'
      case 'pending': return 'text-yellow-400 bg-yellow-400/10'
      default: return 'text-gray-400 bg-gray-400/10'
    }
  }

  const getStatusIcon = (status) => {
    switch (status) {
      case 'active': return <Pill className="w-4 h-4" />
      case 'completed': return <FileText className="w-4 h-4" />
      case 'discontinued': return <AlertTriangle className="w-4 h-4" />
      case 'pending': return <Clock className="w-4 h-4" />
      default: return <FileText className="w-4 h-4" />
    }
  }

  const getTimingLabel = (timing) => {
    switch (timing) {
      case 'before_meal': return 'Before Meal'
      case 'after_meal': return 'After Meal'
      case 'empty_stomach': return 'Empty Stomach'
      case 'bedtime': return 'Bedtime'
      case 'as_needed': return 'As Needed'
      default: return timing
    }
  }

  const handlePrint = () => {
    try {
      const success = printPrescriptionPDF(prescription)
      if (success) {
        toast.success('Opening print dialog...')
      } else {
        toast.error('Failed to generate print view')
      }
    } catch (error) {
      logError('print', error)
      toast.error('Error generating print view')
    }
  }

  const handleDownload = () => {
    try {
      const success = downloadPrescriptionPDF(prescription)
      if (success) {
        toast.success('PDF download started')
      } else {
        toast.error('Failed to generate PDF')
      }
    } catch (error) {
      logError('pdfGeneration', error)
      toast.error('Error generating PDF')
    }
  }

  const handleViewPDF = () => {
    try {
      const success = openPrescriptionPDF(prescription)
      if (success) {
        toast.success('Opening PDF in new tab...')
      } else {
        toast.error('Failed to open PDF')
      }
    } catch (error) {
      logError('pdfView', error)
      toast.error('Error opening PDF')
    }
  }

  if (loading) {
    return (
      <div className="min-h-screen bg-gradient-to-br from-slate-900 via-blue-900 to-slate-900 text-white flex items-center justify-center">
        <div className="text-center">
          <div className="animate-spin rounded-full h-12 w-12 border-b-2 border-blue-400 mx-auto"></div>
          <p className="text-slate-400 mt-4">Loading prescription...</p>
        </div>
      </div>
    )
  }

  if (!prescription) {
    return (
      <div className="min-h-screen bg-gradient-to-br from-slate-900 via-blue-900 to-slate-900 text-white flex items-center justify-center">
        <div className="text-center">
          <FileText className="w-16 h-16 text-slate-400 mx-auto mb-4" />
          <p className="text-slate-400">Prescription not found</p>
          <Link
            to="/doctor/prescriptions"
            className="mt-4 inline-flex items-center space-x-2 px-4 py-2 bg-blue-500 hover:bg-blue-600 text-white rounded-lg transition-colors"
          >
            <ArrowLeft className="w-4 h-4" />
            <span>Back to Prescriptions</span>
          </Link>
        </div>
      </div>
    )
  }

  return (
    <div className="min-h-screen bg-gradient-to-br from-slate-900 via-blue-900 to-slate-900 text-white">
      {/* Header */}
      <header className="bg-white/5 backdrop-blur-xl border-b border-white/10 p-4">
        <div className="max-w-7xl mx-auto flex justify-between items-center">
          <div className="flex items-center space-x-3">
            <Link 
              to="/doctor/prescriptions"
              className="flex items-center space-x-2 px-3 py-2 bg-blue-500/20 hover:bg-blue-500/30 text-blue-400 rounded-lg transition-colors"
            >
              <ArrowLeft className="w-4 h-4" />
              <span className="text-sm font-medium">Back to Prescriptions</span>
            </Link>
            <div className="w-10 h-10 bg-green-500/20 rounded-xl flex items-center justify-center">
              <FileText className="w-6 h-6 text-green-400" />
            </div>
            <div>
              <h1 className="text-xl font-bold">Prescription Details</h1>
              <p className="text-sm text-slate-400">View prescription information</p>
            </div>
          </div>
          <div className="flex items-center space-x-3">
            <button
              onClick={handleViewPDF}
              className="flex items-center space-x-2 px-4 py-2 bg-purple-500 hover:bg-purple-600 text-white rounded-lg transition-colors"
            >
              <FileText className="w-4 h-4" />
              <span>View PDF</span>
            </button>
            <button
              onClick={handlePrint}
              className="flex items-center space-x-2 px-4 py-2 bg-blue-500 hover:bg-blue-600 text-white rounded-lg transition-colors"
            >
              <Printer className="w-4 h-4" />
              <span>Print</span>
            </button>
            <button
              onClick={handleDownload}
              className="flex items-center space-x-2 px-4 py-2 bg-green-500 hover:bg-green-600 text-white rounded-lg transition-colors"
            >
              <Download className="w-4 h-4" />
              <span>Download PDF</span>
            </button>
            <LogoutButton />
          </div>
        </div>
      </header>

      {/* Main Content */}
      <main className="max-w-4xl mx-auto p-6">
        <div className="space-y-6">
          {/* Prescription Header */}
          <div className="bg-white/5 border border-white/10 rounded-2xl p-6 backdrop-blur-xl">
            <div className="flex justify-between items-start mb-4">
              <div>
                <h2 className="text-2xl font-bold mb-2">Medical Prescription</h2>
                <p className="text-slate-400">Prescription ID: {prescription.id}</p>
              </div>
              <div className="flex space-x-2">
                <span className={`px-3 py-1 rounded-full text-sm font-medium flex items-center space-x-2 ${getStatusColor(prescription.status)}`}>
                  {getStatusIcon(prescription.status)}
                  <span className="capitalize">{prescription.status}</span>
                </span>
              </div>
            </div>

            {/* Digital Signature Verification Badge */}
            {signatureStatus && (
              <div className={`mb-4 px-4 py-2 rounded-lg flex items-center space-x-2 text-sm ${
                signatureStatus === 'verified' ? 'bg-green-500/10 border border-green-500/20 text-green-400' :
                signatureStatus === 'tampered' ? 'bg-red-500/10 border border-red-500/20 text-red-400' :
                'bg-slate-500/10 border border-slate-500/20 text-slate-400'
              }`}>
                {signatureStatus === 'verified' && <><CheckCircle className="w-4 h-4" /><span>Signature verified (signed by Dr. {signerName}): patient name, diagnosis and medicines are unaltered</span></>}
                {signatureStatus === 'tampered' && <><AlertTriangle className="w-4 h-4" /><span>WARNING: Signature verification failed — Prescription may have been tampered with</span></>}
                {signatureStatus === 'unsigned' && <><FileText className="w-4 h-4" /><span>No digital signature — Created before signing was enabled</span></>}
              </div>
            )}

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-sm">
              <div>
                <span className="text-slate-400">Date:</span>
                <span className="ml-2 text-white">{prescription.prescriptionDate}</span>
              </div>
              <div>
                <span className="text-slate-400">Doctor:</span>
                <span className="ml-2 text-white">{prescription.doctorName}</span>
              </div>
            </div>
          </div>

          {/* Patient Information */}
          <div className="bg-white/5 border border-white/10 rounded-2xl p-6 backdrop-blur-xl">
            <h3 className="text-lg font-semibold mb-4 flex items-center space-x-2">
              <User className="w-5 h-5 text-blue-400" />
              <span>Patient Information</span>
            </h3>
            
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div>
                <span className="text-slate-400">Name:</span>
                <span className="ml-2 text-white font-medium">{prescription.patientName}</span>
              </div>
              <div>
                <span className="text-slate-400">Age:</span>
                <span className="ml-2 text-white">{prescription.patientAge} years</span>
              </div>
              <div>
                <span className="text-slate-400">Gender:</span>
                <span className="ml-2 text-white">{prescription.patientGender}</span>
              </div>
              <div>
                <span className="text-slate-400">Phone:</span>
                <span className="ml-2 text-white">{prescription.patientPhone}</span>
              </div>
              <div className="md:col-span-2">
                <span className="text-slate-400">Email:</span>
                <span className="ml-2 text-white">{prescription.patientEmail}</span>
              </div>
            </div>
          </div>

          {/* Diagnosis and Symptoms */}
          <div className="bg-white/5 border border-white/10 rounded-2xl p-6 backdrop-blur-xl">
            <h3 className="text-lg font-semibold mb-4 flex items-center space-x-2">
              <AlertTriangle className="w-5 h-5 text-yellow-400" />
              <span>Diagnosis & Symptoms</span>
            </h3>
            
            <div className="space-y-4">
              {prescription.diagnosis && (
                <div>
                  <h4 className="text-sm font-medium text-slate-300 mb-2">Diagnosis:</h4>
                  <p className="text-white">{prescription.diagnosis}</p>
                </div>
              )}
              
              {prescription.symptoms && (
                <div>
                  <h4 className="text-sm font-medium text-slate-300 mb-2">Symptoms:</h4>
                  <p className="text-white">{prescription.symptoms}</p>
                </div>
              )}
            </div>
          </div>

          {/* Medicines */}
          <div className="bg-white/5 border border-white/10 rounded-2xl p-6 backdrop-blur-xl">
            <h3 className="text-lg font-semibold mb-4 flex items-center space-x-2">
              <Pill className="w-5 h-5 text-green-400" />
              <span>Prescribed Medicines ({prescription.medicines?.length || 0})</span>
            </h3>
            
            <div className="space-y-4">
              {prescription.medicines?.map((medicine, index) => (
                <div key={medicine.id || index} className="bg-white/5 border border-white/10 rounded-lg p-4">
                  <div className="flex justify-between items-start mb-3">
                    <div>
                      <h4 className="font-medium text-lg">{medicine.name}</h4>
                      <p className="text-slate-400">{medicine.category}</p>
                    </div>
                    <span className="text-sm text-slate-400">#{index + 1}</span>
                  </div>
                  
                  <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4 text-sm">
                    <div>
                      <span className="text-slate-400">Dosage:</span>
                      <span className="ml-2 text-white">{medicine.dosage}</span>
                    </div>
                    <div>
                      <span className="text-slate-400">Frequency:</span>
                      <span className="ml-2 text-white">{medicine.frequency}</span>
                    </div>
                    <div>
                      <span className="text-slate-400">Duration:</span>
                      <span className="ml-2 text-white">{medicine.duration}</span>
                    </div>
                    <div>
                      <span className="text-slate-400">Timing:</span>
                      <span className="ml-2 text-white">{getTimingLabel(medicine.timing)}</span>
                    </div>
                  </div>
                  
                  {medicine.specialInstructions && (
                    <div className="mt-3">
                      <span className="text-slate-400 text-sm">Special Instructions:</span>
                      <p className="text-white text-sm mt-1">{medicine.specialInstructions}</p>
                    </div>
                  )}
                </div>
              ))}
            </div>
          </div>

          {/* Instructions and Follow-up */}
          <div className="bg-white/5 border border-white/10 rounded-2xl p-6 backdrop-blur-xl">
            <h3 className="text-lg font-semibold mb-4 flex items-center space-x-2">
              <CheckCircle className="w-5 h-5 text-blue-400" />
              <span>Instructions & Follow-up</span>
            </h3>
            
            <div className="space-y-4">
              {prescription.instructions && (
                <div>
                  <h4 className="text-sm font-medium text-slate-300 mb-2">General Instructions:</h4>
                  <p className="text-white">{prescription.instructions}</p>
                </div>
              )}
              
              {prescription.followUpDate && (
                <div>
                  <h4 className="text-sm font-medium text-slate-300 mb-2">Follow-up Date:</h4>
                  <p className="text-white">{prescription.followUpDate}</p>
                </div>
              )}
              
              {prescription.notes && (
                <div>
                  <h4 className="text-sm font-medium text-slate-300 mb-2">Additional Notes:</h4>
                  <p className="text-white">{prescription.notes}</p>
                </div>
              )}
            </div>
          </div>

          {/* Prescription Footer */}
          <div className="bg-white/5 border border-white/10 rounded-2xl p-6 backdrop-blur-xl">
            <div className="flex justify-between items-center">
              <div>
                <p className="text-sm text-slate-400">Prescribed on: {prescription.prescriptionDate}</p>
                <p className="text-sm text-slate-400">Doctor: {prescription.doctorName}</p>
              </div>
              <div className="text-right">
                <p className="text-sm text-slate-400">Prescription ID</p>
                <p className="text-sm text-white font-mono">{prescription.id}</p>
              </div>
            </div>
          </div>
        </div>
      </main>
    </div>
  )
}
