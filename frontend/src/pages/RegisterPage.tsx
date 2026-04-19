import React, { useState } from 'react'
import { useNavigate, Link } from 'react-router-dom'
import { Shield } from 'lucide-react'
import { authApi } from '../api/client'
import toast from 'react-hot-toast'

const ROLES = [
  { value: 'ciso', label: 'CISO / Security Head' },
  { value: 'it_manager', label: 'IT Manager' },
  { value: 'developer', label: 'Developer' },
  { value: 'compliance_officer', label: 'Compliance Officer' },
]

export default function RegisterPage() {
  const [form, setForm] = useState({ email: '', full_name: '', password: '', role: 'it_manager', organization: '' })
  const [loading, setLoading] = useState(false)
  const navigate = useNavigate()

  const set = (k: string) => (e: React.ChangeEvent<HTMLInputElement | HTMLSelectElement>) =>
    setForm((f) => ({ ...f, [k]: e.target.value }))

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    setLoading(true)
    try {
      await authApi.register(form)
      toast.success('Account created! Please sign in.')
      navigate('/login')
    } catch (err: any) {
      toast.error(err.response?.data?.detail || 'Registration failed')
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="min-h-screen bg-slate-950 flex items-center justify-center p-4">
      <div className="w-full max-w-md">
        <div className="text-center mb-8">
          <div className="w-16 h-16 bg-blue-600 rounded-2xl flex items-center justify-center mx-auto mb-4">
            <Shield className="w-9 h-9 text-white" />
          </div>
          <h1 className="text-2xl font-bold text-white">Create Account</h1>
          <p className="text-slate-400 text-sm mt-1">iSecNet EYE Pro</p>
        </div>
        <div className="card">
          <form onSubmit={handleSubmit} className="space-y-4">
            {[
              { key: 'full_name', label: 'Full Name', type: 'text', placeholder: 'John Doe' },
              { key: 'email', label: 'Work Email', type: 'email', placeholder: 'you@company.com' },
              { key: 'organization', label: 'Organization', type: 'text', placeholder: 'Acme Corp' },
              { key: 'password', label: 'Password', type: 'password', placeholder: 'Min 8 characters' },
            ].map(({ key, label, type, placeholder }) => (
              <div key={key}>
                <label className="block text-sm text-slate-400 mb-1">{label}</label>
                <input type={type} className="input" placeholder={placeholder} value={(form as any)[key]} onChange={set(key)} required />
              </div>
            ))}
            <div>
              <label className="block text-sm text-slate-400 mb-1">Role</label>
              <select className="input" value={form.role} onChange={set('role')}>
                {ROLES.map((r) => <option key={r.value} value={r.value}>{r.label}</option>)}
              </select>
            </div>
            <button type="submit" disabled={loading} className="btn-primary w-full">
              {loading ? 'Creating account...' : 'Create Account'}
            </button>
          </form>
          <p className="text-center text-sm text-slate-400 mt-4">
            Already have an account?{' '}
            <Link to="/login" className="text-blue-400 hover:text-blue-300">Sign in</Link>
          </p>
        </div>
      </div>
    </div>
  )
}
