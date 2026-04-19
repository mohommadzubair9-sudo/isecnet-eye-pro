import React, { useState } from 'react'
import { useQuery, useMutation, useQueryClient } from 'react-query'
import { targetsApi, scansApi } from '../api/client'
import { Target as TargetType } from '../types'
import { Plus, Scan, Trash2, Globe, Server, Network, Target as TargetIcon } from 'lucide-react'
import toast from 'react-hot-toast'
import { formatDistanceToNow } from 'date-fns'

const typeIcons: Record<string, React.ElementType> = {
  domain: Globe,
  url: Globe,
  ip: Server,
  ip_range: Network,
  cidr: Network,
}

export default function TargetsPage() {
  const qc = useQueryClient()
  const [showForm, setShowForm] = useState(false)
  const [form, setForm] = useState({ name: '', value: '', target_type: 'domain', description: '', scan_schedule: '' })

  const { data: targets = [], isLoading } = useQuery<TargetType[]>('targets', () =>
    targetsApi.list().then((r) => r.data))

  const createMut = useMutation((d: any) => targetsApi.create(d), {
    onSuccess: () => { qc.invalidateQueries('targets'); setShowForm(false); toast.success('Target added') },
    onError: (e: any) => { toast.error(e.response?.data?.detail || 'Failed to add target') },
  })

  const deleteMut = useMutation((id: string) => targetsApi.delete(id), {
    onSuccess: () => { qc.invalidateQueries('targets'); toast.success('Target deleted') },
    onError: () => { toast.error('Failed to delete target') },
  })

  const scanMut = useMutation((id: string) => scansApi.start(id), {
    onSuccess: () => { toast.success('Scan started!'); qc.invalidateQueries('scans') },
    onError: (e: any) => { toast.error(e.response?.data?.detail || 'Failed to start scan') },
  })

  const set = (k: string) => (e: React.ChangeEvent<HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement>) =>
    setForm((f) => ({ ...f, [k]: e.target.value }))

  return (
    <div className="p-8 space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white">Targets</h1>
          <p className="text-slate-400 text-sm mt-1">Manage IPs, domains, and URLs to scan</p>
        </div>
        <button className="btn-primary flex items-center gap-2" onClick={() => setShowForm(true)}>
          <Plus className="w-4 h-4" /> Add Target
        </button>
      </div>

      {showForm && (
        <div className="card border-blue-600/30">
          <h3 className="text-base font-semibold text-white mb-4">New Target</h3>
          <div className="grid grid-cols-2 gap-4">
            <div>
              <label className="block text-sm text-slate-400 mb-1">Name</label>
              <input className="input" placeholder="Production Web Server" value={form.name} onChange={set('name')} />
            </div>
            <div>
              <label className="block text-sm text-slate-400 mb-1">Type</label>
              <select className="input" value={form.target_type} onChange={set('target_type')}>
                <option value="ip">IP Address</option>
                <option value="ip_range">IP Range</option>
                <option value="cidr">CIDR</option>
                <option value="domain">Domain</option>
                <option value="url">URL</option>
              </select>
            </div>
            <div>
              <label className="block text-sm text-slate-400 mb-1">Value</label>
              <input className="input" placeholder="192.168.1.1 or example.com" value={form.value} onChange={set('value')} />
            </div>
            <div>
              <label className="block text-sm text-slate-400 mb-1">Cron Schedule (optional)</label>
              <input className="input" placeholder="0 2 * * * (2am daily)" value={form.scan_schedule} onChange={set('scan_schedule')} />
            </div>
            <div className="col-span-2">
              <label className="block text-sm text-slate-400 mb-1">Description</label>
              <textarea className="input" rows={2} placeholder="Brief description..." value={form.description} onChange={set('description')} />
            </div>
          </div>
          <div className="flex gap-3 mt-4">
            <button className="btn-primary" onClick={() => createMut.mutate(form)} disabled={createMut.isLoading}>
              {createMut.isLoading ? 'Adding...' : 'Add Target'}
            </button>
            <button className="btn-secondary" onClick={() => setShowForm(false)}>Cancel</button>
          </div>
        </div>
      )}

      {isLoading && <p className="text-slate-400">Loading targets...</p>}

      <div className="grid gap-4">
        {targets.map((t) => {
          const Icon = typeIcons[t.target_type] || Server
          return (
            <div key={t.id} className="card flex items-center justify-between">
              <div className="flex items-center gap-4">
                <div className="w-10 h-10 bg-blue-900/40 rounded-lg flex items-center justify-center">
                  <Icon className="w-5 h-5 text-blue-400" />
                </div>
                <div>
                  <div className="font-semibold text-white">{t.name}</div>
                  <div className="text-sm text-slate-400">{t.value} · <span className="text-slate-500">{t.target_type}</span></div>
                  {t.last_scanned && (
                    <div className="text-xs text-slate-500 mt-0.5">
                      Last scanned {formatDistanceToNow(new Date(t.last_scanned), { addSuffix: true })}
                    </div>
                  )}
                </div>
              </div>
              <div className="flex items-center gap-2">
                {t.scan_schedule && (
                  <span className="text-xs bg-purple-900/40 text-purple-400 border border-purple-800 px-2 py-0.5 rounded">
                    {t.scan_schedule}
                  </span>
                )}
                <button
                  className="btn-primary flex items-center gap-1 text-sm py-1.5 px-3"
                  onClick={() => scanMut.mutate(t.id)}
                  disabled={scanMut.isLoading}
                >
                  <Scan className="w-3.5 h-3.5" /> Scan Now
                </button>
                <button
                  className="p-2 text-slate-500 hover:text-red-400 rounded-lg hover:bg-red-900/20 transition-colors"
                  onClick={() => { if (window.confirm('Delete target and all its data?')) deleteMut.mutate(t.id) }}
                >
                  <Trash2 className="w-4 h-4" />
                </button>
              </div>
            </div>
          )
        })}
        {!isLoading && targets.length === 0 && (
          <div className="card text-center py-12">
            <TargetIcon className="w-12 h-12 text-slate-600 mx-auto mb-3" />
            <p className="text-slate-400">No targets yet. Add your first target to start scanning.</p>
          </div>
        )}
      </div>
    </div>
  )
}
