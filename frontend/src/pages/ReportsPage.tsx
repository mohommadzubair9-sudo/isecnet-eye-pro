import React, { useState } from 'react'
import { useQuery, useMutation, useQueryClient } from 'react-query'
import { reportsApi, scansApi } from '../api/client'
import { FileBarChart2, Download, Plus } from 'lucide-react'
import { format } from 'date-fns'

const REPORT_TYPES = [
  { value: 'full_vapt', label: 'Full VAPT Report' },
  { value: 'executive_summary', label: 'Executive Summary' },
  { value: 'rbi_compliance', label: 'RBI Compliance' },
  { value: 'sebi_compliance', label: 'SEBI Compliance' },
  { value: 'dpdp_compliance', label: 'DPDP Act Report' },
  { value: 'irdai_compliance', label: 'IRDAI Compliance' },
]

export default function ReportsPage() {
  const qc = useQueryClient()
  const [showForm, setShowForm] = useState(false)
  const [form, setForm] = useState({ scan_id: '', report_type: 'full_vapt' })

  const { data: reports = [], isLoading } = useQuery('reports', () =>
    reportsApi.list().then((r) => r.data))

  const { data: scans = [] } = useQuery('scans-for-report', () =>
    scansApi.list().then((r) => r.data.filter((s: any) => s.status === 'completed')))

  const createMut = useMutation(() => reportsApi.create(form.scan_id, form.report_type), {
    onSuccess: () => { qc.invalidateQueries('reports'); setShowForm(false) },
  })

  return (
    <div className="p-8 space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white">Reports Center</h1>
          <p className="text-slate-400 text-sm mt-1">Generate & download PDF compliance and VAPT reports</p>
        </div>
        <button className="btn-primary flex items-center gap-2" onClick={() => setShowForm(true)}>
          <Plus className="w-4 h-4" /> Generate Report
        </button>
      </div>

      {showForm && (
        <div className="card border-blue-600/30">
          <h3 className="font-semibold text-white mb-4">Generate New Report</h3>
          <div className="grid grid-cols-2 gap-4">
            <div>
              <label className="block text-sm text-slate-400 mb-1">Scan</label>
              <select className="input" value={form.scan_id} onChange={(e) => setForm((f) => ({ ...f, scan_id: e.target.value }))}>
                <option value="">Select a completed scan...</option>
                {scans.map((s: any) => (
                  <option key={s.id} value={s.id}>
                    {s.id.slice(0, 12)}... · Risk: {s.risk_score != null ? Math.round(s.risk_score) : 'N/A'}/100
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="block text-sm text-slate-400 mb-1">Report Type</label>
              <select className="input" value={form.report_type} onChange={(e) => setForm((f) => ({ ...f, report_type: e.target.value }))}>
                {REPORT_TYPES.map((r) => <option key={r.value} value={r.value}>{r.label}</option>)}
              </select>
            </div>
          </div>
          <div className="flex gap-3 mt-4">
            <button className="btn-primary" onClick={() => createMut.mutate()} disabled={!form.scan_id || createMut.isLoading}>
              {createMut.isLoading ? 'Generating...' : 'Generate PDF'}
            </button>
            <button className="btn-secondary" onClick={() => setShowForm(false)}>Cancel</button>
          </div>
        </div>
      )}

      {isLoading && <p className="text-slate-400">Loading reports...</p>}

      <div className="space-y-3">
        {reports.map((r: any) => (
          <div key={r.id} className="card flex items-center justify-between">
            <div className="flex items-center gap-4">
              <div className="w-10 h-10 bg-blue-900/40 rounded-lg flex items-center justify-center">
                <FileBarChart2 className="w-5 h-5 text-blue-400" />
              </div>
              <div>
                <div className="font-medium text-white">{r.title}</div>
                <div className="text-xs text-slate-400 mt-0.5">
                  {format(new Date(r.generated_at), 'dd MMM yyyy, HH:mm')} · {r.report_type.replace(/_/g, ' ')}
                </div>
                {r.summary && <div className="text-xs text-slate-500 mt-0.5">{r.summary}</div>}
              </div>
            </div>
            <a
              href={r.download_url}
              download
              className="btn-secondary flex items-center gap-2 text-sm py-1.5 px-3"
            >
              <Download className="w-4 h-4" /> Download PDF
            </a>
          </div>
        ))}
        {!isLoading && reports.length === 0 && (
          <div className="card text-center py-12">
            <FileBarChart2 className="w-12 h-12 text-slate-600 mx-auto mb-3" />
            <p className="text-slate-400">No reports yet. Complete a scan first, then generate a report.</p>
          </div>
        )}
      </div>
    </div>
  )
}
