import React, { useState } from 'react'
import { useQuery, useMutation, useQueryClient } from 'react-query'
import { vulnsApi } from '../api/client'
import { ChevronDown, ChevronRight, Bot } from 'lucide-react'

const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'info']
const STATUSES = ['open', 'in_progress', 'resolved', 'accepted_risk', 'false_positive']

export default function VulnerabilitiesPage() {
  const qc = useQueryClient()
  const [filters, setFilters] = useState({ severity: '', status: 'open' })
  const [expanded, setExpanded] = useState<string | null>(null)

  const { data, isLoading } = useQuery(
    ['vulns', filters],
    () => vulnsApi.list({ severity: filters.severity || undefined, status: filters.status || undefined }).then((r) => r.data),
    { keepPreviousData: true }
  )

  const statusMut = useMutation(({ id, status }: { id: string; status: string }) =>
    vulnsApi.updateStatus(id, status), {
    onSuccess: () => { qc.invalidateQueries('vulns') },
  })

  const vulns: any[] = data?.items || []
  const total: number = data?.total || 0

  return (
    <div className="p-8 space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white">Vulnerability Board</h1>
        <p className="text-slate-400 text-sm mt-1">{total} total findings</p>
      </div>

      <div className="flex gap-3">
        <select className="input w-40" value={filters.severity} onChange={(e) => setFilters((f) => ({ ...f, severity: e.target.value }))}>
          <option value="">All Severities</option>
          {SEVERITY_ORDER.map((s) => <option key={s} value={s}>{s.charAt(0).toUpperCase() + s.slice(1)}</option>)}
        </select>
        <select className="input w-40" value={filters.status} onChange={(e) => setFilters((f) => ({ ...f, status: e.target.value }))}>
          <option value="">All Statuses</option>
          {STATUSES.map((s) => <option key={s} value={s}>{s.replace('_', ' ')}</option>)}
        </select>
      </div>

      {isLoading && <p className="text-slate-400">Loading vulnerabilities...</p>}

      <div className="space-y-2">
        {vulns.map((v: any) => (
          <div key={v.id} className="card p-0">
            <div
              className="flex items-center gap-4 p-4 cursor-pointer"
              onClick={() => setExpanded(expanded === v.id ? null : v.id)}
            >
              {expanded === v.id
                ? <ChevronDown className="w-4 h-4 text-slate-400 shrink-0" />
                : <ChevronRight className="w-4 h-4 text-slate-400 shrink-0" />}

              <span className={`badge-${v.severity} shrink-0`}>{v.severity}</span>

              <div className="flex-1 min-w-0">
                <div className="font-medium text-slate-200 truncate">{v.title}</div>
                <div className="text-xs text-slate-400 mt-0.5">
                  {v.affected_host && <span>{v.affected_host}</span>}
                  {v.affected_port && <span>:{v.affected_port}</span>}
                  {v.cve_id && <span className="ml-2 text-blue-400">{v.cve_id}</span>}
                  <span className="ml-2 text-slate-500">{v.source_engine}</span>
                </div>
              </div>

              <div className="flex items-center gap-3 shrink-0">
                {v.cvss_score != null && (
                  <span className="text-sm font-semibold text-slate-300">CVSS {v.cvss_score}</span>
                )}
                {v.ai_fix && (
                  <span title="AI fix available">
                    <Bot className="w-4 h-4 text-blue-400" />
                  </span>
                )}
                <select
                  className="text-xs bg-slate-800 border border-slate-700 rounded px-2 py-1 text-slate-300"
                  value={v.status}
                  onClick={(e) => e.stopPropagation()}
                  onChange={(e) => statusMut.mutate({ id: v.id, status: e.target.value })}
                >
                  {STATUSES.map((s) => <option key={s} value={s}>{s.replace('_', ' ')}</option>)}
                </select>
              </div>
            </div>

            {expanded === v.id && (
              <div className="border-t border-slate-800 p-4 space-y-4">
                {v.description && (
                  <div>
                    <h4 className="text-xs font-semibold text-slate-500 uppercase tracking-wider mb-1">Description</h4>
                    <p className="text-sm text-slate-300">{v.description}</p>
                  </div>
                )}
                {v.evidence && (
                  <div>
                    <h4 className="text-xs font-semibold text-slate-500 uppercase tracking-wider mb-1">Evidence</h4>
                    <pre className="text-xs bg-slate-950 rounded p-2 text-slate-300 overflow-auto max-h-32">{v.evidence}</pre>
                  </div>
                )}
                {v.ai_fix && (
                  <div className="bg-blue-900/20 border border-blue-800/50 rounded-lg p-4">
                    <h4 className="text-xs font-semibold text-blue-400 uppercase tracking-wider mb-2 flex items-center gap-1.5">
                      <Bot className="w-3.5 h-3.5" /> AI Fix Recommendation (Gemini)
                    </h4>
                    <p className="text-sm text-slate-200 whitespace-pre-wrap">{v.ai_fix}</p>
                  </div>
                )}
                {!v.ai_fix && v.remediation && (
                  <div>
                    <h4 className="text-xs font-semibold text-slate-500 uppercase tracking-wider mb-1">Remediation</h4>
                    <p className="text-sm text-slate-300">{v.remediation}</p>
                  </div>
                )}
                {v.compliance_tags && (
                  <div className="flex items-center gap-2 flex-wrap">
                    <span className="text-xs text-slate-500">Compliance:</span>
                    {v.compliance_tags.split(',').map((tag: string) => (
                      <span key={tag} className="text-xs bg-slate-800 text-slate-300 border border-slate-700 rounded px-2 py-0.5">{tag}</span>
                    ))}
                  </div>
                )}
              </div>
            )}
          </div>
        ))}
        {!isLoading && vulns.length === 0 && (
          <div className="card text-center py-12 text-slate-400">No vulnerabilities found for the selected filters.</div>
        )}
      </div>
    </div>
  )
}
