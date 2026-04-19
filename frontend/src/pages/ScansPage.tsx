import React, { useState } from 'react'
import { useQuery, useMutation, useQueryClient } from 'react-query'
import { scansApi } from '../api/client'
import { Scan } from '../types'
import { RefreshCw, XCircle, ChevronDown, ChevronRight } from 'lucide-react'
import { formatDistanceToNow } from 'date-fns'

const statusBadge: Record<string, string> = {
  completed: 'bg-green-900/50 text-green-400 border-green-800',
  running: 'bg-blue-900/50 text-blue-400 border-blue-800 animate-pulse',
  failed: 'bg-red-900/50 text-red-400 border-red-800',
  pending: 'bg-yellow-900/50 text-yellow-400 border-yellow-800',
  cancelled: 'bg-slate-800 text-slate-400 border-slate-700',
}

export default function ScansPage() {
  const qc = useQueryClient()
  const [expanded, setExpanded] = useState<string | null>(null)

  const { data: scans = [], isLoading } = useQuery<Scan[]>(
    'scans',
    () => scansApi.list().then((r) => r.data),
    { refetchInterval: 10000 }
  )

  const cancelMut = useMutation((id: string) => scansApi.cancel(id), {
    onSuccess: () => qc.invalidateQueries('scans'),
  })

  const { data: scanDetail } = useQuery(
    ['scan-detail', expanded],
    () => scansApi.get(expanded!).then((r) => r.data),
    { enabled: !!expanded }
  )

  const duration = (s: Scan) => {
    if (!s.started_at || !s.completed_at) return null
    const ms = new Date(s.completed_at).getTime() - new Date(s.started_at).getTime()
    return `${Math.round(ms / 1000)}s`
  }

  return (
    <div className="p-8 space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white">Scans</h1>
          <p className="text-slate-400 text-sm mt-1">All scan jobs — auto-refreshes every 10s</p>
        </div>
        <button className="btn-secondary flex items-center gap-2" onClick={() => qc.invalidateQueries('scans')}>
          <RefreshCw className="w-4 h-4" /> Refresh
        </button>
      </div>

      {isLoading && <p className="text-slate-400">Loading scans...</p>}

      <div className="space-y-2">
        {scans.map((s) => (
          <div key={s.id} className="card p-0">
            <div
              className="flex items-center justify-between p-4 cursor-pointer"
              onClick={() => setExpanded(expanded === s.id ? null : s.id)}
            >
              <div className="flex items-center gap-4">
                {expanded === s.id ? <ChevronDown className="w-4 h-4 text-slate-400" /> : <ChevronRight className="w-4 h-4 text-slate-400" />}
                <div>
                  <span className="text-xs font-mono text-slate-400">{s.id.slice(0, 16)}...</span>
                  <div className="text-xs text-slate-500">Engine: {s.engine}</div>
                </div>
              </div>

              <div className="flex items-center gap-4">
                {s.risk_score != null && (
                  <span className="text-sm font-semibold text-white">Risk: {Math.round(s.risk_score)}/100</span>
                )}
                <span className={`text-xs border px-2 py-0.5 rounded font-medium ${statusBadge[s.status]}`}>
                  {s.status}
                </span>
                {duration(s) && <span className="text-xs text-slate-500">{duration(s)}</span>}
                <span className="text-xs text-slate-500">
                  {formatDistanceToNow(new Date(s.created_at), { addSuffix: true })}
                </span>
                {s.status === 'running' && (
                  <button
                    className="text-xs text-red-400 hover:text-red-300 flex items-center gap-1"
                    onClick={(e) => { e.stopPropagation(); cancelMut.mutate(s.id) }}
                  >
                    <XCircle className="w-3.5 h-3.5" /> Cancel
                  </button>
                )}
              </div>
            </div>

            {expanded === s.id && scanDetail && (
              <div className="border-t border-slate-800 p-4 space-y-4">
                {s.error_message && (
                  <div className="bg-red-900/20 border border-red-800 rounded-lg p-3 text-sm text-red-400">
                    Error: {s.error_message}
                  </div>
                )}
                {(['nmap', 'sslyze', 'zap', 'openvas', 'wazuh'] as const).map((engine) => {
                  const key = `${engine}_results` as keyof typeof scanDetail
                  const results = scanDetail[key]
                  if (!results) return null
                  return (
                    <div key={engine}>
                      <h4 className="text-xs font-semibold text-slate-400 uppercase tracking-wider mb-2">{engine} Results</h4>
                      <pre className="text-xs bg-slate-950 rounded-lg p-3 overflow-auto max-h-48 text-slate-300">
                        {JSON.stringify(results, null, 2)}
                      </pre>
                    </div>
                  )
                })}
              </div>
            )}
          </div>
        ))}
        {!isLoading && scans.length === 0 && (
          <div className="card text-center py-12 text-slate-400">
            No scans yet. Go to Targets and click "Scan Now".
          </div>
        )}
      </div>
    </div>
  )
}
