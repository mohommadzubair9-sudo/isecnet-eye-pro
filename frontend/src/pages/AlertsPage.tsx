import React, { useState } from 'react'
import { useQuery, useMutation, useQueryClient } from 'react-query'
import { alertsApi } from '../api/client'
import { Alert } from '../types'
import { BellOff, Check, CheckCheck } from 'lucide-react'
import { formatDistanceToNow } from 'date-fns'

const severityIcon: Record<string, string> = {
  critical: '🔴',
  high: '🟠',
  warning: '🟡',
  info: '🔵',
}

export default function AlertsPage() {
  const qc = useQueryClient()
  const [filter, setFilter] = useState('')

  const { data: alerts = [], isLoading } = useQuery<Alert[]>(
    ['alerts', filter],
    () => alertsApi.list(filter || undefined).then((r) => r.data),
    { refetchInterval: 15000 }
  )

  const ackMut = useMutation((id: string) => alertsApi.acknowledge(id), {
    onSuccess: () => { qc.invalidateQueries('alerts') },
  })
  const ackAllMut = useMutation(() => alertsApi.acknowledgeAll(), {
    onSuccess: () => { qc.invalidateQueries('alerts') },
  })

  return (
    <div className="p-8 space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white">Alerts</h1>
          <p className="text-slate-400 text-sm mt-1">Real-time security notifications</p>
        </div>
        <button className="btn-secondary flex items-center gap-2" onClick={() => ackAllMut.mutate()}>
          <CheckCheck className="w-4 h-4" /> Acknowledge All
        </button>
      </div>

      <div className="flex gap-2">
        {['', 'unread', 'read'].map((s) => (
          <button
            key={s}
            className={`px-3 py-1.5 rounded-lg text-sm font-medium transition-colors ${filter === s ? 'bg-blue-600 text-white' : 'bg-slate-800 text-slate-400 hover:text-slate-200'}`}
            onClick={() => setFilter(s)}
          >
            {s === '' ? 'All' : s.charAt(0).toUpperCase() + s.slice(1)}
          </button>
        ))}
      </div>

      {isLoading && <p className="text-slate-400">Loading alerts...</p>}

      <div className="space-y-2">
        {alerts.map((a) => (
          <div
            key={a.id}
            className={`card flex items-start gap-4 ${a.status === 'unread' ? 'border-l-4 border-l-red-500' : 'opacity-70'}`}
          >
            <span className="text-lg mt-0.5">{severityIcon[a.severity] || '⚪'}</span>
            <div className="flex-1 min-w-0">
              <div className="flex items-start justify-between gap-2">
                <p className="font-medium text-slate-200">{a.title}</p>
                <span className="text-xs text-slate-500 shrink-0">
                  {formatDistanceToNow(new Date(a.created_at), { addSuffix: true })}
                </span>
              </div>
              <p className="text-sm text-slate-400 mt-1">{a.message}</p>
              {a.source && (
                <span className="text-xs text-slate-500 mt-1 inline-block">Engine: {a.source}</span>
              )}
            </div>
            {a.status === 'unread' && (
              <button
                className="p-1.5 text-slate-500 hover:text-green-400 rounded"
                onClick={() => ackMut.mutate(a.id)}
              >
                <Check className="w-4 h-4" />
              </button>
            )}
          </div>
        ))}
        {!isLoading && alerts.length === 0 && (
          <div className="card text-center py-12">
            <BellOff className="w-12 h-12 text-slate-600 mx-auto mb-3" />
            <p className="text-slate-400">No alerts. Your environment looks clean!</p>
          </div>
        )}
      </div>
    </div>
  )
}
