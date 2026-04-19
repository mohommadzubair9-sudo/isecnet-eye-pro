import React from 'react'
import { useQuery } from 'react-query'
import { dashboardApi } from '../api/client'
import RiskGauge from '../components/dashboard/RiskGauge'
import SeverityChart from '../components/dashboard/SeverityChart'
import { ShieldAlert, Target, Scan, Bell, AlertTriangle } from 'lucide-react'
import { formatDistanceToNow } from 'date-fns'

const statusColor: Record<string, string> = {
  completed: 'text-green-400',
  running: 'text-blue-400',
  failed: 'text-red-400',
  pending: 'text-yellow-400',
  cancelled: 'text-slate-400',
}

export default function DashboardPage() {
  const { data: overview, isLoading } = useQuery('dashboard-overview', () =>
    dashboardApi.overview().then((r) => r.data), { refetchInterval: 30000 })

  const { data: compliance } = useQuery('compliance', () =>
    dashboardApi.compliance().then((r) => r.data))

  if (isLoading) return <div className="p-8 text-slate-400">Loading dashboard...</div>
  if (!overview) return null

  const stats = [
    { label: 'Total Targets', value: overview.total_targets, icon: Target, color: 'text-blue-400' },
    { label: 'Total Scans', value: overview.total_scans, icon: Scan, color: 'text-purple-400' },
    { label: 'Open Vulnerabilities', value: overview.total_open_vulnerabilities, icon: ShieldAlert, color: 'text-orange-400' },
    { label: 'Unread Alerts', value: overview.unread_alerts, icon: Bell, color: 'text-red-400' },
  ]

  return (
    <div className="p-8 space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white">Security Overview</h1>
        <p className="text-slate-400 text-sm mt-1">Auto-refreshes every 30s</p>
      </div>

      <div className="grid grid-cols-4 gap-4">
        {stats.map(({ label, value, icon: Icon, color }) => (
          <div key={label} className="card">
            <div className="flex items-center justify-between mb-3">
              <span className="text-slate-400 text-sm">{label}</span>
              <Icon className={`w-5 h-5 ${color}`} />
            </div>
            <div className="text-3xl font-bold text-white">{value}</div>
          </div>
        ))}
      </div>

      <div className="grid grid-cols-2 gap-6">
        <div className="card">
          <h3 className="text-sm font-semibold text-slate-300 mb-4">Overall Risk Score</h3>
          <div className="flex items-center justify-center py-4">
            <RiskGauge score={overview.risk_score} />
          </div>
        </div>
        <div className="card">
          <h3 className="text-sm font-semibold text-slate-300 mb-4">Vulnerabilities by Severity</h3>
          <SeverityChart counts={overview.vulnerability_counts} />
        </div>
      </div>

      <div className="grid grid-cols-2 gap-6">
        <div className="card">
          <h3 className="text-sm font-semibold text-slate-300 mb-4 flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 text-red-400" />
            Top Critical Findings
          </h3>
          <div className="space-y-3">
            {overview.top_critical_vulnerabilities.length === 0 && (
              <p className="text-slate-500 text-sm">No critical findings — great work!</p>
            )}
            {overview.top_critical_vulnerabilities.map((v: any) => (
              <div key={v.id} className="flex items-start gap-3 p-3 bg-slate-800/60 rounded-lg">
                <span className={`badge-${v.severity} shrink-0 mt-0.5`}>{v.severity}</span>
                <div>
                  <p className="text-sm text-slate-200 font-medium">{v.title}</p>
                  <p className="text-xs text-slate-400">{v.affected_host} · CVSS {v.cvss_score ?? 'N/A'}</p>
                </div>
              </div>
            ))}
          </div>
        </div>

        <div className="card">
          <h3 className="text-sm font-semibold text-slate-300 mb-4">Compliance Status</h3>
          <div className="space-y-3">
            {compliance && Object.entries(compliance).map(([fw, info]: any) => (
              <div key={fw} className="flex items-center gap-3">
                <span className="text-sm font-medium text-slate-300 w-12">{fw}</span>
                <div className="flex-1 bg-slate-800 rounded-full h-2">
                  <div
                    className={`h-2 rounded-full transition-all ${info.compliance_percentage >= 80 ? 'bg-green-500' : 'bg-red-500'}`}
                    style={{ width: `${info.compliance_percentage}%` }}
                  />
                </div>
                <span className="text-xs text-slate-400 w-10 text-right">{info.compliance_percentage}%</span>
                <span className={`text-xs font-medium w-20 ${info.status === 'compliant' ? 'text-green-400' : 'text-red-400'}`}>
                  {info.status === 'compliant' ? '✓ OK' : '✗ Issues'}
                </span>
              </div>
            ))}
          </div>
        </div>
      </div>

      <div className="card">
        <h3 className="text-sm font-semibold text-slate-300 mb-4">Recent Scans</h3>
        <div className="space-y-2">
          {overview.recent_scans.map((s: any) => (
            <div key={s.id} className="flex items-center justify-between p-3 bg-slate-800/60 rounded-lg">
              <span className="text-xs font-mono text-slate-500">{s.id.slice(0, 12)}...</span>
              <span className={`text-sm font-medium ${statusColor[s.status] || 'text-slate-400'}`}>{s.status}</span>
              {s.risk_score != null && <span className="text-sm text-slate-400">Risk: {Math.round(s.risk_score)}/100</span>}
              <span className="text-xs text-slate-500">
                {s.created_at ? formatDistanceToNow(new Date(s.created_at), { addSuffix: true }) : '—'}
              </span>
            </div>
          ))}
          {overview.recent_scans.length === 0 && (
            <p className="text-slate-500 text-sm">No scans yet. Add a target and run your first scan.</p>
          )}
        </div>
      </div>
    </div>
  )
}
