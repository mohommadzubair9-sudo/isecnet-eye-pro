export interface Target {
  id: string
  name: string
  value: string
  target_type: string
  description?: string
  scan_schedule?: string
  is_active: boolean
  last_scanned?: string
  created_at: string
}

export interface Scan {
  id: string
  target_id: string
  engine: string
  status: 'pending' | 'running' | 'completed' | 'failed' | 'cancelled'
  risk_score?: number
  started_at?: string
  completed_at?: string
  created_at: string
  error_message?: string
}

export interface Vulnerability {
  id: string
  title: string
  description?: string
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info'
  cvss_score?: number
  cve_id?: string
  source_engine: string
  affected_host?: string
  affected_port?: string
  affected_url?: string
  evidence?: string
  remediation?: string
  ai_fix?: string
  status: string
  compliance_tags?: string
  first_seen: string
  scan_id: string
  target_id: string
}

export interface Alert {
  id: string
  title: string
  message: string
  severity: string
  status: string
  source?: string
  created_at: string
  acknowledged_at?: string
  vulnerability_id?: string
}

export interface DashboardOverview {
  risk_score: number
  total_targets: number
  total_scans: number
  total_open_vulnerabilities: number
  unread_alerts: number
  vulnerability_counts: Record<string, number>
  top_critical_vulnerabilities: any[]
  recent_scans: any[]
}
