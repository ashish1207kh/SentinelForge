export interface User {
  id: number
  email: string
  full_name: string
  role: 'admin' | 'analyst' | 'viewer' | string
  is_active: boolean
  created_at: string
}

export interface SecurityEvent {
  id: number
  timestamp: string
  source: string
  source_format: string
  host: string
  username: string | null
  src_ip: string | null
  dst_ip: string | null
  action: string
  outcome: string
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info' | string
  category: string
  message: string
  raw_data: string
  ingested_at: string
}

export interface CorrelationRule {
  id: number
  rule_id: string
  name: string
  description: string
  severity: string
  category: string
  match_action: string | null
  match_outcome: string | null
  match_keyword: string | null
  group_by: string
  threshold: number
  window_minutes: number
  enabled: boolean
  mitre_technique: string | null
  created_at: string
}

export interface InvestigationNote {
  id: number
  alert_id: number
  author_email: string
  content: string
  created_at: string
}

export interface AlertItem {
  id: number
  rule_id: string
  title: string
  description: string
  severity: string
  status: string
  category: string
  entity: string | null
  event_count: number
  related_event_ids: string
  assigned_to: string | null
  mitre_technique: string | null
  created_at: string
  acknowledged_at: string | null
  resolved_at: string | null
  notes: InvestigationNote[]
}

export interface AnalyticsSummary {
  total_events: number
  total_alerts: number
  open_alerts: number
  enabled_rules: number
  events_by_severity: Record<string, number>
  events_by_category: Record<string, number>
  alerts_by_severity: Record<string, number>
  alerts_by_status: Record<string, number>
  top_sources: { name: string; count: number }[]
  top_hosts: { name: string; count: number }[]
  ingestion_trend: { bucket: string; events: number }[]
  mtta_minutes: number | null
  mttr_minutes: number | null
}

export interface AuditEntry {
  id: number
  actor_email: string
  action: string
  resource: string
  details: string
  created_at: string
}

const API_BASE = ''

export function getToken(): string | null {
  return localStorage.getItem('sf_token')
}

export function setToken(token: string | null): void {
  if (token) localStorage.setItem('sf_token', token)
  else localStorage.removeItem('sf_token')
}

async function apiFetch<T>(path: string, options: RequestInit = {}): Promise<T> {
  const token = getToken()
  const headers: Record<string, string> = {
    ...(options.headers as Record<string, string> | undefined),
  }
  if (options.body && !headers['Content-Type']) {
    headers['Content-Type'] = 'application/json'
  }
  if (token) headers['Authorization'] = `Bearer ${token}`
  const res = await fetch(`${API_BASE}${path}`, { ...options, headers })
  if (!res.ok) {
    let msg = `HTTP ${res.status}`
    try {
      const data = await res.json()
      msg = data.detail || msg
    } catch {
      // ignore parse error
    }
    throw new Error(msg)
  }
  return res.json() as Promise<T>
}

export const api = {
  login: (email: string, password: string) =>
    apiFetch<{ access_token: string; user: User }>('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ email, password }),
    }),
  me: () => apiFetch<User>('/api/auth/me'),
  summary: () => apiFetch<AnalyticsSummary>('/api/analytics/summary'),
  events: (params: URLSearchParams) =>
    apiFetch<{ items: SecurityEvent[]; total: number; page: number; page_size: number }>(
      `/api/events?${params.toString()}`,
    ),
  timeline: (limit = 50) => apiFetch<SecurityEvent[]>(`/api/timeline?limit=${limit}`),
  rules: () => apiFetch<CorrelationRule[]>('/api/rules'),
  toggleRule: (id: number) => apiFetch<CorrelationRule>(`/api/rules/${id}/toggle`, { method: 'PATCH' }),
  createRule: (payload: Record<string, unknown>) =>
    apiFetch<CorrelationRule>('/api/rules', { method: 'POST', body: JSON.stringify(payload) }),
  alerts: (params?: URLSearchParams) =>
    apiFetch<AlertItem[]>(`/api/alerts${params ? `?${params.toString()}` : ''}`),
  updateAlert: (id: number, payload: { status?: string; assigned_to?: string; severity?: string }) =>
    apiFetch<AlertItem>(`/api/alerts/${id}`, { method: 'PATCH', body: JSON.stringify(payload) }),
  addNote: (alertId: number, content: string) =>
    apiFetch<InvestigationNote>(`/api/alerts/${alertId}/notes`, {
      method: 'POST',
      body: JSON.stringify({ content }),
    }),
  ingestJson: (events: Record<string, unknown>[]) =>
    apiFetch<{ ingested: number; skipped: number; alerts_triggered: number }>('/api/ingest/json', {
      method: 'POST',
      body: JSON.stringify({ events }),
    }),
  ingestCsv: (content: string, source = 'csv-upload') =>
    apiFetch<{ ingested: number; skipped: number; alerts_triggered: number }>('/api/ingest/csv', {
      method: 'POST',
      body: JSON.stringify({ content, source }),
    }),
  ingestSyslog: (content: string, source = 'syslog-local') =>
    apiFetch<{ ingested: number; skipped: number; alerts_triggered: number }>('/api/ingest/syslog', {
      method: 'POST',
      body: JSON.stringify({ content, source }),
    }),
  audit: () => apiFetch<AuditEntry[]>('/api/audit'),
  downloadReport: async (path: string, filename: string) => {
    const token = getToken()
    const res = await fetch(`${API_BASE}${path}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    })
    if (!res.ok) throw new Error(`Export failed (HTTP ${res.status})`)
    const blob = await res.blob()
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = filename
    a.click()
    URL.revokeObjectURL(url)
  },
}
