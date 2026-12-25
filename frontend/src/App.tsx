import { useCallback, useEffect, useMemo, useState } from 'react'
import {
  Activity,
  AlertTriangle,
  BarChart3,
  Clock,
  Download,
  FileCode2,
  FileText,
  History,
  LogOut,
  Menu,
  Moon,
  Plus,
  RefreshCw,
  Search,
  Shield,
  SlidersHorizontal,
  Sun,
  Upload,
  X,
} from 'lucide-react'
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import {
  AlertItem,
  AnalyticsSummary,
  api,
  AuditEntry,
  CorrelationRule,
  getToken,
  SecurityEvent,
  setToken,
  User,
} from './api'
import { SentinelLogo } from './components/Logo'

type Tab = 'overview' | 'events' | 'alerts' | 'ingest' | 'rules' | 'timeline' | 'reports' | 'audit'

const SEV_STYLES: Record<string, string> = {
  critical: 'bg-rose-500/15 text-rose-400 border-rose-500/30',
  high: 'bg-orange-500/15 text-orange-400 border-orange-500/30',
  medium: 'bg-amber-500/15 text-amber-400 border-amber-500/30',
  low: 'bg-sky-500/15 text-sky-400 border-sky-500/30',
  info: 'bg-slate-500/15 text-slate-400 border-slate-500/30',
}

const SEV_COLORS: Record<string, string> = {
  critical: '#F43F5E',
  high: '#F97316',
  medium: '#F59E0B',
  low: '#38BDF8',
  info: '#94A3B8',
}

const STATUS_STYLES: Record<string, string> = {
  open: 'bg-rose-500/15 text-rose-400',
  investigating: 'bg-amber-500/15 text-amber-400',
  resolved: 'bg-emerald-500/15 text-emerald-400',
  false_positive: 'bg-slate-500/15 text-slate-400',
}

const SAMPLE_JSON = JSON.stringify(
  [
    {
      host: 'gw-edge-02',
      source: 'ssh',
      src_ip: '198.51.100.88',
      username: 'admin',
      severity: 'high',
      message: 'Failed password for admin from 198.51.100.88 port 54011 ssh2',
    },
    {
      host: 'gw-edge-02',
      source: 'ssh',
      src_ip: '198.51.100.88',
      username: 'admin',
      severity: 'high',
      message: 'Failed password for admin from 198.51.100.88 port 54012 ssh2',
    },
    {
      host: 'gw-edge-02',
      source: 'ssh',
      src_ip: '198.51.100.88',
      username: 'admin',
      severity: 'high',
      message: 'Failed password for admin from 198.51.100.88 port 54013 ssh2',
    },
  ],
  null,
  2,
)

const SAMPLE_CSV = `timestamp,host,source,severity,src_ip,username,message
2026-12-25T14:10:00Z,web-03,waf,high,203.0.113.15,,Blocked suspicious SQL pattern in query parameter
2026-12-25T14:12:00Z,app-01,sudo,medium,10.0.2.20,svc_ops,sudo privilege escalation for maintenance restart`

const SAMPLE_SYSLOG = `<34>Dec 25 14:20:01 auth-02 sshd[9021]: Failed password for invalid user guest from 192.0.2.44 port 41102 ssh2
<38>Dec 25 14:20:15 app-02 sudo[411]: svc_backup : USER=root ; COMMAND=/usr/bin/tar -czf /var/backups/db.tgz`

export default function App() {
  const [dark, setDark] = useState(true)
  const [user, setUser] = useState<User | null>(null)
  const [authChecked, setAuthChecked] = useState(false)
  const [loginEmail, setLoginEmail] = useState('admin@sentinelforge.local')
  const [loginPassword, setLoginPassword] = useState('Admin@Sentinel2026!')
  const [loginError, setLoginError] = useState('')
  const [tab, setTab] = useState<Tab>('overview')
  const [sidebarOpen, setSidebarOpen] = useState(false)
  const [toast, setToast] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null)

  const [summary, setSummary] = useState<AnalyticsSummary | null>(null)
  const [events, setEvents] = useState<SecurityEvent[]>([])
  const [eventsTotal, setEventsTotal] = useState(0)
  const [evPage, setEvPage] = useState(1)
  const [evQuery, setEvQuery] = useState('')
  const [evSeverity, setEvSeverity] = useState('')
  const [evCategory, setEvCategory] = useState('')

  const [alerts, setAlerts] = useState<AlertItem[]>([])
  const [selectedAlert, setSelectedAlert] = useState<AlertItem | null>(null)
  const [noteText, setNoteText] = useState('')
  const [alertFilter, setAlertFilter] = useState('')

  const [rules, setRules] = useState<CorrelationRule[]>([])
  const [showNewRule, setShowNewRule] = useState(false)
  const [newRule, setNewRule] = useState({
    rule_id: 'SF-CUST-101',
    name: '',
    description: '',
    severity: 'medium',
    category: 'authentication',
    match_action: '',
    match_keyword: '',
    group_by: 'src_ip',
    threshold: 3,
    window_minutes: 15,
    mitre_technique: '',
  })

  const [timeline, setTimeline] = useState<SecurityEvent[]>([])
  const [auditLogs, setAuditLogs] = useState<AuditEntry[]>([])

  const [ingestFormat, setIngestFormat] = useState<'json' | 'csv' | 'syslog'>('json')
  const [ingestPayload, setIngestPayload] = useState(SAMPLE_JSON)
  const [ingestBusy, setIngestBusy] = useState(false)

  const canWrite = user?.role === 'admin' || user?.role === 'analyst'

  const notify = useCallback((kind: 'ok' | 'err', text: string) => {
    setToast({ kind, text })
    window.setTimeout(() => setToast(null), 4000)
  }, [])

  useEffect(() => {
    document.documentElement.classList.toggle('dark', dark)
  }, [dark])

  useEffect(() => {
    if (!getToken()) {
      setAuthChecked(true)
      return
    }
    api
      .me()
      .then((u) => setUser(u))
      .catch(() => setToken(null))
      .finally(() => setAuthChecked(true))
  }, [])

  const loadSummary = useCallback(async () => {
    const s = await api.summary()
    setSummary(s)
  }, [])

  const loadEvents = useCallback(async () => {
    const p = new URLSearchParams({ page: String(evPage), page_size: '15' })
    if (evQuery.trim()) p.set('q', evQuery.trim())
    if (evSeverity) p.set('severity', evSeverity)
    if (evCategory) p.set('category', evCategory)
    const r = await api.events(p)
    setEvents(r.items)
    setEventsTotal(r.total)
  }, [evPage, evQuery, evSeverity, evCategory])

  const loadAlerts = useCallback(async () => {
    const p = alertFilter ? new URLSearchParams({ status: alertFilter }) : undefined
    const list = await api.alerts(p)
    setAlerts(list)
    setSelectedAlert((prev) => (prev ? list.find((a) => a.id === prev.id) ?? list[0] ?? null : list[0] ?? null))
  }, [alertFilter])

  const loadRules = useCallback(async () => {
    setRules(await api.rules())
  }, [])

  const loadTimeline = useCallback(async () => {
    setTimeline(await api.timeline(60))
  }, [])

  const loadAudit = useCallback(async () => {
    if (!canWrite) return
    setAuditLogs(await api.audit())
  }, [canWrite])

  const refreshActive = useCallback(async () => {
    if (!user) return
    try {
      await Promise.all([loadSummary(), loadEvents(), loadAlerts(), loadRules(), loadTimeline()])
      if (canWrite) await loadAudit()
    } catch (e) {
      notify('err', e instanceof Error ? e.message : 'Failed to load data')
    }
  }, [user, canWrite, loadSummary, loadEvents, loadAlerts, loadRules, loadTimeline, loadAudit, notify])

  useEffect(() => {
    if (user) void refreshActive()
  }, [user, refreshActive])

  useEffect(() => {
    if (user && tab === 'events') void loadEvents()
  }, [user, tab, loadEvents])

  useEffect(() => {
    if (user && tab === 'alerts') void loadAlerts()
  }, [user, tab, loadAlerts])

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault()
    setLoginError('')
    try {
      const res = await api.login(loginEmail, loginPassword)
      setToken(res.access_token)
      setUser(res.user)
    } catch (err) {
      setLoginError(err instanceof Error ? err.message : 'Sign in failed')
    }
  }

  const handleLogout = () => {
    setToken(null)
    setUser(null)
    setSummary(null)
  }

  const handleIngest = async () => {
    setIngestBusy(true)
    try {
      let res
      if (ingestFormat === 'json') {
        const parsed = JSON.parse(ingestPayload)
        res = await api.ingestJson(Array.isArray(parsed) ? parsed : [parsed])
      } else if (ingestFormat === 'csv') {
        res = await api.ingestCsv(ingestPayload)
      } else {
        res = await api.ingestSyslog(ingestPayload)
      }
      notify('ok', `Ingested ${res.ingested} events (${res.skipped} skipped), triggered ${res.alerts_triggered} new alert(s).`)
      await refreshActive()
    } catch (err) {
      notify('err', err instanceof Error ? err.message : 'Ingestion failed')
    } finally {
      setIngestBusy(false)
    }
  }

  const handleAlertStatus = async (alertId: number, status: string) => {
    try {
      await api.updateAlert(alertId, { status, assigned_to: user?.email })
      notify('ok', `Alert #${alertId} marked as ${status.replace('_', ' ')}.`)
      await loadAlerts()
      await loadSummary()
    } catch (err) {
      notify('err', err instanceof Error ? err.message : 'Failed to update alert')
    }
  }

  const handleAddNote = async () => {
    if (!selectedAlert || !noteText.trim()) return
    try {
      await api.addNote(selectedAlert.id, noteText.trim())
      setNoteText('')
      await loadAlerts()
      notify('ok', 'Investigation note saved.')
    } catch (err) {
      notify('err', err instanceof Error ? err.message : 'Failed to add note')
    }
  }

  const handleToggleRule = async (id: number) => {
    try {
      await api.toggleRule(id)
      await loadRules()
      await loadSummary()
      notify('ok', 'Correlation rule updated.')
    } catch (err) {
      notify('err', err instanceof Error ? err.message : 'Failed to toggle rule')
    }
  }

  const handleCreateRule = async (e: React.FormEvent) => {
    e.preventDefault()
    try {
      await api.createRule({
        ...newRule,
        match_action: newRule.match_action.trim() || null,
        match_keyword: newRule.match_keyword.trim() || null,
        mitre_technique: newRule.mitre_technique.trim() || null,
      })
      setShowNewRule(false)
      setNewRule({ ...newRule, rule_id: `SF-CUST-${Math.floor(100 + Math.random() * 899)}`, name: '', description: '' })
      await loadRules()
      await loadSummary()
      notify('ok', 'Correlation rule created.')
    } catch (err) {
      notify('err', err instanceof Error ? err.message : 'Rule creation failed')
    }
  }

  const sevChartData = useMemo(() => {
    if (!summary) return []
    return Object.entries(summary.events_by_severity).map(([name, value]) => ({
      name: name.toUpperCase(),
      value,
      color: SEV_COLORS[name] || '#64748B',
    }))
  }, [summary])

  if (!authChecked) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-slate-950 text-slate-300">
        Loading SentinelForge…
      </div>
    )
  }

  if (!user) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-slate-950 p-4">
        <div className="w-full max-w-md rounded-2xl border border-slate-800 bg-slate-900 p-8 shadow-2xl">
          <div className="flex items-center gap-3 mb-6">
            <SentinelLogo size={42} />
            <div>
              <h1 className="text-2xl font-bold tracking-tight text-white">SentinelForge</h1>
              <p className="text-xs text-amber-400 font-medium">Lightweight Defensive SIEM Platform</p>
            </div>
          </div>
          <form onSubmit={handleLogin} className="space-y-4">
            <div>
              <label className="block text-xs font-medium text-slate-400 mb-1">Email</label>
              <input
                type="email"
                value={loginEmail}
                onChange={(e) => setLoginEmail(e.target.value)}
                required
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white focus:border-amber-500 focus:outline-none"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-400 mb-1">Password</label>
              <input
                type="password"
                value={loginPassword}
                onChange={(e) => setLoginPassword(e.target.value)}
                required
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white focus:border-amber-500 focus:outline-none"
              />
            </div>
            {loginError && (
              <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-300">
                {loginError}
              </div>
            )}
            <button
              type="submit"
              className="w-full rounded-lg bg-amber-500 hover:bg-amber-400 px-4 py-2.5 text-sm font-semibold text-slate-950 transition"
            >
              Sign in to Console
            </button>
          </form>
          <div className="mt-6 rounded-xl border border-slate-800 bg-slate-950/70 p-3 text-xs text-slate-400 space-y-1.5">
            <div className="font-semibold text-slate-300">Synthetic Demo Accounts</div>
            <div className="flex flex-wrap gap-1.5">
              <button
                type="button"
                onClick={() => { setLoginEmail('admin@sentinelforge.local'); setLoginPassword('Admin@Sentinel2026!') }}
                className="rounded border border-slate-700 px-2 py-1 hover:border-amber-500 hover:text-amber-300"
              >
                Admin
              </button>
              <button
                type="button"
                onClick={() => { setLoginEmail('analyst@sentinelforge.local'); setLoginPassword('Analyst@Sentinel2026!') }}
                className="rounded border border-slate-700 px-2 py-1 hover:border-amber-500 hover:text-amber-300"
              >
                Analyst
              </button>
              <button
                type="button"
                onClick={() => { setLoginEmail('viewer@sentinelforge.local'); setLoginPassword('Viewer@Sentinel2026!') }}
                className="rounded border border-slate-700 px-2 py-1 hover:border-amber-500 hover:text-amber-300"
              >
                Viewer (Read-only)
              </button>
            </div>
          </div>
        </div>
      </div>
    )
  }

  const navItems: { id: Tab; label: string; icon: typeof Activity; badge?: number }[] = [
    { id: 'overview', label: 'Overview', icon: BarChart3 },
    { id: 'events', label: 'Log Explorer', icon: Search },
    { id: 'alerts', label: 'Alerts & Cases', icon: AlertTriangle, badge: summary?.open_alerts },
    { id: 'ingest', label: 'Log Ingestion', icon: Upload },
    { id: 'rules', label: 'Correlation Rules', icon: SlidersHorizontal },
    { id: 'timeline', label: 'Event Timeline', icon: Clock },
    { id: 'reports', label: 'Reports & Export', icon: FileText },
    ...(canWrite ? [{ id: 'audit' as Tab, label: 'Audit Trail', icon: History }] : []),
  ]

  const totalPages = Math.max(1, Math.ceil(eventsTotal / 15))

  return (
    <div className="min-h-screen flex bg-slate-100 text-slate-900 dark:bg-slate-950 dark:text-slate-100">
      {/* Mobile overlay */}
      {sidebarOpen && (
        <div className="fixed inset-0 z-30 bg-black/60 lg:hidden" onClick={() => setSidebarOpen(false)} />
      )}

      {/* Sidebar */}
      <aside
        className={`fixed lg:static inset-y-0 left-0 z-40 w-64 shrink-0 border-r border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 flex flex-col transition-transform ${
          sidebarOpen ? 'translate-x-0' : '-translate-x-full lg:translate-x-0'
        }`}
      >
        <div className="h-16 px-4 flex items-center justify-between border-b border-slate-200 dark:border-slate-800">
          <div className="flex items-center gap-2.5">
            <SentinelLogo size={30} />
            <div>
              <div className="font-bold text-sm leading-tight">SentinelForge</div>
              <div className="text-[10px] uppercase tracking-wider text-amber-500 font-semibold">Defensive SIEM</div>
            </div>
          </div>
          <button className="lg:hidden p-1 text-slate-400" onClick={() => setSidebarOpen(false)} aria-label="Close sidebar">
            <X size={18} />
          </button>
        </div>

        <nav className="flex-1 p-3 space-y-1 overflow-y-auto scrollbar-thin">
          {navItems.map((item) => {
            const Icon = item.icon
            const active = tab === item.id
            return (
              <button
                key={item.id}
                onClick={() => { setTab(item.id); setSidebarOpen(false) }}
                className={`w-full flex items-center justify-between rounded-lg px-3 py-2 text-sm font-medium transition ${
                  active
                    ? 'bg-amber-500/15 text-amber-600 dark:text-amber-400 border border-amber-500/30'
                    : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800 border border-transparent'
                }`}
              >
                <span className="flex items-center gap-2.5">
                  <Icon size={16} />
                  {item.label}
                </span>
                {item.badge !== undefined && item.badge > 0 && (
                  <span className="rounded-full bg-rose-500/20 text-rose-500 px-2 py-0.5 text-[11px] font-semibold">
                    {item.badge}
                  </span>
                )}
              </button>
            )
          })}
        </nav>

        <div className="p-3 border-t border-slate-200 dark:border-slate-800 space-y-2">
          <div className="rounded-lg bg-slate-100 dark:bg-slate-800/70 px-3 py-2">
            <div className="text-xs font-semibold truncate">{user.full_name}</div>
            <div className="flex items-center justify-between mt-0.5">
              <span className="text-[11px] text-slate-500 truncate">{user.email}</span>
              <span className="text-[10px] uppercase font-bold text-emerald-500">{user.role}</span>
            </div>
          </div>
          <button
            onClick={handleLogout}
            className="w-full flex items-center justify-center gap-2 rounded-lg border border-slate-300 dark:border-slate-700 px-3 py-1.5 text-xs font-medium hover:bg-slate-200 dark:hover:bg-slate-800"
          >
            <LogOut size={14} /> Sign Out
          </button>
        </div>
      </aside>

      {/* Main Content */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="h-16 px-4 lg:px-6 border-b border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/80 backdrop-blur flex items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <button className="lg:hidden p-1.5 rounded-lg hover:bg-slate-200 dark:hover:bg-slate-800" onClick={() => setSidebarOpen(true)} aria-label="Open menu">
              <Menu size={18} />
            </button>
            <h1 className="font-semibold text-base capitalize">{navItems.find((n) => n.id === tab)?.label}</h1>
            <span className="hidden sm:inline-flex items-center gap-1 rounded-full bg-emerald-500/10 text-emerald-500 px-2.5 py-0.5 text-[11px] font-medium">
              <Shield size={12} /> Synthetic Demo Dataset
            </span>
          </div>
          <div className="flex items-center gap-2">
            <button
              onClick={() => void refreshActive()}
              className="p-2 rounded-lg border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800"
              title="Refresh data"
            >
              <RefreshCw size={15} />
            </button>
            <button
              onClick={() => setDark((d) => !d)}
              className="p-2 rounded-lg border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800"
              title="Toggle dark/light theme"
            >
              {dark ? <Sun size={15} /> : <Moon size={15} />}
            </button>
          </div>
        </header>

        {toast && (
          <div
            className={`mx-4 lg:mx-6 mt-3 rounded-lg border px-4 py-2 text-xs font-medium flex items-center justify-between ${
              toast.kind === 'ok'
                ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-500'
                : 'border-rose-500/30 bg-rose-500/10 text-rose-500'
            }`}
          >
            <span>{toast.text}</span>
            <button onClick={() => setToast(null)}><X size={14} /></button>
          </div>
        )}

        <main className="flex-1 p-4 lg:p-6 space-y-6 overflow-x-hidden">
          {tab === 'overview' && summary && (
            <>
              <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
                {[
                  { label: 'Total Events', val: summary.total_events, sub: 'Normalized records', color: 'text-sky-500' },
                  { label: 'Open / Active Alerts', val: summary.open_alerts, sub: `${summary.total_alerts} total alerts`, color: 'text-rose-500' },
                  { label: 'Enabled Rules', val: summary.enabled_rules, sub: 'Correlation engine', color: 'text-amber-500' },
                  {
                    label: 'MTTA / MTTR',
                    val: summary.mtta_minutes !== null ? `${summary.mtta_minutes}m` : '—',
                    sub: summary.mttr_minutes !== null ? `MTTR ${summary.mttr_minutes}m` : 'No resolved alerts yet',
                    color: 'text-emerald-500',
                  },
                ].map((kpi) => (
                  <div key={kpi.label} className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4">
                    <div className="text-xs text-slate-500 dark:text-slate-400 font-medium">{kpi.label}</div>
                    <div className={`text-2xl font-bold mt-1 ${kpi.color}`}>{kpi.val}</div>
                    <div className="text-[11px] text-slate-500 mt-1">{kpi.sub}</div>
                  </div>
                ))}
              </div>

              <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4">
                  <h2 className="text-sm font-semibold mb-3">Events by Severity</h2>
                  <div className="h-64">
                    <ResponsiveContainer width="100%" height="100%">
                      <BarChart data={sevChartData}>
                        <CartesianGrid strokeDasharray="3 3" stroke="#334155" opacity={0.3} />
                        <XAxis dataKey="name" tick={{ fontSize: 11, fill: '#94A3B8' }} />
                        <YAxis tick={{ fontSize: 11, fill: '#94A3B8' }} allowDecimals={false} />
                        <Tooltip contentStyle={{ backgroundColor: '#0F172A', border: '1px solid #334155', borderRadius: 8, fontSize: 12 }} />
                        <Bar dataKey="value" radius={[6, 6, 0, 0]}>
                          {sevChartData.map((entry) => (
                            <Cell key={entry.name} fill={entry.color} />
                          ))}
                        </Bar>
                      </BarChart>
                    </ResponsiveContainer>
                  </div>
                </div>

                <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4">
                  <h2 className="text-sm font-semibold mb-3">Ingestion Trend (UTC)</h2>
                  <div className="h-64">
                    <ResponsiveContainer width="100%" height="100%">
                      <AreaChart data={summary.ingestion_trend}>
                        <CartesianGrid strokeDasharray="3 3" stroke="#334155" opacity={0.3} />
                        <XAxis dataKey="bucket" tick={{ fontSize: 10, fill: '#94A3B8' }} />
                        <YAxis tick={{ fontSize: 11, fill: '#94A3B8' }} allowDecimals={false} />
                        <Tooltip contentStyle={{ backgroundColor: '#0F172A', border: '1px solid #334155', borderRadius: 8, fontSize: 12 }} />
                        <Area type="monotone" dataKey="events" stroke="#F59E0B" fill="#F59E0B" fillOpacity={0.2} strokeWidth={2} />
                      </AreaChart>
                    </ResponsiveContainer>
                  </div>
                </div>
              </div>

              <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4">
                  <h2 className="text-sm font-semibold mb-3">Top Event Sources</h2>
                  <div className="space-y-2">
                    {summary.top_sources.map((s) => (
                      <div key={s.name} className="flex items-center justify-between text-xs">
                        <span className="font-mono">{s.name}</span>
                        <span className="rounded bg-slate-100 dark:bg-slate-800 px-2 py-0.5 font-semibold">{s.count}</span>
                      </div>
                    ))}
                  </div>
                </div>
                <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4">
                  <h2 className="text-sm font-semibold mb-3">Top Hosts</h2>
                  <div className="space-y-2">
                    {summary.top_hosts.map((h) => (
                      <div key={h.name} className="flex items-center justify-between text-xs">
                        <span className="font-mono">{h.name}</span>
                        <span className="rounded bg-slate-100 dark:bg-slate-800 px-2 py-0.5 font-semibold">{h.count}</span>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            </>
          )}

          {tab === 'events' && (
            <div className="space-y-4">
              <div className="flex flex-wrap gap-2 items-center">
                <div className="relative flex-1 min-w-[200px]">
                  <Search size={14} className="absolute left-3 top-2.5 text-slate-400" />
                  <input
                    value={evQuery}
                    onChange={(e) => { setEvQuery(e.target.value); setEvPage(1) }}
                    placeholder="Search host, IP, user, action, or message…"
                    className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 pl-9 pr-3 py-2 text-xs focus:border-amber-500 focus:outline-none"
                  />
                </div>
                <select
                  value={evSeverity}
                  onChange={(e) => { setEvSeverity(e.target.value); setEvPage(1) }}
                  className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-xs"
                >
                  <option value="">All severities</option>
                  {['critical', 'high', 'medium', 'low', 'info'].map((s) => (
                    <option key={s} value={s}>{s.toUpperCase()}</option>
                  ))}
                </select>
                <select
                  value={evCategory}
                  onChange={(e) => { setEvCategory(e.target.value); setEvPage(1) }}
                  className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-xs"
                >
                  <option value="">All categories</option>
                  {['authentication', 'iam', 'network', 'endpoint', 'policy', 'general'].map((c) => (
                    <option key={c} value={c}>{c}</option>
                  ))}
                </select>
              </div>

              <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-x-auto">
                <table className="w-full text-xs text-left">
                  <thead className="border-b border-slate-200 dark:border-slate-800 text-slate-500 uppercase text-[10px]">
                    <tr>
                      <th className="px-3 py-2.5">Timestamp (UTC)</th>
                      <th className="px-3 py-2.5">Severity</th>
                      <th className="px-3 py-2.5">Host</th>
                      <th className="px-3 py-2.5">Source</th>
                      <th className="px-3 py-2.5">Src IP</th>
                      <th className="px-3 py-2.5">Action</th>
                      <th className="px-3 py-2.5">Message</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                    {events.map((ev) => (
                      <tr key={ev.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/50">
                        <td className="px-3 py-2 font-mono whitespace-nowrap">{new Date(ev.timestamp).toISOString().replace('T', ' ').slice(0, 19)}</td>
                        <td className="px-3 py-2">
                          <span className={`inline-block rounded border px-2 py-0.5 text-[10px] font-semibold uppercase ${SEV_STYLES[ev.severity] || SEV_STYLES.info}`}>
                            {ev.severity}
                          </span>
                        </td>
                        <td className="px-3 py-2 font-mono">{ev.host}</td>
                        <td className="px-3 py-2">{ev.source}</td>
                        <td className="px-3 py-2 font-mono">{ev.src_ip || '—'}</td>
                        <td className="px-3 py-2 font-mono">{ev.action}</td>
                        <td className="px-3 py-2 max-w-md truncate" title={ev.message}>{ev.message}</td>
                      </tr>
                    ))}
                    {events.length === 0 && (
                      <tr><td colSpan={7} className="px-3 py-8 text-center text-slate-500">No events match your current filters.</td></tr>
                    )}
                  </tbody>
                </table>
              </div>

              <div className="flex items-center justify-between text-xs text-slate-500">
                <span>Showing {events.length} of {eventsTotal} events</span>
                <div className="flex items-center gap-2">
                  <button
                    disabled={evPage <= 1}
                    onClick={() => setEvPage((p) => Math.max(1, p - 1))}
                    className="rounded border border-slate-300 dark:border-slate-700 px-2.5 py-1 disabled:opacity-40"
                  >
                    Previous
                  </button>
                  <span>Page {evPage} / {totalPages}</span>
                  <button
                    disabled={evPage >= totalPages}
                    onClick={() => setEvPage((p) => Math.min(totalPages, p + 1))}
                    className="rounded border border-slate-300 dark:border-slate-700 px-2.5 py-1 disabled:opacity-40"
                  >
                    Next
                  </button>
                </div>
              </div>
            </div>
          )}

          {tab === 'alerts' && (
            <div className="grid grid-cols-1 lg:grid-cols-5 gap-4">
              <div className="lg:col-span-2 space-y-3">
                <div className="flex items-center justify-between">
                  <h2 className="text-sm font-semibold">Alerts ({alerts.length})</h2>
                  <select
                    value={alertFilter}
                    onChange={(e) => setAlertFilter(e.target.value)}
                    className="rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2 py-1 text-xs"
                  >
                    <option value="">All statuses</option>
                    <option value="open">Open</option>
                    <option value="investigating">Investigating</option>
                    <option value="resolved">Resolved</option>
                    <option value="false_positive">False Positive</option>
                  </select>
                </div>
                <div className="space-y-2 max-h-[65vh] overflow-y-auto scrollbar-thin pr-1">
                  {alerts.map((a) => (
                    <button
                      key={a.id}
                      onClick={() => setSelectedAlert(a)}
                      className={`w-full text-left rounded-xl border p-3 transition ${
                        selectedAlert?.id === a.id
                          ? 'border-amber-500 bg-amber-500/5'
                          : 'border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 hover:border-slate-400 dark:hover:border-slate-600'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2 mb-1">
                        <span className={`rounded border px-1.5 py-0.5 text-[10px] font-bold uppercase ${SEV_STYLES[a.severity] || ''}`}>
                          {a.severity}
                        </span>
                        <span className={`rounded px-2 py-0.5 text-[10px] font-semibold capitalize ${STATUS_STYLES[a.status] || ''}`}>
                          {a.status.replace('_', ' ')}
                        </span>
                      </div>
                      <div className="text-xs font-semibold">{a.title}</div>
                      <div className="text-[11px] text-slate-500 mt-1 flex items-center justify-between">
                        <span>{a.rule_id} • {a.event_count} events</span>
                        {a.mitre_technique && <span className="font-mono text-amber-500">{a.mitre_technique}</span>}
                      </div>
                    </button>
                  ))}
                  {alerts.length === 0 && (
                    <div className="rounded-xl border border-dashed border-slate-300 dark:border-slate-700 p-6 text-center text-xs text-slate-500">
                      No alerts found.
                    </div>
                  )}
                </div>
              </div>

              <div className="lg:col-span-3 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5">
                {selectedAlert ? (
                  <div className="space-y-4">
                    <div className="flex flex-wrap items-start justify-between gap-3">
                      <div>
                        <div className="text-xs font-mono text-slate-500">{selectedAlert.rule_id} • Alert #{selectedAlert.id}</div>
                        <h3 className="text-lg font-bold mt-0.5">{selectedAlert.title}</h3>
                      </div>
                      <span className={`rounded-full border px-3 py-1 text-xs font-semibold uppercase ${SEV_STYLES[selectedAlert.severity] || ''}`}>
                        {selectedAlert.severity}
                      </span>
                    </div>
                    <p className="text-sm text-slate-600 dark:text-slate-300">{selectedAlert.description}</p>
                    <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
                      <div className="rounded-lg bg-slate-100 dark:bg-slate-800/70 p-2.5">
                        <div className="text-slate-500 text-[10px] uppercase">Status</div>
                        <div className="font-semibold capitalize mt-0.5">{selectedAlert.status.replace('_', ' ')}</div>
                      </div>
                      <div className="rounded-lg bg-slate-100 dark:bg-slate-800/70 p-2.5">
                        <div className="text-slate-500 text-[10px] uppercase">Entity</div>
                        <div className="font-mono font-semibold mt-0.5">{selectedAlert.entity || '—'}</div>
                      </div>
                      <div className="rounded-lg bg-slate-100 dark:bg-slate-800/70 p-2.5">
                        <div className="text-slate-500 text-[10px] uppercase">Events</div>
                        <div className="font-semibold mt-0.5">{selectedAlert.event_count}</div>
                      </div>
                      <div className="rounded-lg bg-slate-100 dark:bg-slate-800/70 p-2.5">
                        <div className="text-slate-500 text-[10px] uppercase">ATT&CK</div>
                        <div className="font-mono font-semibold mt-0.5 text-amber-500">{selectedAlert.mitre_technique || '—'}</div>
                      </div>
                    </div>

                    {canWrite && (
                      <div className="flex flex-wrap gap-2">
                        {['open', 'investigating', 'resolved', 'false_positive'].map((st) => (
                          <button
                            key={st}
                            onClick={() => void handleAlertStatus(selectedAlert.id, st)}
                            className={`rounded-lg border px-3 py-1.5 text-xs font-medium capitalize transition ${
                              selectedAlert.status === st
                                ? 'border-amber-500 bg-amber-500 text-slate-950'
                                : 'border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800'
                            }`}
                          >
                            {st.replace('_', ' ')}
                          </button>
                        ))}
                      </div>
                    )}

                    <div className="border-t border-slate-200 dark:border-slate-800 pt-4 space-y-3">
                      <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-500">
                        Investigation Notes ({selectedAlert.notes.length})
                      </h4>
                      <div className="space-y-2 max-h-48 overflow-y-auto scrollbar-thin">
                        {selectedAlert.notes.map((n) => (
                          <div key={n.id} className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 p-3 text-xs">
                            <div className="flex justify-between text-[11px] text-slate-500 mb-1">
                              <span className="font-semibold text-slate-700 dark:text-slate-300">{n.author_email}</span>
                              <span>{new Date(n.created_at).toLocaleString()}</span>
                            </div>
                            <p>{n.content}</p>
                          </div>
                        ))}
                        {selectedAlert.notes.length === 0 && (
                          <div className="text-xs text-slate-500">No investigation notes recorded yet.</div>
                        )}
                      </div>
                      {canWrite && (
                        <div className="flex gap-2">
                          <input
                            value={noteText}
                            onChange={(e) => setNoteText(e.target.value)}
                            placeholder="Add analyst note or triage finding…"
                            className="flex-1 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-xs"
                          />
                          <button
                            onClick={() => void handleAddNote()}
                            className="rounded-lg bg-amber-500 hover:bg-amber-400 px-4 py-2 text-xs font-semibold text-slate-950"
                          >
                            Add Note
                          </button>
                        </div>
                      )}
                    </div>
                  </div>
                ) : (
                  <div className="h-64 flex items-center justify-center text-sm text-slate-500">
                    Select an alert to open the investigation workspace.
                  </div>
                )}
              </div>
            </div>
          )}

          {tab === 'ingest' && (
            <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <h2 className="text-sm font-semibold">Structured Log Ingestion Studio</h2>
                  <p className="text-xs text-slate-500">Normalize JSON, CSV, or RFC 3164/5424-style Syslog lines locally and run correlation rules immediately.</p>
                </div>
                <div className="flex gap-1.5">
                  {(['json', 'csv', 'syslog'] as const).map((fmt) => (
                    <button
                      key={fmt}
                      onClick={() => {
                        setIngestFormat(fmt)
                        setIngestPayload(fmt === 'json' ? SAMPLE_JSON : fmt === 'csv' ? SAMPLE_CSV : SAMPLE_SYSLOG)
                      }}
                      className={`rounded-lg px-3 py-1.5 text-xs font-semibold uppercase ${
                        ingestFormat === fmt
                          ? 'bg-amber-500 text-slate-950'
                          : 'border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800'
                      }`}
                    >
                      {fmt}
                    </button>
                  ))}
                </div>
              </div>
              <textarea
                value={ingestPayload}
                onChange={(e) => setIngestPayload(e.target.value)}
                rows={12}
                className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 p-3 font-mono text-xs focus:border-amber-500 focus:outline-none"
              />
              <div className="flex items-center justify-between">
                <span className="text-xs text-slate-500 flex items-center gap-1.5">
                  <FileCode2 size={14} />
                  {canWrite ? 'Ready to ingest & correlate' : 'Viewer role is read-only — sign in as Admin or Analyst to ingest'}
                </span>
                <button
                  disabled={!canWrite || ingestBusy}
                  onClick={() => void handleIngest()}
                  className="rounded-lg bg-amber-500 hover:bg-amber-400 disabled:opacity-40 px-5 py-2 text-xs font-semibold text-slate-950 flex items-center gap-2"
                >
                  <Upload size={14} /> {ingestBusy ? 'Ingesting…' : `Ingest ${ingestFormat.toUpperCase()}`}
                </button>
              </div>
            </div>
          )}

          {tab === 'rules' && (
            <div className="space-y-4">
              <div className="flex items-center justify-between">
                <div>
                  <h2 className="text-sm font-semibold">Correlation Rules ({rules.length})</h2>
                  <p className="text-xs text-slate-500">Rule-based defensive detection engine executed on every ingestion batch.</p>
                </div>
                {canWrite && (
                  <button
                    onClick={() => setShowNewRule((s) => !s)}
                    className="rounded-lg bg-amber-500 hover:bg-amber-400 px-3 py-1.5 text-xs font-semibold text-slate-950 flex items-center gap-1.5"
                  >
                    <Plus size={14} /> New Rule
                  </button>
                )}
              </div>

              {showNewRule && canWrite && (
                <form onSubmit={handleCreateRule} className="rounded-xl border border-amber-500/40 bg-white dark:bg-slate-900 p-4 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3 text-xs">
                  <input required placeholder="Rule ID (e.g. SF-NET-101)" value={newRule.rule_id} onChange={(e) => setNewRule({ ...newRule, rule_id: e.target.value })} className="rounded border border-slate-300 dark:border-slate-700 bg-transparent px-3 py-2" />
                  <input required placeholder="Rule Name" value={newRule.name} onChange={(e) => setNewRule({ ...newRule, name: e.target.value })} className="rounded border border-slate-300 dark:border-slate-700 bg-transparent px-3 py-2" />
                  <select value={newRule.severity} onChange={(e) => setNewRule({ ...newRule, severity: e.target.value })} className="rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2">
                    <option value="critical">Critical</option>
                    <option value="high">High</option>
                    <option value="medium">Medium</option>
                    <option value="low">Low</option>
                  </select>
                  <input placeholder="Match action (optional)" value={newRule.match_action} onChange={(e) => setNewRule({ ...newRule, match_action: e.target.value })} className="rounded border border-slate-300 dark:border-slate-700 bg-transparent px-3 py-2" />
                  <input placeholder="Match keyword (optional)" value={newRule.match_keyword} onChange={(e) => setNewRule({ ...newRule, match_keyword: e.target.value })} className="rounded border border-slate-300 dark:border-slate-700 bg-transparent px-3 py-2" />
                  <input placeholder="ATT&CK ID (e.g. T1110)" value={newRule.mitre_technique} onChange={(e) => setNewRule({ ...newRule, mitre_technique: e.target.value })} className="rounded border border-slate-300 dark:border-slate-700 bg-transparent px-3 py-2" />
                  <input required placeholder="Description" value={newRule.description} onChange={(e) => setNewRule({ ...newRule, description: e.target.value })} className="sm:col-span-2 rounded border border-slate-300 dark:border-slate-700 bg-transparent px-3 py-2" />
                  <button type="submit" className="rounded-lg bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-semibold px-4 py-2">Save Rule</button>
                </form>
              )}

              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                {rules.map((r) => (
                  <div key={r.id} className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 space-y-2">
                    <div className="flex items-start justify-between gap-2">
                      <div>
                        <span className="text-[11px] font-mono text-amber-500">{r.rule_id}</span>
                        <h3 className="text-sm font-semibold">{r.name}</h3>
                      </div>
                      <button
                        disabled={!canWrite}
                        onClick={() => void handleToggleRule(r.id)}
                        className={`rounded-full px-3 py-0.5 text-[11px] font-semibold transition ${
                          r.enabled
                            ? 'bg-emerald-500/15 text-emerald-500 border border-emerald-500/30'
                            : 'bg-slate-500/15 text-slate-400 border border-slate-500/30'
                        }`}
                      >
                        {r.enabled ? 'Enabled' : 'Disabled'}
                      </button>
                    </div>
                    <p className="text-xs text-slate-500">{r.description}</p>
                    <div className="flex flex-wrap gap-2 text-[10px] font-mono text-slate-400 pt-1">
                      <span className={`rounded border px-1.5 py-0.5 uppercase ${SEV_STYLES[r.severity] || ''}`}>{r.severity}</span>
                      <span className="rounded bg-slate-100 dark:bg-slate-800 px-1.5 py-0.5">threshold ≥ {r.threshold} / {r.window_minutes}m</span>
                      <span className="rounded bg-slate-100 dark:bg-slate-800 px-1.5 py-0.5">group: {r.group_by}</span>
                      {r.mitre_technique && <span className="rounded bg-amber-500/10 text-amber-500 px-1.5 py-0.5">{r.mitre_technique}</span>}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {tab === 'timeline' && (
            <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-4">
              <h2 className="text-sm font-semibold">Historical Event Timeline (UTC)</h2>
              <div className="relative border-l border-slate-300 dark:border-slate-700 ml-3 pl-5 space-y-4">
                {timeline.map((ev) => (
                  <div key={ev.id} className="relative">
                    <span
                      className="absolute -left-[25px] top-1.5 h-2.5 w-2.5 rounded-full ring-4 ring-white dark:ring-slate-900"
                      style={{ backgroundColor: SEV_COLORS[ev.severity] || '#64748B' }}
                    />
                    <div className="text-[11px] font-mono text-slate-500">
                      {new Date(ev.timestamp).toISOString().replace('T', ' ').slice(0, 19)} UTC • {ev.host} • {ev.source}
                    </div>
                    <div className="text-xs font-medium mt-0.5">{ev.message}</div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {tab === 'reports' && (
            <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
              {[
                { title: 'Security Events (CSV)', desc: 'Export up to 2,000 normalized security events for spreadsheet or BI analysis.', path: '/api/reports/events.csv', file: 'sentinelforge-events.csv' },
                { title: 'Correlated Alerts (CSV)', desc: 'Export all generated alerts with severity, status, entity, and MITRE ATT&CK tags.', path: '/api/reports/alerts.csv', file: 'sentinelforge-alerts.csv' },
                { title: 'Executive Report (PDF)', desc: 'Generate a single-page PDF executive summary with KPIs, severity counts, and priority alerts.', path: '/api/reports/executive.pdf', file: 'sentinelforge-executive-report.pdf' },
              ].map((rep) => (
                <div key={rep.file} className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 flex flex-col justify-between gap-4">
                  <div>
                    <h3 className="text-sm font-semibold">{rep.title}</h3>
                    <p className="text-xs text-slate-500 mt-1">{rep.desc}</p>
                  </div>
                  <button
                    onClick={() => {
                      api
                        .downloadReport(rep.path, rep.file)
                        .then(() => notify('ok', `Downloaded ${rep.file}`))
                        .catch((err) => notify('err', err instanceof Error ? err.message : 'Download failed'))
                    }}
                    className="rounded-lg bg-amber-500 hover:bg-amber-400 px-4 py-2 text-xs font-semibold text-slate-950 flex items-center justify-center gap-2"
                  >
                    <Download size={14} /> Download
                  </button>
                </div>
              ))}
            </div>
          )}

          {tab === 'audit' && canWrite && (
            <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-x-auto">
              <table className="w-full text-xs text-left">
                <thead className="border-b border-slate-200 dark:border-slate-800 text-slate-500 uppercase text-[10px]">
                  <tr>
                    <th className="px-3 py-2.5">Timestamp</th>
                    <th className="px-3 py-2.5">Actor</th>
                    <th className="px-3 py-2.5">Action</th>
                    <th className="px-3 py-2.5">Resource</th>
                    <th className="px-3 py-2.5">Details</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                  {auditLogs.map((l) => (
                    <tr key={l.id}>
                      <td className="px-3 py-2 font-mono whitespace-nowrap">{new Date(l.created_at).toLocaleString()}</td>
                      <td className="px-3 py-2">{l.actor_email}</td>
                      <td className="px-3 py-2 font-mono text-amber-500">{l.action}</td>
                      <td className="px-3 py-2 font-mono">{l.resource}</td>
                      <td className="px-3 py-2 text-slate-500">{l.details}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </main>
      </div>
    </div>
  )
}
