import React, { useEffect, useState } from 'react'
import { ShieldAlert, Upload, Download, BarChart3, History, CheckCircle2 } from 'lucide-react'
import { BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer, Legend, CartesianGrid } from 'recharts'

const API_URL = import.meta.env.VITE_API_URL || 'http://127.0.0.1:8000'
const VERDICT_HEX = { Benign: '#22c55e', Suspicious: '#f59e0b', Malicious: '#ef4444' }

export default function App() {
  const [tab, setTab] = useState('scan')
  const [file, setFile] = useState(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [result, setResult] = useState(null)
  const [metrics, setMetrics] = useState(null)
  const [history, setHistory] = useState(() => {
    try { return JSON.parse(localStorage.getItem('phishguard_history') || '[]') } catch { return [] }
  })

  useEffect(() => {
    fetch(`${API_URL}/metrics`)
      .then((r) => (r.ok ? r.json() : null))
      .then(setMetrics)
      .catch(() => {})
  }, [])

  const runScan = async () => {
    if (!file) return
    setLoading(true); setError('')
    try {
      const fd = new FormData()
      fd.append('file', file)
      const res = await fetch(`${API_URL}/scan`, { method: 'POST', body: fd })
      if (!res.ok) throw new Error((await res.json()).detail || 'Scan failed')
      const data = await res.json()
      setResult(data)
      const next = [data, ...history].slice(0, 20)
      setHistory(next)
      localStorage.setItem('phishguard_history', JSON.stringify(next))
    } catch (e) {
      setError(e.message)
    } finally {
      setLoading(false)
    }
  }

  const downloadPdf = async () => {
    if (!file) return
    const fd = new FormData()
    fd.append('file', file)
    const res = await fetch(`${API_URL}/scan/report`, { method: 'POST', body: fd })
    if (!res.ok) return setError('Could not generate PDF report.')
    const blob = await res.blob()
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `phishguard_report_${file.name}.pdf`
    a.click()
    URL.revokeObjectURL(url)
  }

  const baselineData = metrics?.url_baseline_metrics
    ? Object.entries(metrics.url_baseline_metrics).map(([name, m]) => ({
        name, F1: +(m.f1 * 100).toFixed(2), ROC_AUC: +(m.roc_auc * 100).toFixed(2), PR_AUC: +(m.pr_auc * 100).toFixed(2)
      }))
    : []

  const shapData = (metrics?.url_top12_features || []).slice(0, 10)

  return (
    <div className="app">
      <header className="header">
        <div className="brand">
          <ShieldAlert size={32} color="#38bdf8" />
          <div>
            <h1>PhishGuard</h1>
            <p>Static Multi-Format Phishing &amp; Quishing Shield (CIC-Trap4Phish)</p>
          </div>
        </div>
        <div className="tabs">
          <button className={`tab ${tab === 'scan' ? 'active' : ''}`} onClick={() => setTab('scan')}>
            <Upload size={14} style={{ marginRight: 6 }} />Scanner
          </button>
          <button className={`tab ${tab === 'metrics' ? 'active' : ''}`} onClick={() => setTab('metrics')}>
            <BarChart3 size={14} style={{ marginRight: 6 }} />Benchmarks
          </button>
          <button className={`tab ${tab === 'history' ? 'active' : ''}`} onClick={() => setTab('history')}>
            <History size={14} style={{ marginRight: 6 }} />History ({history.length})
          </button>
        </div>
      </header>

      {tab === 'scan' && (
        <>
          <div className="card">
            <label className="dropzone" style={{ display: 'block' }}>
              <input
                type="file"
                accept=".pdf,.docx,.xlsx,.html,.htm,.png,.jpg,.jpeg,.webp"
                hidden
                onChange={(e) => { setFile(e.target.files?.[0] || null); setResult(null); setError('') }}
              />
              <Upload size={28} color="#38bdf8" />
              <p style={{ margin: '10px 0 4px', fontWeight: 600 }}>
                {file ? file.name : 'Click to upload DOCX, XLSX, PDF, HTML, or QR image'}
              </p>
              <span className="muted">Analyzed statically (zero macro/JS execution) · Max 10 MB</span>
            </label>
            <div className="actions">
              <button className="btn" disabled={!file || loading} onClick={runScan}>
                {loading ? 'Scanning…' : 'Analyze File'}
              </button>
              {result && (
                <button className="btn secondary" onClick={downloadPdf}>
                  <Download size={16} />Download PDF Report
                </button>
              )}
            </div>
            {error && <div className="err">{error}</div>}
          </div>

          {result && (
            <div className="card">
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 10 }}>
                <div>
                  <span className={`badge ${result.verdict}`}>{result.verdict}</span>
                  <h2 style={{ margin: '8px 0 2px' }}>Risk Score: {result.risk_score} / 100</h2>
                  <span className="muted">
                    Type: {result.detected_type} · Mode: {result.scoring_mode}
                  </span>
                </div>
                {result.decoded_payload && (
                  <div style={{ maxWidth: 420 }}>
                    <div className="muted" style={{ marginBottom: 4 }}>Decoded Payload</div>
                    <code>{result.decoded_payload}</code>
                  </div>
                )}
              </div>

              <div className="risk-track">
                <div className="risk-fill" style={{ width: `${Math.min(result.risk_score, 100)}%`, background: VERDICT_HEX[result.verdict] || '#38bdf8' }} />
              </div>

              <div className="grid-2">
                <div>
                  <h3 style={{ marginTop: 0 }}>Observed Indicators</h3>
                  <ul style={{ paddingLeft: 18, lineHeight: 1.7 }}>
                    {(result.observed_indicators || []).map((ind, i) => (
                      <li key={i}>{ind}</li>
                    ))}
                  </ul>
                </div>
                <div>
                  <h3 style={{ marginTop: 0 }}>Extracted Static Features</h3>
                  {Object.keys(result.extracted_features || {}).length === 0 ? (
                    <p className="muted"><CheckCircle2 size={14} /> No numeric features returned for this payload.</p>
                  ) : (
                    <table>
                      <thead><tr><th>Feature</th><th>Value</th></tr></thead>
                      <tbody>
                        {Object.entries(result.extracted_features).slice(0, 12).map(([k, v]) => (
                          <tr key={k}><td><code>{k}</code></td><td>{String(v)}</td></tr>
                        ))}
                      </tbody>
                    </table>
                  )}
                </div>
              </div>
            </div>
          )}
        </>
      )}

      {tab === 'metrics' && (
        <div className="grid-2">
          <div className="card">
            <h3 style={{ marginTop: 0 }}>URL Baseline Model Comparison (%)</h3>
            {baselineData.length ? (
              <ResponsiveContainer width="100%" height={280}>
                <BarChart data={baselineData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.12)" />
                  <XAxis dataKey="name" stroke="#94a3b8" />
                  <YAxis domain={[80, 100]} stroke="#94a3b8" />
                  <Tooltip contentStyle={{ background: '#0f172a', border: '1px solid #334155' }} />
                  <Legend />
                  <Bar dataKey="F1" fill="#38bdf8" radius={[6, 6, 0, 0]} />
                  <Bar dataKey="ROC_AUC" fill="#22c55e" radius={[6, 6, 0, 0]} />
                  <Bar dataKey="PR_AUC" fill="#a78bfa" radius={[6, 6, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            ) : (
              <p className="muted">Start the FastAPI backend to load saved benchmark metrics.</p>
            )}
          </div>

          <div className="card">
            <h3 style={{ marginTop: 0 }}>Top SHAP Feature Importance</h3>
            {shapData.length ? (
              <ResponsiveContainer width="100%" height={280}>
                <BarChart data={shapData} layout="vertical" margin={{ left: 30 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.12)" />
                  <XAxis type="number" stroke="#94a3b8" />
                  <YAxis type="category" dataKey="feature" width={130} stroke="#94a3b8" fontSize={11} />
                  <Tooltip contentStyle={{ background: '#0f172a', border: '1px solid #334155' }} />
                  <Bar dataKey="mean_abs_shap" fill="#f59e0b" radius={[0, 6, 6, 0]} />
                </BarChart>
              </ResponsiveContainer>
            ) : (
              <p className="muted">No SHAP feature JSON found yet.</p>
            )}
          </div>
        </div>
      )}

      {tab === 'history' && (
        <div className="card">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <h3 style={{ margin: 0 }}>Recent Scans (Local Browser)</h3>
            {history.length > 0 && (
              <button className="btn secondary" onClick={() => { setHistory([]); localStorage.removeItem('phishguard_history') }}>
                Clear
              </button>
            )}
          </div>
          {history.length === 0 ? (
            <p className="muted">No scans yet. Upload a file on the Scanner tab to begin.</p>
          ) : (
            <table style={{ marginTop: 12 }}>
              <thead><tr><th>File</th><th>Type</th><th>Verdict</th><th>Risk Score</th></tr></thead>
              <tbody>
                {history.map((h, i) => (
                  <tr key={i}>
                    <td>{h.file_name}</td>
                    <td>{h.detected_type}</td>
                    <td><span className={`badge ${h.verdict}`}>{h.verdict}</span></td>
                    <td>{h.risk_score} / 100</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}
    </div>
  )
}
