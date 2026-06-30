"use client"

import { useEffect, useMemo, useState } from "react"
import { getScanHistory, getScanHistoryDetail } from "@/lib/api"
import { Button } from "@/components/ui/button"
import { Card } from "@/components/ui/card"

interface ScanHistoryItem {
  scanId?: string
  status?: string
  phase?: string
  progress?: number
  readOnlyMode?: boolean
  startedAt?: string
  completedAt?: string
  severity?: string
  title?: string
  issue?: string
  summary?: any
  analysis?: any
  analyzeResponse?: any
  investigationContext?: any
  reportJson?: any
  reportText?: string
  reportGenerated?: boolean
  hasSummary?: boolean
  hasAnalysis?: boolean
  hasReport?: boolean
  raw?: Record<string, any>
}

type DetailTab = "overview" | "summary" | "analysis" | "report" | "raw"

function asArray(value: unknown): any[] {
  if (Array.isArray(value)) return value
  if (value && typeof value === "object") {
    const record = value as Record<string, unknown>
    if (Array.isArray(record.items)) return record.items
    if (Array.isArray(record.scans)) return record.scans
    if (Array.isArray(record.history)) return record.history
    if (Array.isArray(record.data)) return record.data
  }
  return []
}

function asRecord(value: unknown): Record<string, any> {
  return value && typeof value === "object" && !Array.isArray(value) ? (value as Record<string, any>) : {}
}

function parseMaybeJson(value: unknown) {
  if (!value) return undefined
  if (typeof value === "object") return value
  if (typeof value !== "string") return undefined
  const trimmed = value.trim()
  if (!trimmed) return undefined
  try {
    return JSON.parse(trimmed)
  } catch {
    return undefined
  }
}

function readString(source: Record<string, any>, keys: string[], fallback = "") {
  for (const key of keys) {
    const value = source[key]
    if (typeof value === "string" && value.trim()) return value
    if (typeof value === "number" || typeof value === "boolean") return String(value)
  }
  return fallback
}

function readNumber(source: Record<string, any>, keys: string[], fallback = 0) {
  for (const key of keys) {
    const value = source[key]
    if (typeof value === "number" && Number.isFinite(value)) return value
    if (typeof value === "string") {
      const parsed = Number(value)
      if (Number.isFinite(parsed)) return parsed
    }
  }
  return fallback
}

function readBoolean(source: Record<string, any>, keys: string[], fallback = false) {
  for (const key of keys) {
    const value = source[key]
    if (typeof value === "boolean") return value
    if (typeof value === "string") {
      const normalized = value.toLowerCase()
      if (normalized === "true") return true
      if (normalized === "false") return false
    }
  }
  return fallback
}

function normalizeHistoryItem(item: unknown): ScanHistoryItem {
  const source = asRecord(item)
  const summary = parseMaybeJson(source.summaryJson) ?? parseMaybeJson(source.summary) ?? source.summary
  const reportJson = parseMaybeJson(source.reportJson) ?? source.reportJson
  const investigationContext =
    parseMaybeJson(source.investigationContextJson) ??
    parseMaybeJson(source.investigationContext) ??
    source.investigationContext ??
    source.context ??
    source.triageContext
  const analysis = readString(source, ["analysisText", "analysis", "aiAnalysis"]) || source.analysis
  const reportText = readString(source, ["reportText", "reportMarkdown", "report"])

  return {
    scanId: readString(source, ["scanId", "id", "ScanId", "scanID"]),
    status: readString(source, ["status", "state", "scanStatus"], "unknown"),
    phase: readString(source, ["phase", "currentPhase", "stage"], "Not available"),
    progress: readNumber(source, ["progress", "progressPercent", "percentage"], 0),
    readOnlyMode: readBoolean(source, ["readOnlyMode", "readOnly", "isReadOnly"], true),
    startedAt: readString(source, ["startedAt", "createdAt", "startTime", "scanDate"]),
    completedAt: readString(source, ["completedAt", "finishedAt", "endTime"]),
    severity: readString(source, ["severity", "risk", "riskLevel"]),
    title: readString(source, ["title", "caseTitle", "name"]),
    issue: readString(source, ["issue", "description", "originalIssue"]),
    summary,
    analysis,
    analyzeResponse: source.analyzeResponse,
    investigationContext,
    reportJson,
    reportText,
    reportGenerated: readBoolean(source, ["reportGenerated", "reportExists"], Boolean(reportJson || reportText)),
    hasSummary: readBoolean(source, ["hasSummary", "summaryPersisted"], Boolean(summary)),
    hasAnalysis: readBoolean(source, ["hasAnalysis", "analysisPersisted"], Boolean(analysis)),
    hasReport: readBoolean(source, ["hasReport", "reportExists", "reportGenerated"], Boolean(reportJson || reportText)),
    raw: source,
  }
}

function formatDate(value?: string) {
  if (!value) return "Not available"
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return value
  return date.toLocaleString()
}

function normalizeSeverity(severity?: string) {
  const value = (severity || "").toLowerCase()
  if (value.includes("critical")) return "critical"
  if (value.includes("high")) return "high"
  if (value.includes("medium")) return "medium"
  if (value.includes("low")) return "low"
  return ""
}

function statusTone(status?: string) {
  const value = (status || "").toLowerCase()
  if (["completed", "complete", "success", "succeeded"].includes(value)) return "border-emerald-300/25 bg-emerald-300/10 text-emerald-100"
  if (["failed", "error", "faulted"].includes(value)) return "border-rose-300/25 bg-rose-300/10 text-rose-100"
  if (["running", "inprogress", "in_progress", "started"].includes(value)) return "border-amber-300/25 bg-amber-300/10 text-amber-100"
  return "border-[#00D1C1]/20 bg-[#00D1C1]/10 text-[#B9FFFA]"
}

function severityTone(severity?: string) {
  switch (normalizeSeverity(severity)) {
    case "critical":
      return "border-rose-300/25 bg-rose-300/10 text-rose-100"
    case "high":
      return "border-orange-300/25 bg-orange-300/10 text-orange-100"
    case "medium":
      return "border-amber-300/25 bg-amber-300/10 text-amber-100"
    case "low":
      return "border-emerald-300/25 bg-emerald-300/10 text-emerald-100"
    default:
      return "border-[#00D1C1]/20 bg-[#00D1C1]/10 text-[#B9FFFA]"
  }
}

function newestTimestamp(item: ScanHistoryItem) {
  return Math.max(
    new Date(item.completedAt || 0).getTime() || 0,
    new Date(item.startedAt || 0).getTime() || 0,
  )
}

function shortScanId(scanId?: string, fallback?: number) {
  if (!scanId) return `#${fallback ?? 1}`
  return scanId.length > 14 ? `${scanId.slice(0, 8)}...${scanId.slice(-4)}` : scanId
}

function valueCount(value: unknown): number {
  if (Array.isArray(value)) return value.length
  if (typeof value === "string") return value.trim() ? 1 : 0
  if (value && typeof value === "object") return Object.keys(value as Record<string, any>).length ? 1 : 0
  return 0
}

function normalizeText(value: unknown): string {
  if (value == null || value === "") return ""
  if (typeof value === "string") return value
  if (typeof value === "number" || typeof value === "boolean") return String(value)
  try {
    return JSON.stringify(value, null, 2)
  } catch {
    return String(value)
  }
}

function titleCase(value: string) {
  return value
    .replace(/([A-Z])/g, " $1")
    .replace(/[_-]+/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .replace(/^./, (char) => char.toUpperCase())
}

function buildScanData(item: ScanHistoryItem) {
  const analysisText =
    typeof item.analysis === "string"
      ? item.analysis
      : typeof item.raw?.analysisText === "string"
        ? item.raw.analysisText
        : ""

  return {
    scanId: item.scanId,
    status: item.status,
    phase: item.phase,
    progress: item.progress,
    scanDate: item.completedAt || item.startedAt,
    startedAt: item.startedAt,
    completedAt: item.completedAt,
    readOnlyMode: item.readOnlyMode,
    severity: item.severity,
    summary: item.summary,
    analysis: analysisText,
    analyzeResponse: item.analyzeResponse,
    investigationContext: item.investigationContext,
    reportJson: item.reportJson,
    reportText: item.reportText,
    metadataOnly: !item.summary,
    isRealScan: true,
  }
}

function getFindingStats(item: ScanHistoryItem) {
  const summary = asRecord(item.summary)
  const raw = asRecord(item.raw)
  const report = asRecord(item.reportJson)
  const sources = [summary, raw, report]

  const readFirstNumber = (keys: string[]) => {
    for (const source of sources) {
      const number = readNumber(source, keys, -1)
      if (number >= 0) return number
    }
    return 0
  }

  const processes = readFirstNumber(["processCount", "processesAnalyzed", "processes", "processes_count"])
  const network = readFirstNumber(["networkConnectionCount", "networkConnections", "connections", "network_count"])
  const incidents = readFirstNumber(["incidentCount", "incidents", "suspiciousItems", "suspicious_items"])
  const files = readFirstNumber(["suspiciousFileCount", "filesExamined", "files", "suspicious_files"])

  return { processes, network, incidents, files }
}

function DataPreview({ value }: { value: unknown }) {
  const arrayValue = asArray(value)
  const recordValue = asRecord(value)

  if (!value || valueCount(value) === 0) {
    return (
      <div className="rounded-2xl border border-emerald-300/20 bg-emerald-300/10 p-4 text-sm text-emerald-100">
        No stored data was returned for this section.
      </div>
    )
  }

  if (arrayValue.length > 0) {
    const rows = arrayValue.slice(0, 6).map((item) => asRecord(item))
    const keys = Array.from(new Set(rows.flatMap((row) => Object.keys(row)))).slice(0, 5)

    if (keys.length === 0) {
      return <p className="text-sm text-[#CDE9EA]">{arrayValue.slice(0, 6).map(normalizeText).join(" • ")}</p>
    }

    return (
      <div className="overflow-x-auto rounded-2xl border border-[#00D1C1]/15">
        <table className="w-full min-w-[640px] text-left text-sm">
          <thead className="bg-[#00D1C1]/10 text-[#B9FFFA]">
            <tr>
              {keys.map((key) => (
                <th key={key} className="px-3 py-2 font-black">
                  {titleCase(key)}
                </th>
              ))}
            </tr>
          </thead>
          <tbody className="divide-y divide-[#00D1C1]/10">
            {rows.map((row, rowIndex) => (
              <tr key={rowIndex} className="hover:bg-[#00D1C1]/5">
                {keys.map((key) => (
                  <td key={key} className="max-w-[260px] truncate px-3 py-2 text-[#E6FFFF]" title={normalizeText(row[key])}>
                    {normalizeText(row[key]) || "-"}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    )
  }

  if (Object.keys(recordValue).length > 0) {
    return (
      <div className="grid gap-3 md:grid-cols-2">
        {Object.entries(recordValue)
          .slice(0, 12)
          .map(([key, item]) => (
            <div key={key} className="rounded-2xl border border-[#00D1C1]/15 bg-[#081A24]/80 p-4">
              <p className="text-xs font-black uppercase tracking-[0.22em] text-[#9BBFC0]">{titleCase(key)}</p>
              <p className="mt-2 max-h-28 overflow-hidden break-words text-sm leading-6 text-[#E6FFFF]">{normalizeText(item) || "-"}</p>
            </div>
          ))}
      </div>
    )
  }

  return <pre className="whitespace-pre-wrap rounded-2xl border border-[#00D1C1]/15 bg-[#081A24]/80 p-4 text-sm text-[#E6FFFF]">{normalizeText(value)}</pre>
}

function DetailPanel({ item, activeTab, setActiveTab }: { item: ScanHistoryItem; activeTab: DetailTab; setActiveTab: (tab: DetailTab) => void }) {
  const stats = getFindingStats(item)
  const analysisText = typeof item.analysis === "string" ? item.analysis : normalizeText(item.analysis)
  const totalEvidence = stats.processes + stats.network + stats.incidents + stats.files
  const simpleVerdict =
    stats.incidents > 0
      ? "Review needed"
      : totalEvidence > 0
        ? "Scan completed with collected evidence"
        : "Scan completed - no stored detailed findings"
  const simpleSummary =
    item.hasSummary || item.summary
      ? "Summary data is available for this scan."
      : "Summary was not stored for this scan."
  const simpleAnalysis =
    item.hasAnalysis || analysisText
      ? "AI analysis exists for this scan."
      : "AI analysis was not stored or was not generated."
  const simpleReport =
    item.hasReport || item.reportJson || item.reportText
      ? "Report data is available."
      : "Report was not generated yet."
  const tabs: Array<{ id: DetailTab; label: string; value: unknown }> = [
    { id: "overview", label: "Overview", value: item },
    { id: "summary", label: "Summary", value: item.summary },
    { id: "analysis", label: "AI Analysis", value: analysisText },
    { id: "report", label: "Report", value: item.reportJson || item.reportText },
    { id: "raw", label: "Raw Data", value: item.raw },
  ]

  return (
    <div className="mt-6 overflow-hidden rounded-[2rem] border border-[#00D1C1]/20 bg-[#071923]/90 shadow-[0_20px_70px_rgba(0,0,0,0.25)]">
      <div className="border-b border-[#00D1C1]/15 bg-[#00D1C1]/8 p-5">
        <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
          <div>
            <p className="text-xs font-black uppercase tracking-[0.35em] text-[#B9FFFA]">Opened Scan Content</p>
            <h3 className="mt-2 text-2xl font-black text-white">{item.scanId || "Saved scan details"}</h3>
            <p className="mt-1 text-sm text-[#9BBFC0]">This is the stored content returned by the backend for this scan.</p>
          </div>
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
            {[
              ["Processes", stats.processes],
              ["Network", stats.network],
              ["Incidents", stats.incidents],
              ["Files", stats.files],
            ].map(([label, value]) => (
              <div key={String(label)} className="rounded-2xl border border-[#00D1C1]/15 bg-[#0A2230]/85 px-4 py-3 text-center">
                <p className="text-2xl font-black text-[#B9FFFA]">{value as number}</p>
                <p className="text-[10px] font-black uppercase tracking-[0.2em] text-[#9BBFC0]">{label}</p>
              </div>
            ))}
          </div>
        </div>
      </div>

      <div className="p-5">
        <div className="mb-5 rounded-[2rem] border border-[#00D1C1]/20 bg-gradient-to-br from-[#071923] via-[#081A24] to-[#06111D] p-5 shadow-[0_18px_60px_rgba(0,209,193,0.08)]">
          <div className="flex flex-col gap-5 lg:flex-row lg:items-start lg:justify-between">
            <div className="min-w-0">
              <p className="text-xs font-black uppercase tracking-[0.35em] text-[#B9FFFA]">Simple Scan Report</p>
              <h4 className="mt-2 text-2xl font-black text-white">{simpleVerdict}</h4>
              <p className="mt-2 max-w-3xl text-sm leading-6 text-[#9BBFC0]">
                This is a quick readable report for the selected scan. It summarizes what was stored, what evidence exists,
                and whether the scan has summary, AI analysis, or report data.
              </p>
            </div>
            <div className="rounded-2xl border border-[#00D1C1]/25 bg-[#00D1C1]/10 px-5 py-4 text-center">
              <p className="text-3xl font-black text-[#B9FFFA]">{totalEvidence}</p>
              <p className="text-[10px] font-black uppercase tracking-[0.25em] text-[#9BBFC0]">Evidence Score</p>
            </div>
          </div>

          <div className="mt-5 grid gap-3 md:grid-cols-2 xl:grid-cols-4">
            {[
              ["Processes", stats.processes, "Collected running/process evidence"],
              ["Network", stats.network, "Connections or network activity"],
              ["Incidents", stats.incidents, "Items that need review"],
              ["Files", stats.files, "File evidence returned"],
            ].map(([label, value, hint]) => (
              <div key={String(label)} className="rounded-2xl border border-[#00D1C1]/15 bg-[#081A24]/85 p-4">
                <p className="text-xs font-black uppercase tracking-[0.22em] text-[#9BBFC0]">{label}</p>
                <p className="mt-2 text-3xl font-black text-[#B9FFFA]">{value as number}</p>
                <p className="mt-1 text-xs leading-5 text-[#7FA8AA]">{hint}</p>
              </div>
            ))}
          </div>

          <div className="mt-5 grid gap-3 md:grid-cols-3">
            <div className="rounded-2xl border border-[#00D1C1]/15 bg-[#0A1726]/80 p-4">
              <p className="text-xs font-black uppercase tracking-[0.22em] text-[#9BBFC0]">Summary</p>
              <p className="mt-2 text-sm font-bold text-[#E6FFFF]">{simpleSummary}</p>
            </div>
            <div className="rounded-2xl border border-[#00D1C1]/15 bg-[#0A1726]/80 p-4">
              <p className="text-xs font-black uppercase tracking-[0.22em] text-[#9BBFC0]">AI Analysis</p>
              <p className="mt-2 text-sm font-bold text-[#E6FFFF]">{simpleAnalysis}</p>
            </div>
            <div className="rounded-2xl border border-[#00D1C1]/15 bg-[#0A1726]/80 p-4">
              <p className="text-xs font-black uppercase tracking-[0.22em] text-[#9BBFC0]">Report</p>
              <p className="mt-2 text-sm font-bold text-[#E6FFFF]">{simpleReport}</p>
            </div>
          </div>
        </div>

        <div className="mb-5 flex flex-wrap gap-2">
          {tabs.map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => setActiveTab(tab.id)}
              className={`rounded-2xl border px-4 py-2 text-sm font-black transition hover:-translate-y-0.5 ${activeTab === tab.id
                ? "border-[#00D1C1]/40 bg-[#00D1C1] text-[#06111D] shadow-[0_12px_35px_rgba(0,209,193,0.18)]"
                : "border-[#00D1C1]/20 bg-[#00D1C1]/8 text-[#B9FFFA] hover:bg-[#00D1C1]/14"
                }`}
            >
              {tab.label}
            </button>
          ))}
        </div>

        {activeTab === "overview" ? (
          <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-4">
            {[
              ["Status", item.status || "unknown"],
              ["Started", formatDate(item.startedAt)],
              ["Completed", formatDate(item.completedAt)],
              ["Phase / Progress", `${item.phase || "Not available"} - ${item.progress || 0}%`],
              ["Summary", item.hasSummary ? "Available" : "Not stored"],
              ["Analysis", item.hasAnalysis ? "Available" : "Not stored"],
              ["Report", item.hasReport ? "Available" : "Not stored"],
              ["Read-only", item.readOnlyMode ? "Yes" : "No"],
            ].map(([label, value]) => (
              <div key={String(label)} className="rounded-2xl border border-[#00D1C1]/15 bg-[#081A24]/85 p-4">
                <p className="text-xs font-black uppercase tracking-[0.22em] text-[#9BBFC0]">{label}</p>
                <p className="mt-2 break-words text-sm font-black text-[#E6FFFF]">{String(value)}</p>
              </div>
            ))}
          </div>
        ) : (
          <DataPreview value={tabs.find((tab) => tab.id === activeTab)?.value} />
        )}
      </div>
    </div>
  )
}

export default function CaseManagementPage({
  onNavigate,
  onLogout,
}: {
  onNavigate: (page: string, data?: any) => void
  onLogout: () => void
}) {
  const [history, setHistory] = useState<ScanHistoryItem[]>([])
  const [isLoading, setIsLoading] = useState(true)
  const [activeScanId, setActiveScanId] = useState("")
  const [expandedScanId, setExpandedScanId] = useState("")
  const [detailById, setDetailById] = useState<Record<string, ScanHistoryItem>>({})
  const [detailTabById, setDetailTabById] = useState<Record<string, DetailTab>>({})
  const [errorMessage, setErrorMessage] = useState("")
  const [reportNotice, setReportNotice] = useState("")
  const [query, setQuery] = useState("")
  const [refreshKey, setRefreshKey] = useState(0)

  const visibleHistory = useMemo(() => {
    const deduped = new Map<string, ScanHistoryItem>()
    const withoutIds: ScanHistoryItem[] = []

    for (const item of history) {
      if (!item.scanId) {
        withoutIds.push(item)
        continue
      }

      const existing = deduped.get(item.scanId)
      if (!existing) {
        deduped.set(item.scanId, item)
        continue
      }

      const itemScore = newestTimestamp(item) + (item.hasSummary ? 3 : 0) + (item.hasAnalysis ? 2 : 0) + (item.hasReport ? 1 : 0)
      const existingScore = newestTimestamp(existing) + (existing.hasSummary ? 3 : 0) + (existing.hasAnalysis ? 2 : 0) + (existing.hasReport ? 1 : 0)

      if (itemScore >= existingScore) deduped.set(item.scanId, item)
    }

    return [...deduped.values(), ...withoutIds].sort((a, b) => newestTimestamp(b) - newestTimestamp(a))
  }, [history])

  const totals = useMemo(() => {
    return visibleHistory.reduce(
      (acc, item) => {
        acc.completed += ["completed", "complete", "success", "succeeded"].includes((item.status || "").toLowerCase()) ? 1 : 0
        acc.summary += item.hasSummary ? 1 : 0
        acc.analysis += item.hasAnalysis ? 1 : 0
        acc.report += item.hasReport ? 1 : 0
        return acc
      },
      { completed: 0, summary: 0, analysis: 0, report: 0 },
    )
  }, [visibleHistory])

  const filteredHistory = useMemo(() => {
    const needle = query.trim().toLowerCase()
    if (!needle) return visibleHistory
    return visibleHistory.filter((item) => normalizeText(item).toLowerCase().includes(needle))
  }, [visibleHistory, query])

  useEffect(() => {
    let cancelled = false

    const loadHistory = async () => {
      try {
        setIsLoading(true)
        setErrorMessage("")
        const response = await getScanHistory()
        if (cancelled) return
        setHistory(asArray(response).map(normalizeHistoryItem))
      } catch (error) {
        if (cancelled) return
        setErrorMessage(error instanceof Error ? error.message : "Unable to load scan history.")
      } finally {
        if (!cancelled) setIsLoading(false)
      }
    }

    loadHistory()

    return () => {
      cancelled = true
    }
  }, [refreshKey])

  const loadFullScan = async (item: ScanHistoryItem) => {
    if (!item.scanId) return item
    const cached = detailById[item.scanId]
    if (cached) return cached
    const response = await getScanHistoryDetail(item.scanId)
    const fullScan = { ...item, ...normalizeHistoryItem(response) }
    setDetailById((current) => ({ ...current, [item.scanId as string]: fullScan }))
    return fullScan
  }

  const handleViewDetails = async (item: ScanHistoryItem) => {
    const key = item.scanId || "details"

    if (expandedScanId === key) {
      setExpandedScanId("")
      return
    }

    try {
      setReportNotice("")
      setActiveScanId(key)
      const fullScan = await loadFullScan(item)
      setExpandedScanId(key)
      setDetailTabById((current) => ({ ...current, [key]: current[key] || "overview" }))
      if (item.scanId) setDetailById((current) => ({ ...current, [item.scanId as string]: fullScan }))
    } catch (error) {
      setReportNotice(error instanceof Error ? error.message : "Unable to load saved scan details.")
    } finally {
      setActiveScanId("")
    }
  }

  const handleOpenDashboard = async (item: ScanHistoryItem) => {
    try {
      setReportNotice("")
      setActiveScanId(item.scanId || "dashboard")
      const fullScan = await loadFullScan(item)
      onNavigate("forensic-dashboard", buildScanData(fullScan))
    } catch (error) {
      setReportNotice(error instanceof Error ? error.message : "Unable to open scan dashboard.")
    } finally {
      setActiveScanId("")
    }
  }

  const handleViewReport = async (item: ScanHistoryItem) => {
    try {
      setReportNotice("")
      setActiveScanId(item.scanId || "report")
      const fullScan = await loadFullScan(item)
      const hasReport = fullScan.hasReport || fullScan.reportGenerated || Boolean(fullScan.reportJson || fullScan.reportText)
      const hasReportSource = hasReport || Boolean(fullScan.summary || fullScan.analysis)

      if (!hasReportSource) {
        setReportNotice("Report not generated yet. Open details and generate a report first.")
        return
      }

      onNavigate("report", buildScanData(fullScan))
    } catch (error) {
      setReportNotice(error instanceof Error ? error.message : "Unable to load saved scan report.")
    } finally {
      setActiveScanId("")
    }
  }

  return (
    <div className="relative min-h-screen overflow-hidden bg-[#0b1118] text-white">
      <style jsx global>{`
        @keyframes caseRise {
          from {
            opacity: 0;
            transform: translateY(18px);
          }
          to {
            opacity: 1;
            transform: translateY(0);
          }
        }
        .case-rise {
          animation: caseRise 0.55s ease-out both;
        }
      `}</style>

      <div className="pointer-events-none absolute inset-0">
        <div className="absolute inset-0 bg-[radial-gradient(circle_at_top_left,rgba(0,209,193,0.16),transparent_32%),radial-gradient(circle_at_bottom_right,rgba(20,184,166,0.14),transparent_34%),linear-gradient(180deg,#0b1118_0%,#071923_55%,#0b1118_100%)]" />
        <div className="absolute inset-0 opacity-[0.07] [background-image:linear-gradient(rgba(0,209,193,0.22)_1px,transparent_1px),linear-gradient(90deg,rgba(0,209,193,0.22)_1px,transparent_1px)] [background-size:74px_74px]" />
        <div className="absolute -left-24 top-16 h-80 w-80 rounded-full bg-[#00D1C1]/14 blur-3xl" />
        <div className="absolute -right-28 bottom-10 h-96 w-96 rounded-full bg-[#00D1C1]/12 blur-3xl" />
      </div>

      <header className="sticky top-0 z-30 border-b border-[#00D1C1]/15 bg-[#0b1118]/86 backdrop-blur-xl">
        <div className="mx-auto flex max-w-7xl flex-col gap-4 px-4 py-4 lg:flex-row lg:items-center lg:justify-between">
          <div>
            <p className="text-xs font-black uppercase tracking-[0.42em] text-[#B9FFFA]">ForensicNexus Cases</p>
            <h1 className="mt-1 text-3xl font-black text-white">Case Management</h1>
            <p className="text-sm text-[#9BBFC0]">Real scan history from the ForensicNexus backend</p>
          </div>

          <div className="flex flex-wrap gap-2">
            <Button
              variant="outline"
              size="sm"
              onClick={() => onNavigate("forensic-dashboard")}
              className="rounded-2xl border border-[#00D1C1]/25 bg-[#00D1C1]/8 px-5 font-black text-[#E6FFFF] hover:bg-[#00D1C1]/14 hover:text-[#E6FFFF]"
            >
              Back to Dashboard
            </Button>
            <Button
              variant="outline"
              size="sm"
              onClick={onLogout}
              className="rounded-2xl border border-rose-300/25 bg-rose-300/10 px-5 font-black text-rose-100 hover:bg-rose-300/16 hover:text-rose-100"
            >
              Sign Out
            </Button>
          </div>
        </div>
      </header>

      <main className="relative z-10 mx-auto w-full max-w-7xl space-y-6 overflow-x-hidden p-4 md:p-6">
        <section className="case-rise rounded-[2rem] border border-cyan-400/20 bg-gradient-to-br from-slate-950 via-teal-950/50 to-slate-950 p-8 shadow-2xl">
          <div className="flex flex-col gap-4 md:flex-row md:items-center md:justify-between">
            <div>
              <p className="text-sm font-bold uppercase tracking-[0.35em] text-[#B9FFFA]">
                Case Management
              </p>
              <h1 className="mt-3 text-4xl font-black text-white">
                Real Scan History
              </h1>
              <p className="mt-3 text-[#B7D3D6]">
                Same style as the Cases tab inside the dashboard: open any saved scan, view its evidence, inspect details, then open a report.
              </p>
            </div>
            <Button
              onClick={() => setRefreshKey((current) => current + 1)}
              className="rounded-2xl border border-[#00D1C1]/30 bg-[#00D1C1]/10 px-8 py-6 text-lg font-black text-[#E6FFFF] hover:bg-[#00D1C1]/20"
            >
              Refresh
            </Button>
          </div>

          <input
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            placeholder="Search by scan ID, status, date..."
            className="mt-6 w-full rounded-2xl border border-[#00D1C1]/20 bg-slate-950/70 px-5 py-4 text-white outline-none placeholder:text-slate-500 focus:border-teal-300"
          />

          <div className="mt-5 grid gap-3 md:grid-cols-3">
            <div className="rounded-2xl border border-slate-500/20 bg-slate-900/50 p-4">
              <p className="text-sm text-[#7FA8AA]">Step 1</p>
              <p className="font-black text-white">View Scan Evidence</p>
              <p className="text-xs text-[#7FA8AA]">
                Loads the real scan result and shows the important evidence first.
              </p>
            </div>
            <div className="rounded-2xl border border-slate-500/20 bg-slate-900/50 p-4">
              <p className="text-sm text-[#7FA8AA]">Step 2</p>
              <p className="font-black text-white">More Info</p>
              <p className="text-xs text-[#7FA8AA]">
                Use the opened content tabs to inspect real summary, AI analysis, report, and raw rows.
              </p>
            </div>
            <div className="rounded-2xl border border-slate-500/20 bg-slate-900/50 p-4">
              <p className="text-sm text-[#7FA8AA]">Step 3</p>
              <p className="font-black text-white">Report / Print</p>
              <p className="text-xs text-[#7FA8AA]">
                Open the report, then print it from the report page.
              </p>
            </div>
          </div>
        </section>

        {reportNotice && (
          <Card className="case-rise rounded-3xl border border-amber-300/25 bg-amber-300/10 p-4 text-amber-100">
            <p className="text-sm font-bold">{reportNotice}</p>
          </Card>
        )}

        {isLoading ? (
          <Card className="case-rise rounded-3xl border border-[#00D1C1]/20 bg-[#071923]/78 p-6 text-[#E6FFFF]">
            Loading real cases from backend...
          </Card>
        ) : errorMessage ? (
          <Card className="case-rise rounded-3xl border border-rose-400/30 bg-rose-400/10 p-6 text-rose-100">
            {errorMessage}
          </Card>
        ) : filteredHistory.length === 0 ? (
          <Card className="case-rise rounded-3xl border border-[#00D1C1]/20 bg-[#071923]/78 p-8 text-center text-[#B7D3D6]">
            No real scan cases returned from backend.
          </Card>
        ) : (
          <div className="grid gap-5">
            {filteredHistory.map((item, index) => {
              const scanId = item.scanId || ""
              const status = item.status || item.phase || "unknown"
              const key = item.scanId || `scan-${index}`
              const isBusy = activeScanId === item.scanId || activeScanId === key
              const expanded = expandedScanId === key
              const detail = item.scanId ? detailById[item.scanId] || item : item

              return (
                <Card
                  key={key}
                  className="case-rise rounded-[2rem] border border-[#00D1C1]/20 bg-[#071923]/78 p-6 shadow-xl transition hover:-translate-y-1 hover:border-cyan-300/40"
                >
                  <div className="grid gap-5 lg:grid-cols-[1fr_auto] lg:items-center">
                    <div>
                      <div className="flex flex-wrap items-center gap-3">
                        <h3 className="text-2xl font-black text-white">
                          Forensic Scan {shortScanId(scanId, index + 1)}
                        </h3>
                        <span className={`rounded-full border px-3 py-1 text-sm font-bold ${statusTone(status)}`}>
                          {status}
                        </span>
                        <span className="rounded-full border border-[#00D1C1]/20 bg-[#00D1C1]/10 px-3 py-1 text-xs font-bold text-[#E6FFFF]">
                          Press View Scan Evidence to load full cyber result
                        </span>
                      </div>

                      <div className="mt-5 grid gap-3 md:grid-cols-4">
                        <div className="rounded-2xl border border-cyan-400/10 bg-black/20 p-4">
                          <p className="text-xs text-[#B9FFFA]/70">Scan ID</p>
                          <p className="break-all font-bold text-white">{scanId || "-"}</p>
                        </div>
                        <div className="rounded-2xl border border-cyan-400/10 bg-black/20 p-4">
                          <p className="text-xs text-[#B9FFFA]/70">Started</p>
                          <p className="font-bold text-white">{formatDate(item.startedAt)}</p>
                        </div>
                        <div className="rounded-2xl border border-cyan-400/10 bg-black/20 p-4">
                          <p className="text-xs text-[#B9FFFA]/70">Completed</p>
                          <p className="font-bold text-white">{formatDate(item.completedAt)}</p>
                        </div>
                        <div className="rounded-2xl border border-cyan-400/10 bg-black/20 p-4">
                          <p className="text-xs text-[#B9FFFA]/70">Progress</p>
                          <p className="font-bold text-white">{item.progress || 0}%</p>
                        </div>
                      </div>
                    </div>

                    <div className="flex flex-col gap-3">
                      <Button
                        onClick={() => handleViewDetails(item)}
                        disabled={Boolean(activeScanId)}
                        className="rounded-2xl border border-[#00D1C1]/20 bg-[#00D1C1]/10 px-8 py-6 font-black text-[#E6FFFF] hover:bg-[#00D1C1]/20"
                      >
                        {isBusy ? "Loading..." : expanded ? "Hide Scan Evidence" : "View Scan Evidence"}
                      </Button>
                      <Button
                        onClick={() => handleViewReport(item)}
                        disabled={Boolean(activeScanId)}
                        className="rounded-2xl border border-[#00D1C1]/20 bg-[#00D1C1]/10 px-8 py-6 font-black text-[#E6FFFF] hover:bg-[#00D1C1]/20"
                      >
                        Scan Report
                      </Button>
                    </div>
                  </div>

                  {expanded && (
                    <DetailPanel
                      item={detail}
                      activeTab={detailTabById[key] || "overview"}
                      setActiveTab={(tab) => setDetailTabById((current) => ({ ...current, [key]: tab }))}
                    />
                  )}
                </Card>
              )
            })}
          </div>
        )}
      </main>
    </div>
  )
}
