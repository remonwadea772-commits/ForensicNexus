"use client"

import { useRef, useState } from "react"
import { Button } from "@/components/ui/button"
import { Card } from "@/components/ui/card"
import { buildEvidenceTimeline, calculateExecutiveScore } from "@/lib/forensic-insights"

interface ScanResults {
  processesAnalyzed?: number
  eventLogsScanned?: number
  usbDevices?: number
  filesExamined?: number
  suspiciousItems?: number
  scanDate?: string
  scanId?: string
  status?: string
  startedAt?: string
  completedAt?: string
  readOnlyMode?: boolean
  summary?: any
  analysis?: any
  analyzeResponse?: any
  investigationContext?: any
  reportJson?: any
  reportText?: any
  metadataOnly?: boolean
  isRealScan?: boolean
}

function asRecord(value: unknown): Record<string, any> {
  return value && typeof value === "object" && !Array.isArray(value) ? (value as Record<string, any>) : {}
}

function asArray(value: unknown): any[] {
  return Array.isArray(value) ? value : []
}

function readNumber(source: Record<string, any>, key: string) {
  const value = source[key]
  if (typeof value === "number" && Number.isFinite(value)) return value
  if (typeof value === "string") {
    const parsed = Number(value)
    if (Number.isFinite(parsed)) return parsed
  }
  return 0
}

function readText(value: unknown) {
  if (typeof value === "string") return sanitizeReportText(value)
  if (value == null || value === "") return ""
  return sanitizeReportText(JSON.stringify(value, null, 2))
}

function sanitizeReportText(value: unknown) {
  if (value == null) return ""
  return String(value)
    .normalize("NFKC")
    .replace(/\uFFFE/g, "-")
    .replace(/\uFFFF/g, "-")
    .replace(/\uFFFD/g, "-")
    .replace(/￾/g, "-")
    .replace(/￿/g, "-")
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F\u00AD\u034F\u061C\u115F\u1160\u17B4\u17B5\u180E\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/g, "")
    .replace(/[ \t\f\v]+/g, " ")
    .replace(/\n{3,}/g, "\n\n")
    .trim()
}

function sanitizeReportDom(root: HTMLElement) {
  const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT)
  const textNodes: Text[] = []

  while (walker.nextNode()) {
    textNodes.push(walker.currentNode as Text)
  }

  textNodes.forEach((node) => {
    node.nodeValue = sanitizeReportText(node.nodeValue)
  })
}

function readBucket(source: Record<string, any>, keys: string[]) {
  for (const key of keys) {
    const value = source[key]
    if (Array.isArray(value)) return value
    if (typeof value === "string" && value.trim()) return [value]
  }
  return []
}

function normalizeIocs(value: unknown) {
  const source = asRecord(value)
  const items = asArray(value)
  const buckets = {
    processes: readBucket(source, ["processes", "processNames", "processIocs", "processIndicators"]),
    fileHashes: readBucket(source, ["fileHashes", "hashes", "sha256", "sha256Hashes", "fileHashIocs"]),
    ips: readBucket(source, ["ips", "ipAddresses", "remoteIps", "externalIps", "networkIndicators"]),
    paths: readBucket(source, ["paths", "filePaths", "registryPaths", "pathIndicators"]),
    commands: readBucket(source, ["commands", "commandLines", "cmdlines", "commandIndicators"]),
  }

  for (const item of items) {
    const record = asRecord(item)
    const type = String(record.type ?? record.category ?? record.kind ?? "").toLowerCase()
    const indicator = record.value ?? record.indicator ?? record.ioc ?? record.text
    if (!indicator) continue
    if (type.includes("process")) buckets.processes.push(indicator)
    else if (type.includes("hash") || type.includes("sha")) buckets.fileHashes.push(indicator)
    else if (type.includes("ip") || type.includes("network")) buckets.ips.push(indicator)
    else if (type.includes("path") || type.includes("file")) buckets.paths.push(indicator)
    else if (type.includes("command") || type.includes("cmd")) buckets.commands.push(indicator)
  }

  return buckets
}

function formatIocValue(value: unknown) {
  if (value == null || value === "") return ""
  if (typeof value === "string" || typeof value === "number" || typeof value === "boolean") return sanitizeReportText(value)
  const record = asRecord(value)
  return sanitizeReportText(record.value ?? record.indicator ?? record.ioc ?? record.name ?? record.path ?? JSON.stringify(value))
}

function getIocField(item: Record<string, any>, keys: string[]) {
  for (const key of keys) {
    const value = item[key]
    if (value != null && value !== "") return value
  }
  return ""
}

function getIpEndpoint(item: Record<string, any>) {
  const address = getIocField(item, ["remoteIp", "remoteIP", "ip", "address", "remoteAddress", "value", "indicator"])
  const port = getIocField(item, ["remotePort", "port", "destinationPort"])
  if (!address) return "Unknown remote endpoint"
  const addressText = sanitizeReportText(address)
  if (port && !addressText.includes(":")) return `${addressText}:${port}`
  return addressText
}

function toTitleCase(value: unknown) {
  const text = sanitizeReportText(formatValue(value))
  return text.replace(/\w\S*/g, (word) => word.charAt(0).toUpperCase() + word.slice(1).toLowerCase())
}

function toTitleCaseLabel(value: unknown) {
  const text = sanitizeReportText(value).trim()
  if (!text) return ""
  return text
    .replace(/[_-]+/g, " ")
    .replace(/\w\S*/g, (word) => word.charAt(0).toUpperCase() + word.slice(1).toLowerCase())
}

function getProcessClassification(proc: Record<string, any>) {
  return (
    toTitleCaseLabel(proc.classification ?? proc.category ?? proc.validationLabel) ||
    (proc.isKnownApp ? "Known App" : "") ||
    (proc.whitelistReason ? "Known App" : "") ||
    (proc.isKnownDeveloperTool || proc.developerActivity ? "Developer Activity" : "") ||
    (proc.requiresValidation || proc.needsAnalystValidation ? "Requires Analyst Validation" : "") ||
    (proc.validationNote ? "Requires Analyst Validation" : "Observed")
  )
}

function getClassificationBadgeClass(label: string) {
  const normalized = label.toLowerCase()
  const base =
    "inline-flex items-center justify-center whitespace-nowrap flex-shrink-0 min-w-max rounded-full border px-2.5 py-1 text-[11px] font-semibold leading-none"

  if (normalized.includes("developer")) {
    return `${base} border-cyan-400/35 bg-cyan-400/10 text-cyan-200`
  }
  if (normalized.includes("admin")) {
    return `${base} border-violet-400/35 bg-violet-400/10 text-violet-200`
  }
  if (normalized.includes("software") || normalized.includes("update")) {
    return `${base} border-teal-400/35 bg-teal-400/10 text-teal-200`
  }
  if (normalized.includes("known")) {
    return `${base} border-sky-400/35 bg-sky-400/10 text-sky-200`
  }
  if (normalized.includes("validation") || normalized.includes("requires")) {
    return `${base} border-amber-300/40 bg-amber-300/10 text-amber-200`
  }
  if (normalized.includes("suspicious")) {
    return `${base} border-orange-400/45 bg-orange-400/12 text-orange-200`
  }
  return `${base} border-[#00D1C1]/30 bg-[#00D1C1]/10 text-[#9FFCF3]`
}

function uniqueLabels(labels: string[]) {
  const seen = new Set<string>()
  return labels
    .map(toTitleCaseLabel)
    .filter((label) => {
      const key = label.toLowerCase()
      if (!label || seen.has(key)) return false
      seen.add(key)
      return true
    })
}

function getClassificationBadges(item: Record<string, any>) {
  const classification = toTitleCaseLabel(item.classification ?? item.category ?? item.validationLabel)
  return uniqueLabels([
    classification,
    item.isKnownApp ? "Known App" : "",
    item.whitelistReason ? "Known App" : "",
    item.isKnownDeveloperTool || item.developerActivity ? "Developer Activity" : "",
    item.isAdminTool || item.adminTool ? "Admin Tool" : "",
    item.isSoftwareUpdate || item.softwareUpdate ? "Software Update" : "",
    item.requiresValidation ||
    item.needsAnalystValidation ||
    item.validationNote ||
    ((item.isKnownApp || item.whitelistReason) &&
      ["high", "critical"].includes(String(item.risk ?? item.severity ?? "").toLowerCase()))
      ? "Requires Validation"
      : "",
    item.isSuspicious || String(item.risk ?? item.severity ?? "").toLowerCase().includes("high") ? "Suspicious" : "",
  ])
}

function hasClassificationContext(item: Record<string, any>) {
  return Boolean(
    item.classification ||
      item.validationNote ||
      item.isKnownApp ||
      item.whitelistReason ||
      item.isKnownDeveloperTool ||
      item.developerActivity ||
      item.isAdminTool ||
      item.adminTool ||
      item.isSoftwareUpdate ||
      item.softwareUpdate ||
      item.requiresValidation ||
      item.needsAnalystValidation,
  )
}

function getWhitelistValidationNote(item: Record<string, any>, risk: string) {
  if (item.validationNote) return formatValue(item.validationNote)
  if ((item.isKnownApp || item.whitelistReason) && ["high", "critical"].includes(risk.toLowerCase())) {
    return "Known application retained because risk indicators require analyst validation; whitelist context did not suppress this finding."
  }
  return ""
}

function ClassificationBadges({ item }: { item: Record<string, any> }) {
  const labels = getClassificationBadges(item)
  if (!labels.length) return null

  return (
    <div className="flex flex-wrap gap-2">
      {labels.map((label) => (
        <span key={label} className={getClassificationBadgeClass(label)}>
          {sanitizeReportText(label)}
        </span>
      ))}
    </div>
  )
}

function dedupeIocItems(items: unknown[]) {
  const seen = new Set<string>()
  return items.filter((item) => {
    const key = formatIocValue(item).trim().toLowerCase()
    if (!key || seen.has(key)) return false
    seen.add(key)
    return true
  })
}

function formatValue(value: unknown) {
  if (value == null || value === "") return "Not available"
  if (typeof value === "boolean") return value ? "true" : "false"
  if (typeof value === "number") return value.toLocaleString()
  if (typeof value === "string") return sanitizeReportText(value)
  return sanitizeReportText(JSON.stringify(value))
}

function formatSuspiciousFileCount(value: number) {
  if (value >= 500) return "500+"
  return value.toLocaleString()
}

function riskBadgeClass(value: string) {
  switch (value.toLowerCase()) {
    case "critical":
      return "risk-critical"
    case "high":
      return "risk-high"
    case "medium":
      return "risk-medium"
    default:
      return "risk-low"
  }
}

function EmptyState({ message }: { message: string }) {
  return <p className="text-sm text-muted-foreground report-empty">{message}</p>
}

function Field({
  label,
  value,
  missingLabel = "Not available",
}: {
  label: string
  value: unknown
  missingLabel?: string
}) {
  const isMissing = value == null || value === ""

  return (
    <div className="space-y-1 min-w-0">
      <p className="text-xs text-muted-foreground">{label}</p>
      <p
        className={`text-sm break-words break-all [overflow-wrap:anywhere] font-mono whitespace-normal leading-6 ${
          isMissing ? "text-muted-foreground italic" : "text-foreground/90"
        }`}
      >
        {isMissing ? sanitizeReportText(missingLabel) : formatValue(value)}
      </p>
    </div>
  )
}

function inferReportedStartTime(...values: unknown[]) {
  const text = values
    .flatMap((value) => (Array.isArray(value) ? value : [value]))
    .filter(Boolean)
    .map(String)
    .join(" ")
    .toLowerCase()

  if (/\blast night\b/.test(text)) return "Last night"
  if (/\bthis morning\b/.test(text)) return "This morning"
  if (/\byesterday\b/.test(text)) return "Yesterday"
  if (/\btoday\b/.test(text)) return "Today"
  return ""
}

function AnalysisText({ text, compact = false }: { text: string; compact?: boolean }) {
  const headingPattern = /^(assessment|key evidence|risk level|safe next steps|recommendations|summary)\b/i
  const bulletPattern = /^(\s*[-*•]\s+|\s*\d+[.)]\s+)/

  return (
    <div className={`${compact ? "space-y-1" : "space-y-2"} report-analysis text-[#D8FFFF]/90 leading-7`}>
      {text.split(/\r?\n/).map((line, index) => {
        if (!line.trim()) return <div key={index} className={compact ? "h-1" : "h-2"} />
        const isHeading = headingPattern.test(line.trim())
        const isBullet = bulletPattern.test(line)

        if (isHeading) {
          return (
            <p key={index} className="report-analysis-heading mt-4 font-semibold text-[#E6FFFF] whitespace-pre-line">
              {line}
            </p>
          )
        }

        if (isBullet) {
          return (
            <div key={index} className="report-analysis-bullet flex gap-2 break-words">
              <span className="mt-[0.65rem] h-1.5 w-1.5 shrink-0 rounded-full bg-[#00D1C1]" />
              <p className="whitespace-pre-line break-words">{line.replace(bulletPattern, "")}</p>
            </div>
          )
        }

        return (
          <p
            key={index}
            className="whitespace-pre-line break-words"
          >
            {line}
          </p>
        )
      })}
    </div>
  )
}

function normalizeAnalysisBlocks(text: string) {
  const headingPattern = /^(assessment|key evidence|risk level|safe next steps|recommendations|summary):?$/i
  const listSectionPattern = /^(key evidence|safe next steps)$/i
  const bulletPattern = /^(\s*[-*]\s+|\s*\d+[.)]\s+)/
  const blocks: Array<{ type: "heading" | "bullet" | "text" | "blank"; text?: string }> = []
  let currentSection = ""

  const normalized = text
    .replace(/\r\n/g, "\n")
    .replace(
      /\b(Assessment|Key Evidence|Risk Level|Safe Next Steps|Recommendations|Summary)\s*:\s*/gi,
      "\n$1:\n",
    )
    .replace(/\n{3,}/g, "\n\n")
    .trim()

  normalized.split("\n").forEach((rawLine) => {
    const line = rawLine.trim()

    if (!line) {
      blocks.push({ type: "blank" })
      return
    }

    const headingMatch = line.match(headingPattern)
    if (headingMatch) {
      currentSection = headingMatch[1]
      blocks.push({ type: "heading", text: `${headingMatch[1]}:` })
      return
    }

    const bulletish = bulletPattern.test(line)
    const shouldSplitAsList = listSectionPattern.test(currentSection) && (bulletish || /\s+-\s+/.test(line))
    if (shouldSplitAsList) {
      const withoutMarker = line.replace(bulletPattern, "")
      const items = withoutMarker
        .split(/\s+-\s+/)
        .map((item) => item.trim())
        .filter(Boolean)

      items.forEach((item) => blocks.push({ type: "bullet", text: item }))
      return
    }

    blocks.push({ type: "text", text: line })
  })

  return blocks
}

function FormattedAnalysisText({ text, compact = false }: { text: string; compact?: boolean }) {
  const blocks = normalizeAnalysisBlocks(text)

  return (
    <div className={`${compact ? "space-y-1" : "space-y-2"} report-analysis text-[#D8FFFF]/90 leading-7`}>
      {blocks.map((block, index) => {
        if (block.type === "blank") return <div key={index} className={compact ? "h-1" : "h-2"} />

        if (block.type === "heading") {
          return (
            <p key={index} className="report-analysis-heading mt-4 font-semibold text-[#E6FFFF] whitespace-pre-line">
              {block.text}
            </p>
          )
        }

        if (block.type === "bullet") {
          return (
            <div key={index} className="report-analysis-bullet flex gap-2 break-words">
              <span className="mt-[0.65rem] h-1.5 w-1.5 shrink-0 rounded-full bg-[#00D1C1]" />
              <p className="whitespace-pre-line break-words">{block.text}</p>
            </div>
          )
        }

        return (
          <p key={index} className="whitespace-pre-line break-words">
            {block.text}
          </p>
        )
      })}
    </div>
  )
}

function ReportIocValueList({ label, items }: { label: string; items: unknown[] }) {
  const isIpList = label === "IPs"

  if (!items.length) return <EmptyState message="No indicators returned." />

  return (
    <ul className="space-y-2">
      {items.map((item, index) => {
        if (!isIpList || item == null || typeof item !== "object" || Array.isArray(item)) {
          if (item && typeof item === "object" && !Array.isArray(item)) {
            const record = asRecord(item)
            return (
              <li key={index} className="rounded-md border border-border p-3 text-xs safe-wrap">
                <p className="font-mono text-sm font-semibold text-foreground safe-wrap">{formatIocValue(item)}</p>
                {hasClassificationContext(record) && (
                  <div className="mt-3">
                    <ClassificationBadges item={record} />
                  </div>
                )}
                {record.whitelistReason && (
                  <p className="mt-2 text-foreground/80 safe-wrap">Whitelist: {formatValue(record.whitelistReason)}</p>
                )}
                {record.validationNote && (
                  <p className="mt-2 text-amber-200 safe-wrap">Validation: {formatValue(record.validationNote)}</p>
                )}
              </li>
            )
          }
          return (
            <li key={index} className="text-xs font-mono text-foreground/80 safe-wrap">
              {formatIocValue(item)}
            </li>
          )
        }

        const record = asRecord(item)
        return (
          <li key={index} className="rounded-md border border-border p-3 text-xs safe-wrap">
            <p className="font-mono text-sm font-semibold text-foreground safe-wrap">{getIpEndpoint(record)}</p>
            <div className="mt-2 grid grid-cols-1 sm:grid-cols-2 gap-1 text-foreground/80">
              <p>Process: <span className="font-mono">{formatValue(getIocField(record, ["processName", "process", "name"]))}</span></p>
              <p>PID: <span className="font-mono">{formatValue(getIocField(record, ["pid", "processId"]))}</span></p>
              <p>Status: <span className="font-mono">{formatValue(getIocField(record, ["status", "state"]))}</span></p>
              <p>Confidence: <span className="font-mono">{toTitleCase(getIocField(record, ["confidence"]))}</span></p>
            </div>
            {hasClassificationContext(record) && (
              <div className="mt-3">
                <ClassificationBadges item={record} />
              </div>
            )}
            {record.whitelistReason && (
              <p className="mt-2 text-foreground/80 safe-wrap">Whitelist: {formatValue(record.whitelistReason)}</p>
            )}
            <p className="mt-2 text-foreground/80 safe-wrap">
              Note: {formatValue(getIocField(record, ["note", "reason", "description"]) || "Observed external connection; not automatically malicious.")}
            </p>
          </li>
        )
      })}
    </ul>
  )
}

export default function ReportPage({
  scanResults,
  onNavigate,
}: {
  scanResults: ScanResults | null
  onNavigate: (page: string) => void
}) {
  const reportContentRef = useRef<HTMLDivElement>(null)
  const [isGeneratingPdf, setIsGeneratingPdf] = useState(false)

  const formatDate = (dateString?: string) => {
    if (!dateString) return new Date().toLocaleDateString()
    return new Date(dateString).toLocaleDateString()
  }

  const isRealScan = scanResults?.isRealScan === true
  const reportJson = asRecord(scanResults?.reportJson)
  const reportText = readText(scanResults?.reportText)
  const summaryResponse = asRecord(scanResults?.summary)
  const metrics = asRecord(summaryResponse.summary)
  const fallbackSummary = Object.keys(metrics).length ? metrics : summaryResponse
  const incidentRiskCounts = asRecord(fallbackSummary.incidentRiskCounts)
  const topSuspiciousProcesses = asArray(summaryResponse.topSuspiciousProcesses ?? fallbackSummary.topSuspiciousProcesses)
  const topExternalConnections = asArray(summaryResponse.topExternalConnections ?? fallbackSummary.topExternalConnections)
  const topSuspiciousFiles = asArray(summaryResponse.topSuspiciousFiles ?? fallbackSummary.topSuspiciousFiles)
  const topIncidents = asArray(summaryResponse.topIncidents ?? fallbackSummary.topIncidents)
  const extractedIocs = normalizeIocs(summaryResponse.extractedIocs ?? fallbackSummary.extractedIocs)
  const mitreMappings = asArray(summaryResponse.mitreMappings ?? fallbackSummary.mitreMappings)
  const hasIocs = Object.values(extractedIocs).some((items) => items.length > 0)
  const investigationContext = asRecord(scanResults?.investigationContext)
  const detectedFlags = asRecord(investigationContext.detectedFlags)
  const contextIssue =
    investigationContext.originalIssue || investigationContext.description || asArray(investigationContext.userMessages)[0]
  const contextApps = asArray(investigationContext.suspiciousApps).length
    ? asArray(investigationContext.suspiciousApps)
    : asArray(investigationContext.suspectedApps)
  const contextNetworkConcerns = asArray(investigationContext.networkConcerns)
  const reportedStartTime =
    investigationContext.startDate ||
    inferReportedStartTime(contextIssue, investigationContext.latestUserAnswers, investigationContext.allUserMessages)
  const contextSystemSlow = investigationContext.systemSlow ?? investigationContext.isSlow ?? detectedFlags.systemSlow
  const contextTriageSummary =
    investigationContext.assistantTriageSummary ||
    asArray(investigationContext.assistantTriageMessages).at(-1) ||
    asArray(investigationContext.allAssistantMessages).at(-1)
  const hasTriageContext =
    Boolean(contextIssue) ||
    Boolean(reportedStartTime) ||
    contextApps.length > 0 ||
    contextNetworkConcerns.length > 0 ||
    contextSystemSlow !== undefined ||
    Boolean(contextTriageSummary)
  const analysisText =
    reportText ||
    readText(scanResults?.analysis) ||
    readText(reportJson.analysis ?? reportJson.reportText ?? reportJson.executiveSummary)
  const hasSummaryData =
    Object.keys(fallbackSummary).some((key) => fallbackSummary[key] != null && fallbackSummary[key] !== "") ||
    topSuspiciousProcesses.length > 0 ||
    topExternalConnections.length > 0 ||
    topSuspiciousFiles.length > 0 ||
    topIncidents.length > 0 ||
    hasIocs ||
    mitreMappings.length > 0
  const metadataOnlyReport = isRealScan && (scanResults?.metadataOnly === true || (!hasSummaryData && !analysisText))

  const metricCards = [
    { label: "Processes", value: readNumber(fallbackSummary, "processCount") },
    { label: "Network Connections", value: readNumber(fallbackSummary, "networkConnectionCount") },
    { label: "External Connections", value: readNumber(fallbackSummary, "externalConnectionCount") },
    { label: "Suspicious Files", value: readNumber(fallbackSummary, "suspiciousFileCount"), capped: true },
    { label: "Incidents", value: readNumber(fallbackSummary, "incidentCount") },
    { label: "Critical Risk", value: readNumber(incidentRiskCounts, "critical") },
    { label: "High Risk", value: readNumber(incidentRiskCounts, "high") },
    { label: "Medium Risk", value: readNumber(incidentRiskCounts, "medium") },
    { label: "Low Risk", value: readNumber(incidentRiskCounts, "low") },
  ]
  const scanDateDisplay = scanResults?.scanDate ? formatDate(scanResults.scanDate) : undefined
  const reportScanResults = { ...scanResults, isReportView: true }
  const executiveScore = calculateExecutiveScore(reportScanResults)
  const evidenceTimeline = buildEvidenceTimeline(reportScanResults)
  const timelineStartedAt = evidenceTimeline.find((event) => event.title === "Scan Started")?.time
  const timelineCompletedAt = evidenceTimeline.find((event) => event.title === "Scan Completed")?.time
  const coverStartedAt = scanResults?.startedAt || (timelineStartedAt && timelineStartedAt !== "Not captured" ? timelineStartedAt : undefined)
  const coverCompletedAt =
    scanResults?.completedAt || (timelineCompletedAt && timelineCompletedAt !== "Not captured" ? timelineCompletedAt : undefined)
  const pdfScanId = scanResults?.scanId ? String(scanResults.scanId).replace(/[^a-zA-Z0-9_-]/g, "-") : "unknown"

  const handleDownloadCleanPdf = async () => {
    if (!reportContentRef.current || isGeneratingPdf) return

    setIsGeneratingPdf(true)
    let host: HTMLDivElement | null = null

    try {
      const html2pdfModule = await import("html2pdf.js")
      const html2pdf = html2pdfModule.default || html2pdfModule
      const clonedReport = reportContentRef.current.cloneNode(true) as HTMLElement

      clonedReport.querySelectorAll(".no-print").forEach((element) => element.remove())
      clonedReport.classList.add("clean-pdf-export")
      sanitizeReportDom(clonedReport)

      host = document.createElement("div")
      host.style.position = "fixed"
      host.style.left = "-10000px"
      host.style.top = "0"
      host.style.width = "1000px"
      host.style.background = "#031a1a"
      host.style.color = "#e6ffff"
      host.appendChild(clonedReport)
      document.body.appendChild(host)

      const pdfOptions: any = {
          margin: [0.35, 0.35, 0.35, 0.35],
          filename: `forensic-report-${pdfScanId}.pdf`,
          image: { type: "jpeg", quality: 0.98 },
          html2canvas: {
            scale: 2,
            useCORS: true,
            backgroundColor: "#031a1a",
            windowWidth: 1000,
          },
          jsPDF: { unit: "in", format: "a4", orientation: "portrait" },
          pagebreak: { mode: ["css", "legacy"], avoid: [".report-section:not(.report-long-section)"] },
        }

      await html2pdf()
        .set(pdfOptions)
        .from(clonedReport)
        .save()
    } catch (error) {
      console.warn("Failed to generate clean PDF.", error)
      window.print()
    } finally {
      if (host) host.remove()
      setIsGeneratingPdf(false)
    }
  }

  if (isRealScan) {
    return (
      <div className="min-h-screen bg-background no-horizontal-overflow report-print-root">
        <header className="no-print border-b border-border bg-[#062727]/85 backdrop-blur-md sticky top-0 z-20">
          <div className="max-w-5xl mx-auto px-4 py-4 flex items-center justify-between">
            <div>
              <h1 className="text-2xl font-bold text-foreground">Forensic Report</h1>
              <p className="text-sm text-[#9BBFC0]">Read-only scan findings and AI analysis</p>
            </div>
            <Button
              variant="outline"
              size="sm"
              onClick={() => onNavigate("case-management")}
              className="border-border/50 hover:bg-primary/10"
            >
              Back to Cases
            </Button>
          </div>
        </header>

        <main className="report-print-content w-full max-w-5xl mx-auto p-6 space-y-7 overflow-x-hidden min-w-0">
          <div className="no-print rounded-md border border-[#00D1C1]/20 bg-[#062727] p-4 text-sm text-[#9BBFC0]">
            For browser print, disable Headers and footers and enable Background graphics.
          </div>

          <div ref={reportContentRef} className="report-pdf-content space-y-7">
          <Card className="report-section report-cover cyber-card-elevated p-8">
            <div className="space-y-5">
              <div className="flex items-start justify-between gap-4">
                <div className="min-w-0">
                  <p className="text-sm uppercase tracking-[0.18em] text-[#9BBFC0]">ForensicNexus</p>
                  <h2 className="text-3xl font-bold text-foreground safe-wrap">Read-Only Digital Forensic Scan Report</h2>
                  <p className="mt-2 text-sm text-[#9BBFC0]">
                    Evidence review package generated from backend scan data and AI analysis.
                  </p>
                </div>
                <span className="px-3 py-1 bg-accent/20 text-accent rounded-full text-sm font-semibold border border-accent/50">
                  {sanitizeReportText("READ-ONLY")}
                </span>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <Field label="Scan ID" value={scanResults?.scanId} />
                <Field label="Scan Date" value={scanDateDisplay} missingLabel="Not captured" />
                <Field label="Status" value={scanResults?.status || "Not available"} />
                <Field label="Started" value={coverStartedAt} missingLabel="Not captured" />
                <Field label="Completed" value={coverCompletedAt} missingLabel="Not captured" />
                <Field label="Read-only mode" value={scanResults?.readOnlyMode ?? true} />
                <Field label="Source" value="DFIR Agent + Ollama" />
              </div>
            </div>
          </Card>

          <Card className="report-section cyber-card p-6">
            <h3 className="text-xl font-semibold text-foreground mb-4">Executive Score</h3>
            <div className="grid grid-cols-1 md:grid-cols-3 gap-4 mb-5">
              <div className="cyber-panel p-4">
                <p className="text-xs text-muted-foreground mb-1">Score</p>
                <p className="text-3xl font-bold text-accent">{executiveScore.score}/100</p>
              </div>
              <div className="cyber-panel p-4">
                <p className="text-xs text-muted-foreground mb-2">Overall Severity</p>
                <span className={`cyber-badge ${riskBadgeClass(executiveScore.severity)}`}>
                  {executiveScore.severity}
                </span>
              </div>
              <div className="cyber-panel p-4">
                <p className="text-xs text-muted-foreground mb-2">Confidence</p>
                <span className="cyber-badge">{executiveScore.confidence}</span>
              </div>
            </div>
            <div className="space-y-4">
              <div>
                <h4 className="font-semibold text-foreground mb-2">Why this score?</h4>
                {executiveScore.reasons.length ? (
                  <ul className="space-y-2 text-sm text-foreground/80">
                    {executiveScore.reasons.map((reason) => (
                      <li key={reason} className="safe-wrap">- {reason}</li>
                    ))}
                  </ul>
                ) : (
                  <EmptyState message="No high-risk scoring reasons were identified from the available evidence." />
                )}
              </div>
              <div>
                <h4 className="font-semibold text-foreground mb-2">Caution notes</h4>
                <ul className="space-y-2 text-sm text-foreground/80">
                  {executiveScore.cautionNotes.map((note) => (
                    <li key={note} className="safe-wrap">- {note}</li>
                  ))}
                </ul>
              </div>
            </div>
          </Card>

          {metadataOnlyReport && (
            <Card className="report-section cyber-card p-6">
              <h3 className="text-xl font-semibold text-foreground mb-2">Saved Report Data</h3>
              <p className="text-sm text-[#9BBFC0]">
                Only scan metadata is available for this saved scan. Summary data was not persisted.
              </p>
            </Card>
          )}

          <Card className="report-section cyber-card p-6">
            <h3 className="text-xl font-semibold text-foreground mb-4">Executive Summary</h3>
            {analysisText ? (
              <FormattedAnalysisText text={analysisText} />
            ) : (
              <p className="text-muted-foreground">No AI analysis available.</p>
            )}
          </Card>

          <Card className="report-section cyber-card p-6">
            <h3 className="text-xl font-semibold text-foreground mb-4">Investigation Context</h3>
            {hasTriageContext ? (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <Field label="Issue" value={contextIssue || "Not provided"} />
                <Field label="Suspected Apps" value={contextApps.join(", ") || "Not provided"} />
                <Field label="Start Date / Reported Start Time" value={reportedStartTime || "Not provided"} />
                <Field label="Network Concerns" value={contextNetworkConcerns.join(", ") || "Not provided"} />
                <Field label="System Slow" value={contextSystemSlow === undefined ? "Not provided" : contextSystemSlow} />
                <Field label="High Network" value={investigationContext.highNetwork} />
                <div className="md:col-span-2">
                  <Field label="User Triage Summary" value={contextTriageSummary || "Not provided"} />
                </div>
              </div>
            ) : (
              <EmptyState message="No triage context was attached to this scan." />
            )}
          </Card>

          <Card className="report-section report-long-section cyber-card p-6">
            <h3 className="text-xl font-semibold text-foreground mb-4">Evidence Timeline</h3>
            {evidenceTimeline.length ? (
              <div className="space-y-4">
                {evidenceTimeline.map((event, index) => (
                  <div key={`${event.title}-${index}`} className="border-l-2 border-[#00D1C1]/50 pl-4 safe-wrap">
                    <div className="flex flex-wrap items-center gap-2 mb-1">
                      <h4 className="font-semibold text-foreground">{sanitizeReportText(event.title)}</h4>
                      <span className="cyber-badge">{sanitizeReportText(event.category.replace("_", " "))}</span>
                      {event.severity && (
                        <span className={`cyber-badge ${riskBadgeClass(event.severity)}`}>{sanitizeReportText(event.severity)}</span>
                      )}
                    </div>
                    <p className="text-xs text-muted-foreground mb-2">{sanitizeReportText(event.time || "Not captured")}</p>
                    <p className="text-sm text-foreground/80">{sanitizeReportText(event.description)}</p>
                    {event.relatedEvidence && (
                      <p className="mt-2 text-xs font-mono text-foreground/70 safe-wrap">Evidence: {sanitizeReportText(event.relatedEvidence)}</p>
                    )}
                    {event.mitreTechnique && (
                      <p className="mt-1 text-xs text-foreground/70">MITRE: {sanitizeReportText(event.mitreTechnique)}</p>
                    )}
                  </div>
                ))}
              </div>
            ) : (
              <EmptyState message="Timeline could not be built because no scan events were captured." />
            )}
          </Card>

          {!metadataOnlyReport && (
            <>
          <Card className="report-section cyber-card p-6">
            <h3 className="text-xl font-semibold text-foreground mb-4">Scan Metrics</h3>
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
              {metricCards.map((metric) => (
                <div key={metric.label} className="cyber-panel p-4">
                  <p className="text-xs text-muted-foreground mb-1">{metric.label}</p>
                  <p className="text-2xl font-bold text-accent">
                    {metric.capped ? formatSuspiciousFileCount(metric.value) : metric.value.toLocaleString()}
                  </p>
                  {metric.capped && metric.value >= 500 && (
                    <p className="text-xs text-[#6F8F90] mt-1">Displayed findings may be capped for performance.</p>
                  )}
                </div>
              ))}
            </div>
          </Card>

          <Card className="report-section report-long-section cyber-card p-6">
            <h3 className="text-xl font-semibold text-foreground mb-2">Top Suspicious Processes</h3>
            <p className="text-sm text-muted-foreground mb-4">
              Risk scores are heuristic and require analyst validation. Known developer or user applications may appear if they match suspicious patterns such as Temp paths, external connections, or encoded commands.
            </p>
            <div className="space-y-3">
              {topSuspiciousProcesses.length ? (
                topSuspiciousProcesses.map((item, index) => {
                  const proc = asRecord(item)
                  const risk = toTitleCase(proc.risk ?? proc.severity ?? "low")
                  const validationNote = getWhitelistValidationNote(proc, risk)
                  return (
                    <div key={index} className="p-4 cyber-panel min-w-0 overflow-hidden">
                      <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                        <Field label="PID" value={proc.pid} />
                        <Field label="Name" value={proc.name ?? proc.processName} />
                        <Field label="Risk" value={risk} />
                        <Field label="Score" value={proc.score} />
                        <Field label="Encoded Command" value={proc.hasEncodedCommand} />
                        <Field label="External Connection" value={proc.hasExternalConnection} />
                      </div>
                      <div className="mt-3">
                        <Field label="Command Preview" value={proc.cmdlinePreview ?? proc.commandLine} />
                      </div>
                      <div className="mt-3 grid grid-cols-1 md:grid-cols-2 gap-3">
                        <Field label="Classification" value={getProcessClassification(proc)} />
                        {proc.whitelistReason && <Field label="Whitelist Reason" value={proc.whitelistReason} />}
                        {validationNote && <Field label="Validation Note" value={validationNote} />}
                      </div>
                      {hasClassificationContext(proc) && (
                        <div className="mt-3">
                          <ClassificationBadges item={{ ...proc, classification: getProcessClassification(proc) }} />
                        </div>
                      )}
                    </div>
                  )
                })
              ) : (
                <EmptyState message="No suspicious processes were returned for this scan." />
              )}
            </div>
          </Card>

          <Card className="report-section report-long-section cyber-card p-6">
            <div className="mb-4">
              <h3 className="text-xl font-semibold text-foreground">Observed External Connections</h3>
              <p className="text-sm text-[#9BBFC0] mt-1">
                External connections are evidence for review and are not automatically malicious.
              </p>
            </div>
            <div className="space-y-3">
              {topExternalConnections.length ? (
                topExternalConnections.map((item, index) => {
                  const connection = asRecord(item)
                  return (
                    <div key={index} className="p-4 cyber-panel min-w-0 overflow-hidden">
                      <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                        <Field label="PID" value={connection.pid} />
                        <Field label="Status" value={connection.status} />
                        <Field label="Local Address" value={connection.localAddress} />
                        <Field label="Remote Address" value={connection.remoteAddress} />
                        <Field label="Remote IP" value={connection.remoteIp} />
                      </div>
                    </div>
                  )
                })
              ) : (
                <EmptyState message="No external connections were returned for this scan." />
              )}
            </div>
          </Card>

          <Card className="report-section report-long-section cyber-card p-6">
            <div className="mb-4">
              <h3 className="text-xl font-semibold text-foreground">Top Suspicious Files Found</h3>
              <p className="text-sm text-[#9BBFC0] mt-1">Showing highest-risk findings only.</p>
              {readNumber(fallbackSummary, "suspiciousFileCount") >= 500 && (
                <p className="text-xs text-[#6F8F90] mt-1">Displayed findings may be capped for performance.</p>
              )}
            </div>
            <div className="space-y-3">
              {topSuspiciousFiles.length ? (
                topSuspiciousFiles.map((item, index) => {
                  const file = asRecord(item)
                  const risk = toTitleCase(file.risk ?? file.riskLevel ?? file.severity ?? "low")
                  const validationNote = getWhitelistValidationNote(file, risk)
                  return (
                    <div key={index} className="p-4 cyber-panel min-w-0 overflow-hidden">
                      <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                        <Field label="Path" value={file.path} />
                        <Field label="Extension" value={file.extension} />
                        <Field label="Size Bytes" value={file.sizeBytes} />
                        <Field label="Risk" value={risk} />
                        <Field label="Score" value={file.score} />
                        <Field label="SHA-256" value={file.sha256} />
                        {file.classification && <Field label="Classification" value={file.classification} />}
                        {file.whitelistReason && <Field label="Whitelist Reason" value={file.whitelistReason} />}
                        {validationNote && <Field label="Validation Note" value={validationNote} />}
                      </div>
                      {hasClassificationContext(file) && (
                        <div className="mt-3">
                          <ClassificationBadges item={file} />
                        </div>
                      )}
                    </div>
                  )
                })
              ) : (
                <EmptyState message="No suspicious files were returned for this scan." />
              )}
            </div>
          </Card>

          <Card className="report-section report-long-section cyber-card p-6">
            <h3 className="text-xl font-semibold text-foreground mb-4">Top Incidents</h3>
            <div className="space-y-3">
              {topIncidents.length ? (
                topIncidents.map((item, index) => {
                  const incident = asRecord(item)
                  const risk = toTitleCase(incident.risk ?? incident.severity ?? "low")
                  const validationNote = getWhitelistValidationNote(incident, risk)
                  return (
                    <div key={index} className="p-4 cyber-panel min-w-0 overflow-hidden">
                      <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                        <Field label="Type" value={incident.type} />
                        <Field label="Title" value={incident.title} />
                        <Field label="Risk" value={risk} />
                        <Field label="Score" value={incident.score} />
                        <Field label="Reason" value={incident.reason} />
                        <Field label="Related Path" value={incident.relatedPath} />
                        {incident.classification && <Field label="Classification" value={incident.classification} />}
                        {incident.whitelistReason && <Field label="Whitelist Reason" value={incident.whitelistReason} />}
                        {validationNote && <Field label="Validation Note" value={validationNote} />}
                      </div>
                      {hasClassificationContext(incident) && (
                        <div className="mt-3">
                          <ClassificationBadges item={incident} />
                        </div>
                      )}
                    </div>
                  )
                })
              ) : (
                <EmptyState message="No incidents were returned for this scan." />
              )}
            </div>
          </Card>

          <Card className="report-section report-long-section cyber-card p-6">
            <h3 className="text-xl font-semibold text-foreground mb-4">Indicators of Compromise</h3>
            {hasIocs ? (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                {[
                  ["Processes", extractedIocs.processes],
                  ["File Hashes", extractedIocs.fileHashes],
                  ["IPs", extractedIocs.ips],
                  ["Paths", dedupeIocItems(extractedIocs.paths)],
                  ["Commands", extractedIocs.commands],
                ].map(([label, values]) => {
                  const items = values as unknown[]
                  return (
                    <div key={label as string} className="p-4 cyber-panel min-w-0 overflow-hidden">
                      <h4 className="font-semibold text-foreground mb-3">
                        {label as string} ({items.length})
                      </h4>
                      <ReportIocValueList label={label as string} items={items} />
                    </div>
                  )
                })}
              </div>
            ) : (
              <EmptyState message="No extracted IOCs were returned for this scan." />
            )}
          </Card>

          <Card className="report-section report-long-section cyber-card p-6">
            <h3 className="text-xl font-semibold text-foreground mb-2">MITRE ATT&CK Mapping</h3>
            <p className="text-sm text-[#9BBFC0] mb-4">
              Mappings are based on observed behavior and require analyst validation.
            </p>
            {mitreMappings.length ? (
              <div className="space-y-3">
                {mitreMappings.map((mapping, index) => {
                  const item = asRecord(mapping)
                  return (
                    <div key={index} className="mitre-mapping-card cyber-panel p-4 min-w-0 overflow-hidden space-y-3">
                      <div className="flex flex-col gap-1 sm:flex-row sm:items-baseline sm:gap-2">
                        <span className="font-mono text-sm font-semibold text-accent safe-wrap">
                          {formatValue(item.techniqueId ?? item.techniqueID ?? item.id)}
                        </span>
                        <span className="text-sm font-semibold text-foreground safe-wrap">
                          {formatValue(item.techniqueName ?? item.name)}
                        </span>
                      </div>
                      <div className="flex flex-wrap gap-2 text-xs">
                        <span className="cyber-badge">Tactic: {formatValue(item.tactic)}</span>
                        <span className={`cyber-badge ${riskBadgeClass(toTitleCase(item.risk ?? item.severity))}`}>
                          Risk: {toTitleCase(item.risk ?? item.severity)}
                        </span>
                        <span className="cyber-badge">Confidence: {toTitleCase(item.confidence)}</span>
                      </div>
                      <div className="safe-wrap">
                        <p className="text-xs text-muted-foreground mb-1">Evidence</p>
                        <p className="text-xs font-mono text-foreground/90 whitespace-normal break-words [overflow-wrap:anywhere]">
                          {formatValue(item.evidence ?? item.observedEvidence ?? item.indicator)}
                        </p>
                      </div>
                      <div className="safe-wrap">
                        <p className="text-xs text-muted-foreground mb-1">Reason</p>
                        <p className="text-sm text-foreground/80 whitespace-normal break-words [overflow-wrap:anywhere]">
                          {formatValue(item.reason)}
                        </p>
                      </div>
                    </div>
                  )
                })}
              </div>
            ) : (
              <EmptyState message="No MITRE ATT&CK mappings were returned for this scan." />
            )}
          </Card>
            </>
          )}

          <Card className="report-section cyber-card p-6">
            <h3 className="text-xl font-semibold text-foreground mb-4">Safety Notice</h3>
            <p className="text-sm text-foreground/80 mb-4">
              Read-only mode is enabled. Evidence-changing actions are disabled.
            </p>
            <div className="no-print grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
              {["View Evidence", "Export Report", "Copy IOCs", "Review Manually"].map(
                (action) => (
                  <Button key={action} disabled variant="outline" className="border-border/50 bg-transparent">
                    {action}
                  </Button>
                ),
              )}
            </div>
          </Card>

          <Card className="report-section cyber-card p-6">
            <h3 className="text-xl font-semibold text-foreground mb-4">Recommendations</h3>
            <ul className="space-y-3 text-sm text-foreground/80">
              {[
                "Review suspicious processes and correlate them with known-good baselines.",
                "Validate external connections with network ownership and threat intelligence sources.",
                "Inspect suspicious temporary files in a controlled analysis environment.",
                "Preserve evidence, including hashes, paths, timestamps, and scan output.",
                "Do not delete or modify evidence before review.",
              ].map((recommendation, index) => (
                <li key={recommendation} className="flex gap-3">
                  <span className="text-accent font-bold">{index + 1}.</span>
                  <span>{sanitizeReportText(recommendation)}</span>
                </li>
              ))}
            </ul>
          </Card>
          </div>

          <div className="no-print space-y-3">
            <p className="text-sm text-[#9BBFC0]">
              For browser print, disable Headers and footers and enable Background graphics.
            </p>
            <div className="flex gap-4">
              <Button
                onClick={() => onNavigate("forensic-dashboard")}
                variant="outline"
                className="flex-1 border-border/50 hover:bg-primary/10 font-semibold h-12"
              >
                View Dashboard
              </Button>
              <Button
                onClick={() => window.print()}
                className="flex-1 bg-gradient-to-r from-accent to-primary hover:from-accent/90 hover:to-primary/90 text-background font-semibold shadow-neumorphic h-12"
              >
                Print Report
              </Button>
              <Button
                onClick={handleDownloadCleanPdf}
                disabled={isGeneratingPdf}
                className="flex-1 bg-gradient-to-r from-accent to-primary hover:from-accent/90 hover:to-primary/90 text-background font-semibold shadow-neumorphic h-12"
              >
                {isGeneratingPdf ? "Generating PDF..." : "Download Clean PDF"}
              </Button>
              <Button
                onClick={() => onNavigate("case-management")}
                variant="outline"
                className="flex-1 border-border/50 hover:bg-primary/10 font-semibold h-12"
              >
                Return to Cases
              </Button>
            </div>
          </div>
        </main>
      </div>
    )
  }

  return (
    <div className="min-h-screen bg-background report-print-root">
      {/* Header */}
      <header className="no-print border-b border-border/20 bg-card/30 backdrop-blur-md sticky top-0 z-20">
        <div className="max-w-4xl mx-auto px-4 py-4 flex items-center justify-between">
          <div>
            <h1 className="text-2xl font-bold text-foreground">Forensic Report</h1>
            <p className="text-sm text-muted-foreground">Investigation Analysis & Findings</p>
          </div>
          <Button
            variant="outline"
            size="sm"
            onClick={() => onNavigate("case-management")}
            className="border-border/50 hover:bg-primary/10"
          >
            Back to Cases
          </Button>
        </div>
      </header>

      <main className="report-print-content max-w-4xl mx-auto p-6 space-y-6">
        <div ref={reportContentRef} className="report-pdf-content space-y-6">
        {/* Report Header */}
        <Card className="report-section bg-card/50 border border-border/20 p-8 shadow-neumorphic">
          <div className="space-y-3">
            <div className="flex items-center justify-between">
              <h2 className="text-3xl font-bold text-foreground">Forensic Investigation Report</h2>
              <span className="px-3 py-1 bg-accent/20 text-accent rounded-full text-sm font-semibold border border-accent/50">
                FINAL
              </span>
            </div>
            <p className="text-muted-foreground">Generated: {formatDate(scanResults?.scanDate)}</p>
          </div>
        </Card>

        {/* Executive Summary */}
        <Card className="report-section bg-card/50 border border-border/20 p-6 shadow-neumorphic">
          <h3 className="text-xl font-semibold text-foreground mb-4">Executive Summary</h3>
          <p className="text-foreground/80 leading-relaxed">
            A comprehensive forensic analysis was conducted on the target system. The investigation focused on
            identifying suspicious processes, unauthorized network connections, registry modifications, and USB device
            activity. The findings indicate {scanResults?.suspiciousItems || "several"} items of interest that warrant
            further investigation and remediation.
          </p>
        </Card>

        {/* Key Findings */}
        <Card className="report-section bg-card/50 border border-border/20 p-6 shadow-neumorphic">
          <h3 className="text-xl font-semibold text-foreground mb-4">Key Findings</h3>
          <div className="space-y-4">
            <div className="p-4 bg-background/30 border border-accent/20 rounded-lg">
              <h4 className="font-semibold text-accent mb-2">Suspicious Processes</h4>
              <p className="text-sm text-foreground/80">
                Identified {scanResults?.suspiciousItems || 0} potentially malicious processes running with elevated
                privileges. These require immediate investigation and isolation.
              </p>
            </div>
            <div className="p-4 bg-background/30 border border-orange-500/20 rounded-lg">
              <h4 className="font-semibold text-orange-400 mb-2">Network Anomalies</h4>
              <p className="text-sm text-foreground/80">
                Detected unauthorized connection attempts to external IP addresses. Network logs show suspicious traffic
                patterns during non-business hours.
              </p>
            </div>
            <div className="p-4 bg-background/30 border border-yellow-500/20 rounded-lg">
              <h4 className="font-semibold text-yellow-400 mb-2">USB Device Activity</h4>
              <p className="text-sm text-foreground/80">
                Registry analysis reveals {scanResults?.usbDevices || 0} USB devices accessed. Data exfiltration risk
                identified for sensitive folders.
              </p>
            </div>
          </div>
        </Card>

        {/* Technical Analysis */}
        <Card className="report-section bg-card/50 border border-border/20 p-6 shadow-neumorphic">
          <h3 className="text-xl font-semibold text-foreground mb-4">Technical Analysis</h3>
          <div className="grid grid-cols-2 md:grid-cols-4 gap-4 mb-6">
            <div className="bg-background/30 p-4 rounded-lg border border-border/20">
              <p className="text-xs text-muted-foreground mb-1">Files Examined</p>
              <p className="text-2xl font-bold text-accent">{(scanResults?.filesExamined || 0).toLocaleString()}</p>
            </div>
            <div className="bg-background/30 p-4 rounded-lg border border-border/20">
              <p className="text-xs text-muted-foreground mb-1">Processes Analyzed</p>
              <p className="text-2xl font-bold text-accent">{(scanResults?.processesAnalyzed || 0).toLocaleString()}</p>
            </div>
            <div className="bg-background/30 p-4 rounded-lg border border-border/20">
              <p className="text-xs text-muted-foreground mb-1">Event Logs Scanned</p>
              <p className="text-2xl font-bold text-accent">
                {((scanResults?.eventLogsScanned || 0) / 1000).toFixed(1)}K
              </p>
            </div>
            <div className="bg-background/30 p-4 rounded-lg border border-border/20">
              <p className="text-xs text-muted-foreground mb-1">USB Devices Found</p>
              <p className="text-2xl font-bold text-accent">{scanResults?.usbDevices || 0}</p>
            </div>
          </div>
          <div className="p-4 bg-background/20 border border-border/20 rounded-lg">
            <p className="text-sm text-foreground/80">
              Timeline Analysis: Events were concentrated during business hours with notable spike at 14:30 UTC.
              Evidence chain maintained throughout investigation. All findings documented with timestamps and source
              verification.
            </p>
          </div>
        </Card>

        {/* Recommendations */}
        <Card className="report-section bg-card/50 border border-border/20 p-6 shadow-neumorphic">
          <h3 className="text-xl font-semibold text-foreground mb-4">Recommendations</h3>
          <ul className="space-y-3 text-sm text-foreground/80">
            <li className="flex gap-3">
              <span className="text-accent font-bold">1.</span>
              <span>
                Immediately isolate affected system from network to prevent further data exfiltration or lateral
                movement.
              </span>
            </li>
            <li className="flex gap-3">
              <span className="text-accent font-bold">2.</span>
              <span>Conduct deep malware analysis on identified suspicious processes in isolated environment.</span>
            </li>
            <li className="flex gap-3">
              <span className="text-accent font-bold">3.</span>
              <span>Review and strengthen access controls for sensitive systems and data repositories.</span>
            </li>
            <li className="flex gap-3">
              <span className="text-accent font-bold">4.</span>
              <span>Implement enhanced logging and monitoring for USB devices and external connections.</span>
            </li>
            <li className="flex gap-3">
              <span className="text-accent font-bold">5.</span>
              <span>Conduct security awareness training for all users on phishing and social engineering threats.</span>
            </li>
          </ul>
        </Card>
        </div>

        {/* Action Buttons */}
        <div className="no-print space-y-3">
          <p className="text-sm text-muted-foreground">
            For browser print, disable Headers and footers and enable Background graphics.
          </p>
          <div className="flex gap-4">
            <Button
              onClick={() => onNavigate("forensic-dashboard")}
              variant="outline"
              className="flex-1 border-border/50 hover:bg-primary/10 font-semibold h-12"
            >
              View Dashboard
            </Button>
            <Button
              onClick={() => window.print()}
              className="flex-1 bg-gradient-to-r from-accent to-primary hover:from-accent/90 hover:to-primary/90 text-background font-semibold shadow-neumorphic h-12"
            >
              Print Report
            </Button>
            <Button
              onClick={handleDownloadCleanPdf}
              disabled={isGeneratingPdf}
              className="flex-1 bg-gradient-to-r from-accent to-primary hover:from-accent/90 hover:to-primary/90 text-background font-semibold shadow-neumorphic h-12"
            >
              {isGeneratingPdf ? "Generating PDF..." : "Download Clean PDF"}
            </Button>
            <Button
              onClick={() => onNavigate("case-management")}
              variant="outline"
              className="flex-1 border-border/50 hover:bg-primary/10 font-semibold h-12"
            >
              Return to Cases
            </Button>
          </div>
        </div>
      </main>
    </div>
  )
}
