export interface EvidenceTimelineEvent {
  title: string
  time: string
  category: "user_input" | "scan" | "finding" | "analysis" | "report"
  severity?: "Low" | "Medium" | "High" | "Critical"
  description: string
  relatedEvidence?: string
  mitreTechnique?: string
}

export interface ExecutiveScore {
  score: number
  severity: "Low" | "Medium" | "High" | "Critical"
  confidence: "Low" | "Medium" | "High"
  reasons: string[]
  positiveSignals: string[]
  cautionNotes: string[]
}

function asRecord(value: unknown): Record<string, any> {
  return value && typeof value === "object" && !Array.isArray(value) ? (value as Record<string, any>) : {}
}

function asArray(value: unknown): any[] {
  return Array.isArray(value) ? value : []
}

function readText(value: unknown) {
  if (typeof value === "string") return value
  if (value == null) return ""
  return JSON.stringify(value)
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
  return {
    processes: readBucket(source, ["processes", "processNames", "processIocs", "processIndicators"]),
    fileHashes: readBucket(source, ["fileHashes", "hashes", "sha256", "sha256Hashes", "fileHashIocs"]),
    ips: readBucket(source, ["ips", "ipAddresses", "remoteIps", "externalIps", "networkIndicators"]),
    paths: readBucket(source, ["paths", "filePaths", "registryPaths", "pathIndicators"]),
    commands: readBucket(source, ["commands", "commandLines", "cmdlines", "commandIndicators"]),
  }
}

function getSummary(scanResults: any) {
  const summaryResponse = asRecord(scanResults?.summary)
  const nestedSummary = asRecord(summaryResponse.summary)
  const summary = Object.keys(nestedSummary).length ? { ...summaryResponse, ...nestedSummary } : summaryResponse

  return {
    summary,
    topIncidents: asArray(summaryResponse.topIncidents ?? nestedSummary.topIncidents ?? scanResults?.topIncidents),
    topSuspiciousProcesses: asArray(
      summaryResponse.topSuspiciousProcesses ?? nestedSummary.topSuspiciousProcesses ?? scanResults?.topSuspiciousProcesses,
    ),
    topSuspiciousFiles: asArray(
      summaryResponse.topSuspiciousFiles ?? nestedSummary.topSuspiciousFiles ?? scanResults?.topSuspiciousFiles,
    ),
    topExternalConnections: asArray(
      summaryResponse.topExternalConnections ?? nestedSummary.topExternalConnections ?? scanResults?.topExternalConnections,
    ),
    extractedIocs: normalizeIocs(summaryResponse.extractedIocs ?? nestedSummary.extractedIocs),
    mitreMappings: asArray(summaryResponse.mitreMappings ?? nestedSummary.mitreMappings),
  }
}

function evidenceText(...values: unknown[]) {
  return values.map(readText).join(" ").toLowerCase()
}

function hasEncodedPowerShell(processes: any[], incidents: any[], commands: any[]) {
  const text = evidenceText(processes, incidents, commands)
  return /powershell(\.exe)?/.test(text) && /encodedcommand|-enc\s|frombase64string/.test(text)
}

function hasRemoteAccessTool(processes: any[], incidents: any[], paths: any[]) {
  return /anydesk|teamviewer|screenconnect|splashtop|rustdesk|remote access/.test(evidenceText(processes, incidents, paths))
}

function hasSuspiciousJavaScript(files: any[], paths: any[]) {
  return /\.(tmp\.)?js\b/.test(evidenceText(files, paths)) && /temp|appdata|users\\|\/tmp/.test(evidenceText(files, paths))
}

function hasSuspiciousTempPath(files: any[], paths: any[]) {
  return /temp|appdata|users\\.*\\appdata|\/tmp/.test(evidenceText(files, paths))
}

function hasConfirmedMaliciousHash(hashes: any[]) {
  return /known malicious|malicious hash|confirmed malicious|virusTotal.*malicious|malware/i.test(evidenceText(hashes))
}

function hasRansomwareLikeBehavior(incidents: any[], mappings: any[], analysis: unknown) {
  return /ransomware|mass encryption|shadow copy|vssadmin|delete shadows|encrypted files/i.test(
    evidenceText(incidents, mappings, analysis),
  )
}

function hasCredentialDumpingBehavior(incidents: any[], mappings: any[], processes: any[]) {
  return /credential dumping|lsass|mimikatz|sekurlsa|procdump|t1003/i.test(evidenceText(incidents, mappings, processes))
}

function hasPersistenceBehavior(incidents: any[], mappings: any[], files: any[]) {
  return /persistence|startup|run key|scheduled task|service install|t1547|t1053/i.test(evidenceText(incidents, mappings, files))
}

function hasKnownMaliciousIoc(...values: unknown[]) {
  return /known malicious|confirmed malicious|malicious ioc|blocklisted|blacklisted/i.test(evidenceText(...values))
}

function normalizeSeverity(value: unknown): "Low" | "Medium" | "High" | "Critical" {
  const text = String(value || "").toLowerCase()
  if (text.includes("critical")) return "Critical"
  if (text.includes("high")) return "High"
  if (text.includes("medium")) return "Medium"
  return "Low"
}

function eventTime(value: unknown, fallback = "Not captured") {
  if (typeof value !== "string" || !value.trim()) return fallback
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return value
  return date.toLocaleString(undefined, {
    year: "numeric",
    month: "numeric",
    day: "numeric",
    hour: "numeric",
    minute: "2-digit",
    second: "2-digit",
  })
}

function sameDisplayedMinute(first: unknown, second: unknown) {
  if (typeof first !== "string" || typeof second !== "string") return false
  const firstDate = new Date(first)
  const secondDate = new Date(second)
  if (Number.isNaN(firstDate.getTime()) || Number.isNaN(secondDate.getTime())) return false
  return Math.floor(firstDate.getTime() / 60000) === Math.floor(secondDate.getTime() / 60000)
}

function firstEvidence(items: any[], keys: string[]) {
  for (const item of items) {
    const record = asRecord(item)
    for (const key of keys) {
      if (record[key]) return readText(record[key])
    }
    const text = readText(item)
    if (text && text !== "{}") return text
  }
  return ""
}

function matchingEvidence(items: any[], pattern: RegExp, keys: string[]) {
  for (const item of items) {
    const record = asRecord(item)
    const values = keys.length ? keys.map((key) => record[key]).filter(Boolean) : [item]
    const combined = values.map(readText).join(" ")
    if (pattern.test(combined)) return combined || readText(item)
    const fullText = readText(item)
    if (pattern.test(fullText)) return fullText
  }
  return ""
}

function ipEndpoint(value: unknown) {
  if (typeof value === "string") return value
  const record = asRecord(value)
  const address = record.remoteIp ?? record.remoteIP ?? record.ip ?? record.address ?? record.remoteAddress ?? record.value ?? record.indicator
  const port = record.remotePort ?? record.port ?? record.destinationPort
  if (!address) return readText(value)
  const addressText = String(address)
  if (port && !addressText.includes(":")) return `${addressText}:${port}`
  return addressText
}

export function calculateExecutiveScore(scanResults: any): ExecutiveScore {
  const { topSuspiciousProcesses, topSuspiciousFiles, topExternalConnections, topIncidents, extractedIocs, mitreMappings } =
    getSummary(scanResults)
  const reasons: string[] = []
  const positiveSignals: string[] = []
  const cautionNotes = ["This score is an analyst-support signal based on observed indicators, not a final malware verdict."]
  let score = 0

  const encodedPowerShell = hasEncodedPowerShell(topSuspiciousProcesses, topIncidents, extractedIocs.commands)
  const remoteAccessTool = hasRemoteAccessTool(topSuspiciousProcesses, topIncidents, extractedIocs.paths)
  const suspiciousJs = hasSuspiciousJavaScript(topSuspiciousFiles, extractedIocs.paths)
  const suspiciousTemp = hasSuspiciousTempPath(topSuspiciousFiles, extractedIocs.paths)
  const externalConnections = topExternalConnections.length > 0 || extractedIocs.ips.length > 0
  const hashAvailable = extractedIocs.fileHashes.length > 0
  const highMitre = mitreMappings.some((mapping) => /high|critical/i.test(String(asRecord(mapping).risk ?? asRecord(mapping).severity)))
  const criticalRiskFinding =
    topIncidents.some((incident) => normalizeSeverity(asRecord(incident).risk ?? asRecord(incident).severity) === "Critical") ||
    mitreMappings.some((mapping) => normalizeSeverity(asRecord(mapping).risk ?? asRecord(mapping).severity) === "Critical")
  const confirmedMaliciousHash = hasConfirmedMaliciousHash(extractedIocs.fileHashes)
  const ransomwareLike = hasRansomwareLikeBehavior(topIncidents, mitreMappings, scanResults?.analysis ?? scanResults?.reportText)
  const credentialDumping = hasCredentialDumpingBehavior(topIncidents, mitreMappings, topSuspiciousProcesses)
  const persistence = hasPersistenceBehavior(topIncidents, mitreMappings, topSuspiciousFiles)
  const knownMaliciousIoc = hasKnownMaliciousIoc(extractedIocs, topIncidents, mitreMappings)
  const tactics = new Set(
    mitreMappings
      .map((mapping) => String(asRecord(mapping).tactic || "").trim().toLowerCase())
      .filter(Boolean),
  )

  if (encodedPowerShell) {
    score += 30
    reasons.push("PowerShell EncodedCommand behavior was observed.")
  }
  if (highMitre) {
    score += 15
    reasons.push("High-risk MITRE ATT&CK behavior was mapped.")
  }
  if (remoteAccessTool) {
    score += 12
    reasons.push("Remote access software was observed in the evidence.")
  }
  if (suspiciousJs) {
    score += 10
    reasons.push("Suspicious JavaScript files were found in temporary or user profile locations.")
  }
  if (suspiciousTemp) {
    score += 8
    reasons.push("Suspicious temporary or AppData paths were observed.")
  }
  if (externalConnections) {
    score += 5
    reasons.push("External network connections were observed.")
  }
  if (hashAvailable) {
    score += 5
    reasons.push("File hashes are available for preservation and follow-up analysis.")
  }
  if (tactics.size > 1) {
    score += 5
    reasons.push("Multiple MITRE tactics were observed.")
  }

  if (!encodedPowerShell && !remoteAccessTool && !suspiciousJs && !suspiciousTemp && !highMitre) {
    positiveSignals.push("No strong high-risk indicators were identified from the available frontend scan summary.")
  }
  if (!externalConnections) positiveSignals.push("No external connections were available in the displayed evidence.")
  if (!hashAvailable) cautionNotes.push("File hashes were not available in the displayed IOC set.")
  if (externalConnections && reasons.length === 1) {
    cautionNotes.push("External connections alone do not establish malicious activity.")
  }

  const strongIndicators = [encodedPowerShell, remoteAccessTool, suspiciousJs, highMitre].filter(Boolean).length
  const criticalConditions =
    criticalRiskFinding ||
    confirmedMaliciousHash ||
    ransomwareLike ||
    credentialDumping ||
    (strongIndicators >= 2 && (persistence || knownMaliciousIoc))

  score = Math.min(100, score)
  if (!criticalConditions && score >= 85) score = 84

  let severity: ExecutiveScore["severity"] = score >= 85 ? "Critical" : score >= 50 ? "High" : score >= 25 ? "Medium" : "Low"
  if (severity === "Critical" && !criticalConditions) severity = "High"

  let confidence: ExecutiveScore["confidence"] = "Low"
  if ((encodedPowerShell || hashAvailable) && mitreMappings.length > 0) confidence = "High"
  else if (reasons.length > 1 || mitreMappings.length > 0 || topIncidents.length > 0) confidence = "Medium"
  if (externalConnections && reasons.length === 1) confidence = "Low"

  return {
    score,
    severity,
    confidence,
    reasons: reasons.slice(0, 6),
    positiveSignals,
    cautionNotes,
  }
}

export function buildEvidenceTimeline(scanResults: any): EvidenceTimelineEvent[] {
  const { topSuspiciousProcesses, topSuspiciousFiles, topExternalConnections, topIncidents, extractedIocs, mitreMappings } =
    getSummary(scanResults)
  const context = asRecord(scanResults?.investigationContext)
  const events: EvidenceTimelineEvent[] = []
  const startedAt = scanResults?.startedAt ?? scanResults?.scanDate
  const completedAt = scanResults?.completedAt ?? scanResults?.scanDate
  const analysisText = readText(scanResults?.analysis ?? scanResults?.reportText)

  const contextIssue = context.originalIssue ?? context.description ?? asArray(context.userMessages)[0]
  if (contextIssue) {
    events.push({
      title: "User Report / Investigation Context",
      time: "Not captured",
      category: "user_input",
      description: "User-provided triage context was attached to the scan.",
      relatedEvidence: readText(contextIssue),
    })
  }

  const triageSummary =
    context.assistantTriageSummary ?? asArray(context.assistantTriageMessages).at(-1) ?? asArray(context.allAssistantMessages).at(-1)
  if (triageSummary) {
    events.push({
      title: "AI Triage Summary",
      time: "Not captured",
      category: "analysis",
      description: "The AI triage conversation produced a summary before scanning.",
      relatedEvidence: readText(triageSummary),
    })
  }

  if (startedAt) {
    events.push({
      title: "Scan Started",
      time: eventTime(startedAt),
      category: "scan",
      description: "Read-only forensic scan was started.",
    })
  }

  if (completedAt) {
    events.push({
      title: "Scan Completed",
      time: sameDisplayedMinute(startedAt, completedAt) ? "Completed shortly after start" : eventTime(completedAt),
      category: "scan",
      description: "Read-only forensic scan completed and summary data became available.",
    })
  }

  if (analysisText) {
    events.push({
      title: "AI Analysis Generated",
      time: eventTime(completedAt, "Observed during scan"),
      category: "analysis",
      description: "AI analysis text was generated from scan summary evidence.",
    })
  }

  if (hasEncodedPowerShell(topSuspiciousProcesses, topIncidents, extractedIocs.commands)) {
    const mapping = mitreMappings.find((item) => /powershell|encoded|command/i.test(readText(item)))
    const record = asRecord(mapping)
    const powershellEvidence =
      matchingEvidence(topSuspiciousProcesses, /powershell(\.exe)?.*(encodedcommand|-enc\s|frombase64string)/i, [
        "cmdlinePreview",
        "commandLine",
        "path",
        "name",
      ]) ||
      matchingEvidence(extractedIocs.commands, /powershell(\.exe)?.*(encodedcommand|-enc\s|frombase64string)/i, []) ||
      firstEvidence(topSuspiciousProcesses, ["cmdlinePreview", "commandLine", "path", "name"])
    events.push({
      title: "High-risk PowerShell Finding",
      time: "Observed during scan",
      category: "finding",
      severity: "High",
      description: "PowerShell EncodedCommand behavior was observed in process or incident evidence.",
      relatedEvidence: powershellEvidence,
      mitreTechnique: readText(record.techniqueId ?? record.techniqueID ?? record.id) || "T1059.001",
    })
  }

  if (hasRemoteAccessTool(topSuspiciousProcesses, topIncidents, extractedIocs.paths)) {
    const remoteAccessEvidence =
      matchingEvidence(topSuspiciousProcesses, /anydesk|teamviewer|screenconnect|splashtop|rustdesk|remote access/i, [
        "name",
        "processName",
        "path",
        "commandLine",
      ]) ||
      matchingEvidence(extractedIocs.paths, /anydesk|teamviewer|screenconnect|splashtop|rustdesk|remote access/i, []) ||
      matchingEvidence(mitreMappings, /anydesk|teamviewer|screenconnect|splashtop|rustdesk|remote access/i, [
        "evidence",
        "reason",
        "techniqueName",
      ])
    events.push({
      title: "Remote Access Tool Observed",
      time: "Observed during scan",
      category: "finding",
      severity: "Medium",
      description: "Remote access software was observed and should be validated against approved administration tools.",
      relatedEvidence: remoteAccessEvidence,
    })
  }

  if (hasSuspiciousJavaScript(topSuspiciousFiles, extractedIocs.paths)) {
    const javascriptEvidence =
      matchingEvidence(topSuspiciousFiles, /\.(tmp\.)?js\b/i, ["path", "filePath", "name"]) ||
      matchingEvidence(extractedIocs.paths, /\.(tmp\.)?js\b/i, [])
    events.push({
      title: "Suspicious JavaScript Files Detected",
      time: "Observed during scan",
      category: "finding",
      severity: "Medium",
      description: "JavaScript files were observed in temporary or user profile paths.",
      relatedEvidence: javascriptEvidence,
      mitreTechnique: "T1059.007",
    })
  }

  if (topExternalConnections.length > 0 || extractedIocs.ips.length > 0) {
    const externalEvidence =
      ipEndpoint(topExternalConnections[0]) ||
      ipEndpoint(extractedIocs.ips[0]) ||
      firstEvidence(topExternalConnections, ["remoteAddress", "remoteIp", "ip", "destination"])
    events.push({
      title: "External Connections Observed",
      time: "Observed during scan",
      category: "finding",
      severity: "Low",
      description:
        "External network connections were captured as evidence for analyst review. Observed external connection; not automatically malicious.",
      relatedEvidence: externalEvidence,
    })
  }

  if (mitreMappings.length > 0) {
    const firstMapping = asRecord(mitreMappings[0])
    events.push({
      title: "MITRE Mappings Generated",
      time: eventTime(completedAt, "Observed during scan"),
      category: "analysis",
      description: "Observed behaviors were mapped to MITRE ATT&CK techniques for analyst validation.",
      relatedEvidence: readText(firstMapping.evidence ?? firstMapping.reason),
      mitreTechnique: readText(firstMapping.techniqueId ?? firstMapping.techniqueID ?? firstMapping.id),
    })
  }

  if (scanResults?.reportJson || scanResults?.reportText || scanResults?.isReportView) {
    events.push({
      title: "Report Generated",
      time: eventTime(scanResults?.reportGeneratedAt, "Not captured"),
      category: "report",
      description: "A read-only forensic report was prepared from the available scan results.",
    })
  }

  return events
}
