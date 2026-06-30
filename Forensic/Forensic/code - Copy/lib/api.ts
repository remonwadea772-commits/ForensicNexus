const API_BASE_URL = "http://localhost:5008"

export type ScanApiResponse = Record<string, unknown>

async function readResponseBody(response: Response) {
  const text = await response.text()

  if (!text) return {}

  try {
    return JSON.parse(text) as ScanApiResponse
  } catch {
    return { message: text }
  }
}

async function requestScanApi(path: string, init?: RequestInit) {
  let response: Response

  try {
    response = await fetch(`${API_BASE_URL}${path}`, {
      ...init,
      headers: {
        Accept: "application/json",
        ...(init?.body ? { "Content-Type": "application/json" } : {}),
        ...init?.headers,
      },
    })
  } catch (error) {
    throw new Error(
      `Unable to reach scan backend at ${API_BASE_URL}. Make sure the .NET backend is running on port 5008.`,
    )
  }

  const body = await readResponseBody(response)

  if (!response.ok) {
    const details =
      typeof body.message === "string"
        ? body.message
        : typeof body.error === "string"
          ? body.error
          : JSON.stringify(body)

    throw new Error(`Scan API request failed (${response.status} ${response.statusText}): ${details}`)
  }

  return body
}

export function startScan() {
  return requestScanApi("/api/scan/start", { method: "POST" })
}

export function getScanStatus(scanId: string) {
  return requestScanApi(`/api/scan/status/${encodeURIComponent(scanId)}`, { method: "GET" })
}

export function getScanSummary(scanId: string) {
  return requestScanApi(`/api/scan/summary/${encodeURIComponent(scanId)}`, { method: "GET" })
}

export function analyzeScan(scanId: string) {
  return requestScanApi(`/api/scan/analyze/${encodeURIComponent(scanId)}`, { method: "POST" })
}

export function getScanHistory() {
  return requestScanApi("/api/scan/history", { method: "GET" })
}

export function getScanHistoryDetail(scanId: string) {
  return requestScanApi(`/api/scan/history/${encodeURIComponent(scanId)}`, { method: "GET" })
}

export function saveScanReport(scanId: string, payload: ScanApiResponse) {
  return requestScanApi(`/api/scan/report/${encodeURIComponent(scanId)}`, {
    method: "POST",
    body: JSON.stringify(payload),
  })
}
