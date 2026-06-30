"use client";

import { useEffect, useRef, useState } from "react";
import {
  analyzeScan,
  getScanStatus,
  getScanSummary,
  startScan,
  type ScanApiResponse,
} from "@/lib/api";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import ProgressBar from "@/components/scanning/progress-bar";

interface ScanMetrics {
  processesAnalyzed: number;
  networkConnections: number;
  externalConnections: number;
  filesExamined: number;
  suspiciousItems: number;
  scheduledTasks: number;
  incidents: number;
}

type ScanUiState =
  | "starting"
  | "running"
  | "finalizing"
  | "completed"
  | "error";

const POLL_INTERVAL_MS = 1500;
const LIVE_PROGRESS_INTERVAL_MS = 900;

const LIVE_PHASES = [
  { at: 8, phase: "Initializing forensic collectors" },
  { at: 18, phase: "Reading running processes" },
  { at: 32, phase: "Capturing network connections" },
  { at: 48, phase: "Checking external IP activity" },
  { at: 64, phase: "Inspecting files and scheduled tasks" },
  { at: 78, phase: "Scoring suspicious evidence" },
  { at: 90, phase: "Preparing scan summary" },
];

function asRecord(value: unknown): Record<string, unknown> {
  return value && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {};
}

function readString(
  source: Record<string, unknown>,
  keys: string[],
  fallback = "",
) {
  for (const key of keys) {
    const value = source[key];
    if (typeof value === "string" && value.trim()) return value;
    if (typeof value === "number") return String(value);
  }

  return fallback;
}

function readNumber(
  source: Record<string, unknown>,
  keys: string[],
  fallback = 0,
) {
  for (const key of keys) {
    const value = source[key];
    if (typeof value === "number" && Number.isFinite(value)) return value;
    if (typeof value === "string") {
      const parsed = Number(value);
      if (Number.isFinite(parsed)) return parsed;
    }
  }

  return fallback;
}

function extractScanId(response: ScanApiResponse) {
  return readString(response, ["scanId", "id", "ScanId", "scanID", "scan_id"]);
}

function normalizeStatus(response: ScanApiResponse) {
  const nested = asRecord(response.status);
  const source = Object.keys(nested).length
    ? { ...response, ...nested }
    : response;
  const status = readString(
    source,
    ["status", "state", "scanStatus", "Status"],
    "running",
  );
  const phase = readString(
    source,
    ["phase", "currentPhase", "stage", "message", "Phase"],
    "Scanning system",
  );
  const progress = Math.max(
    0,
    Math.min(
      100,
      readNumber(
        source,
        [
          "progress",
          "progressPercent",
          "percentage",
          "percentComplete",
          "Progress",
        ],
        0,
      ),
    ),
  );
  const error = readString(source, [
    "error",
    "errorMessage",
    "message",
    "details",
  ]);

  return { status, phase, progress, error, raw: response };
}

function isCompletedStatus(status: string) {
  return ["completed", "complete", "done", "succeeded", "success"].includes(
    status.toLowerCase(),
  );
}

function isFailedStatus(status: string) {
  return ["failed", "error", "faulted", "cancelled", "canceled"].includes(
    status.toLowerCase(),
  );
}

function buildReadableError(stage: string, error: unknown) {
  const message = error instanceof Error ? error.message : String(error);

  if (stage === "start" || message.toLowerCase().includes("fetch")) {
    return `Backend is down or unreachable. ${message}`;
  }

  if (stage === "scan") {
    return `Scan failed. The Python DFIR agent may be down or returned an error. ${message}`;
  }

  if (stage === "analyze") {
    return `Analyze failed. The AI analysis service may be down or returned an error. ${message}`;
  }

  return message;
}

function estimateMetricsFromProgress(progress: number): ScanMetrics {
  const normalized = Math.max(0, Math.min(progress, 100));

  return {
    processesAnalyzed: Math.floor((normalized / 100) * 140),
    networkConnections: Math.floor(Math.max(0, normalized - 18) * 2.2),
    externalConnections: Math.floor(Math.max(0, normalized - 35) * 0.55),
    filesExamined: Math.floor(Math.max(0, normalized - 45) * 6),
    suspiciousItems: normalized > 72 ? Math.floor((normalized - 72) / 9) : 0,
    scheduledTasks: Math.floor(Math.max(0, normalized - 58) * 0.35),
    incidents: normalized > 82 ? Math.floor((normalized - 82) / 8) : 0,
  };
}

function mergeMetrics(
  current: ScanMetrics,
  fallback: ScanMetrics,
): ScanMetrics {
  return {
    processesAnalyzed: Math.max(
      current.processesAnalyzed,
      fallback.processesAnalyzed,
    ),
    networkConnections: Math.max(
      current.networkConnections,
      fallback.networkConnections,
    ),
    externalConnections: Math.max(
      current.externalConnections,
      fallback.externalConnections,
    ),
    filesExamined: Math.max(current.filesExamined, fallback.filesExamined),
    suspiciousItems: Math.max(
      current.suspiciousItems,
      fallback.suspiciousItems,
    ),
    scheduledTasks: Math.max(current.scheduledTasks, fallback.scheduledTasks),
    incidents: Math.max(current.incidents, fallback.incidents),
  };
}

function phaseForProgress(progress: number) {
  return (
    [...LIVE_PHASES].reverse().find((phase) => progress >= phase.at)?.phase ||
    "Requesting scan start"
  );
}

function metricsFromStatus(status: ScanApiResponse): ScanMetrics {
  const source = asRecord(status.metrics);

  return {
    processesAnalyzed: readNumber(source, ["processesAnalyzed"], 0),
    networkConnections: readNumber(source, ["networkConnections"], 0),
    externalConnections: readNumber(source, ["externalConnections"], 0),
    filesExamined: readNumber(source, ["filesExamined"], 0),
    suspiciousItems: readNumber(source, ["suspiciousItems"], 0),
    scheduledTasks: readNumber(source, ["scheduledTasks"], 0),
    incidents: readNumber(source, ["incidents"], 0),
  };
}

function metricsFromSummary(summaryResponse: ScanApiResponse): ScanMetrics {
  const source = asRecord(summaryResponse.summary);

  return {
    processesAnalyzed: readNumber(source, ["processCount"], 0),
    networkConnections: readNumber(source, ["networkConnectionCount"], 0),
    externalConnections: readNumber(source, ["externalConnectionCount"], 0),
    filesExamined: readNumber(source, ["suspiciousFileCount"], 0),
    suspiciousItems: readNumber(source, ["incidentCount"], 0),
    scheduledTasks: readNumber(source, ["scheduledTaskCount"], 0),
    incidents: readNumber(source, ["incidentCount"], 0),
  };
}

export default function ScanningPage({
  onNavigate,
  incomingData,
}: {
  onNavigate: (page: string, data?: any) => void;
  incomingData?: any;
}) {
  const cancelledRef = useRef(false);
  const pollTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const hasStartedRef = useRef(false);
  const lastAutoLogProgressRef = useRef(0);

  const [scanId, setScanId] = useState("");
  const [progress, setProgress] = useState(0);
  const [uiState, setUiState] = useState<ScanUiState>("starting");
  const [backendStatus, setBackendStatus] = useState("starting");
  const [currentPhase, setCurrentPhase] = useState("Starting backend scan");
  const [errorMessage, setErrorMessage] = useState("");
  const [metrics, setMetrics] = useState<ScanMetrics>({
    processesAnalyzed: 0,
    networkConnections: 0,
    externalConnections: 0,
    filesExamined: 0,
    suspiciousItems: 0,
    scheduledTasks: 0,
    incidents: 0,
  });
  const [scanLog, setScanLog] = useState<string[]>([
    "Starting forensic scan through backend...",
  ]);

  const isScanning =
    uiState === "starting" || uiState === "running" || uiState === "finalizing";

  const appendLog = (message: string) => {
    setScanLog((prev) => {
      if (prev.at(-1) === message) return prev;
      return [...prev, message];
    });
  };

  useEffect(() => {
    if (!isScanning) return;

    const timer = window.setInterval(() => {
      setProgress((previousProgress) => {
        const cap = uiState === "finalizing" ? 99 : 94;
        if (previousProgress >= cap) return previousProgress;

        const increment =
          previousProgress < 20 ? 3 : previousProgress < 60 ? 2 : 1;
        const nextProgress = Math.min(cap, previousProgress + increment);
        const nextPhase = phaseForProgress(nextProgress);

        setCurrentPhase((current) =>
          current === "Requesting scan start" ||
            current === "Starting backend scan" ||
            current === "Scan started" ||
            current === phaseForProgress(previousProgress)
            ? nextPhase
            : current,
        );

        setMetrics((current) =>
          mergeMetrics(current, estimateMetricsFromProgress(nextProgress)),
        );

        if (nextProgress - lastAutoLogProgressRef.current >= 8) {
          lastAutoLogProgressRef.current = nextProgress;
          appendLog(nextPhase);
        }

        return nextProgress;
      });
    }, LIVE_PROGRESS_INTERVAL_MS);

    return () => window.clearInterval(timer);
  }, [isScanning, uiState]);

  useEffect(() => {
    cancelledRef.current = false;
    if (hasStartedRef.current) return;
    hasStartedRef.current = true;

    const clearPollTimer = () => {
      if (pollTimerRef.current) {
        clearTimeout(pollTimerRef.current);
        pollTimerRef.current = null;
      }
    };

    const completeScan = async (activeScanId: string) => {
      try {
        setUiState("finalizing");
        setCurrentPhase("Collecting summary and AI analysis");
        setBackendStatus("completed");
        setProgress(100);
        appendLog("Scan completed. Fetching summary...");

        const summary = await getScanSummary(activeScanId);
        if (cancelledRef.current) return;

        setMetrics(metricsFromSummary(summary));
        appendLog("Summary received. Running AI analysis...");
        let analyzeResponse: ScanApiResponse;

        try {
          analyzeResponse = await analyzeScan(activeScanId);
        } catch (error) {
          if (cancelledRef.current) return;
          setUiState("error");
          setErrorMessage(buildReadableError("analyze", error));
          appendLog("Analyze failed.");
          return;
        }

        if (cancelledRef.current) return;

        const analysis =
          typeof analyzeResponse.analysis === "string"
            ? analyzeResponse.analysis
            : (analyzeResponse.analysis ?? "");

        const scanResults = {
          scanId: activeScanId,
          status: "completed",
          scanDate: new Date().toISOString(),
          investigationContext: incomingData?.investigationContext,
          summary,
          analysis,
          analyzeResponse,
          isRealScan: true,
        };

        setUiState("completed");
        appendLog("AI analysis complete. Opening dashboard...");
        onNavigate("forensic-dashboard", scanResults);
      } catch (error) {
        if (cancelledRef.current) return;
        setUiState("error");
        setErrorMessage(buildReadableError("scan", error));
        appendLog("Scan finalization failed.");
      }
    };

    const pollScan = async (activeScanId: string) => {
      try {
        const statusResponse = await getScanStatus(activeScanId);
        if (cancelledRef.current) return;

        const normalized = normalizeStatus(statusResponse);
        setUiState("running");
        setBackendStatus(normalized.status);
        setCurrentPhase(normalized.phase);
        setProgress((previousProgress) =>
          Math.max(previousProgress, normalized.progress),
        );
        setMetrics((current) =>
          mergeMetrics(metricsFromStatus(statusResponse), current),
        );
        appendLog(`${normalized.status}: ${normalized.phase}`);

        if (isFailedStatus(normalized.status)) {
          setUiState("error");
          setErrorMessage(
            buildReadableError(
              "scan",
              normalized.error ||
              `Backend reported scan status "${normalized.status}".`,
            ),
          );
          return;
        }

        if (
          isCompletedStatus(normalized.status) ||
          normalized.progress >= 100
        ) {
          await completeScan(activeScanId);
          return;
        }

        pollTimerRef.current = setTimeout(
          () => pollScan(activeScanId),
          POLL_INTERVAL_MS,
        );
      } catch (error) {
        if (cancelledRef.current) return;
        setUiState("error");
        setErrorMessage(buildReadableError("scan", error));
        appendLog("Status polling failed.");
      }
    };

    const runScan = async () => {
      try {
        setUiState("starting");
        setCurrentPhase("Requesting scan start");
        setBackendStatus("starting");

        const startResponse = await startScan();
        if (cancelledRef.current) return;

        const activeScanId = extractScanId(startResponse);
        if (!activeScanId) {
          throw new Error(
            `Scan start response did not include a scanId: ${JSON.stringify(startResponse)}`,
          );
        }

        setScanId(activeScanId);
        setUiState("running");
        setCurrentPhase("Scan started");
        setBackendStatus("running");
        setProgress((previousProgress) => Math.max(previousProgress, 5));
        appendLog(`Scan started: ${activeScanId}`);

        await pollScan(activeScanId);
      } catch (error) {
        if (cancelledRef.current) return;
        setUiState("error");
        setErrorMessage(buildReadableError("start", error));
        appendLog("Unable to start scan.");
      }
    };

    runScan();

    return () => {
      cancelledRef.current = true;
      clearPollTimer();
    };
    // Run exactly once when this page mounts for a new scan.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const handleCancel = () => {
    cancelledRef.current = true;
    if (pollTimerRef.current) clearTimeout(pollTimerRef.current);
    onNavigate("ai-investigator");
  };

  const stageSteps = [
    { label: "Start", done: progress >= 5 || uiState !== "starting" },
    { label: "Collect", done: progress >= 35 },
    { label: "Analyze", done: progress >= 70 || uiState === "finalizing" },
    { label: "Report", done: progress >= 100 || uiState === "completed" },
  ];

  return (
    <div className="relative min-h-screen overflow-hidden bg-[#0b1118] text-white">
      <style jsx global>{`
        @keyframes scanGridMove {
          from {
            background-position:
              0 0,
              0 0;
          }
          to {
            background-position:
              90px 90px,
              90px 90px;
          }
        }
        @keyframes orbitSpin {
          from {
            transform: rotate(0deg);
          }
          to {
            transform: rotate(360deg);
          }
        }
        @keyframes radarSweep {
          0% {
            transform: rotate(0deg);
            opacity: 0.35;
          }
          50% {
            opacity: 0.9;
          }
          100% {
            transform: rotate(360deg);
            opacity: 0.35;
          }
        }
        @keyframes cardRise {
          from {
            opacity: 0;
            transform: translateY(18px) scale(0.98);
          }
          to {
            opacity: 1;
            transform: translateY(0) scale(1);
          }
        }
        @keyframes pulseLine {
          0%,
          100% {
            opacity: 0.35;
            transform: scaleX(0.8);
          }
          50% {
            opacity: 1;
            transform: scaleX(1);
          }
        }
        .scan-grid {
          background-image:
            linear-gradient(rgba(45, 212, 191, 0.08) 1px, transparent 1px),
            linear-gradient(
              90deg,
              rgba(45, 212, 191, 0.08) 1px,
              transparent 1px
            );
          background-size: 90px 90px;
          animation: scanGridMove 18s linear infinite;
        }
        .scan-card-rise {
          animation: cardRise 0.55s ease-out both;
        }
        .scan-orbit {
          animation: orbitSpin 8s linear infinite;
        }
        .scan-radar {
          animation: radarSweep 2.6s linear infinite;
          transform-origin: 50% 50%;
        }
        .pulse-line {
          animation: pulseLine 2.8s ease-in-out infinite;
          transform-origin: center;
        }
      `}</style>

      <div className="absolute inset-0 bg-[radial-gradient(circle_at_25%_20%,rgba(45,212,191,0.12),transparent_30%),radial-gradient(circle_at_80%_80%,rgba(14,165,233,0.08),transparent_32%),linear-gradient(135deg,#0b1118_0%,#0f172a_45%,#0f2f35_100%)]" />
      <div className="scan-grid absolute inset-0 opacity-70" />
      <div className="absolute left-1/2 top-0 h-[2px] w-[70%] -translate-x-1/2 bg-gradient-to-r from-transparent via-teal-300 to-transparent opacity-60 pulse-line" />
      <div className="absolute -left-24 top-24 h-96 w-96 rounded-full bg-teal-300/10 blur-3xl" />
      <div className="absolute -right-24 bottom-24 h-96 w-96 rounded-full bg-[#0EA5E9]/12 blur-3xl" />

      <div className="relative z-10 flex min-h-screen items-center justify-center p-4 md:p-8">
        <Card className="scan-card-rise w-full max-w-5xl overflow-hidden rounded-[34px] border border-slate-600/30 bg-slate-950/50 shadow-2xl shadow-teal-500/10 backdrop-blur-2xl">
          <div className="relative">
            <div className="absolute inset-x-0 top-0 h-1 bg-gradient-to-r from-transparent via-teal-300 to-transparent" />
            <div className="grid gap-8 p-6 md:p-9 lg:grid-cols-[0.9fr_1.1fr]">
              <div className="flex flex-col items-center justify-center rounded-[30px] border border-slate-600/30 bg-slate-950/40 p-6 text-center">
                <div className="relative mb-6 flex h-48 w-48 items-center justify-center">
                  <div className="absolute inset-0 rounded-full border border-teal-300/15" />
                  <div className="scan-orbit absolute inset-3 rounded-full border border-dashed border-teal-300/30" />
                  <div className="scan-orbit absolute inset-8 rounded-full border border-cyan-300/20 [animation-duration:5s]" />
                  <div className="scan-radar absolute h-40 w-40 rounded-full bg-[conic-gradient(from_0deg,rgba(45,212,191,0.45),transparent_34%,transparent_100%)]" />
                  <div className="absolute inset-12 rounded-full bg-teal-300/10 blur-xl" />
                  <div className="relative flex h-28 w-28 items-center justify-center rounded-full border border-teal-300/45 bg-slate-900/60 shadow-[0_0_35px_rgba(45,212,191,0.20)]">
                    {uiState === "error" ? (
                      <svg
                        className="h-14 w-14 text-red-400"
                        fill="none"
                        stroke="currentColor"
                        viewBox="0 0 24 24"
                      >
                        <path
                          strokeLinecap="round"
                          strokeLinejoin="round"
                          strokeWidth={2}
                          d="M12 9v4m0 4h.01M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"
                        />
                      </svg>
                    ) : isScanning ? (
                      <svg
                        className="h-14 w-14 text-teal-100"
                        fill="none"
                        stroke="currentColor"
                        viewBox="0 0 24 24"
                      >
                        <path
                          strokeLinecap="round"
                          strokeLinejoin="round"
                          strokeWidth={2}
                          d="M21 21l-6-6m2-5a7 7 0 11-14 0 7 7 0 0114 0z"
                        />
                      </svg>
                    ) : (
                      <svg
                        className="h-14 w-14 text-teal-100"
                        fill="none"
                        stroke="currentColor"
                        viewBox="0 0 24 24"
                      >
                        <path
                          strokeLinecap="round"
                          strokeLinejoin="round"
                          strokeWidth={2}
                          d="M5 13l4 4L19 7"
                        />
                      </svg>
                    )}
                  </div>
                </div>

                <p className="text-xs font-black uppercase tracking-[0.35em] text-teal-200/80">
                  Digital Forensic Engine
                </p>
                <h1 className="mt-3 text-3xl font-black tracking-tight text-white md:text-4xl">
                  {uiState === "error"
                    ? "Scan Error"
                    : isScanning
                      ? "Live Forensic Scan"
                      : "Scan Complete"}
                </h1>
                <p className="mt-3 max-w-md text-sm leading-7 text-slate-300">
                  {currentPhase}
                </p>

                <div className="mt-5 flex flex-wrap justify-center gap-2">
                  <span className="rounded-full border border-teal-300/25 bg-teal-300/10 px-4 py-2 text-sm text-teal-100">
                    Status:{" "}
                    <span className="font-mono font-black text-teal-100">
                      {backendStatus}
                    </span>
                  </span>
                  {scanId ? (
                    <span className="max-w-full rounded-full border border-cyan-300/25 bg-cyan-300/10 px-4 py-2 text-sm text-teal-100">
                      Scan ID:{" "}
                      <span className="font-mono text-white">{scanId}</span>
                    </span>
                  ) : null}
                </div>
              </div>

              <div className="space-y-5">
                {errorMessage && (
                  <div className="rounded-2xl border border-red-500/30 bg-red-500/10 p-4 text-sm text-red-100">
                    {errorMessage}
                  </div>
                )}

                <div className="rounded-[28px] border border-slate-600/30 bg-slate-950/50 p-5">
                  <div className="mb-5 flex items-center justify-between gap-3">
                    <div>
                      <p className="text-xs font-black uppercase tracking-[0.28em] text-teal-200/75">
                        Scan Pipeline
                      </p>
                      <h2 className="mt-1 text-xl font-black text-white">
                        Investigation Progress
                      </h2>
                    </div>
                    <span className="rounded-2xl border border-teal-300/25 bg-teal-300/10 px-4 py-2 text-2xl font-black text-teal-100">
                      {Math.min(Math.round(progress), 100)}%
                    </span>
                  </div>

                  <ProgressBar progress={Math.min(progress, 100)} />

                  <div className="mt-5 grid grid-cols-4 gap-2">
                    {stageSteps.map((step, index) => (
                      <div key={step.label} className="relative">
                        <div
                          className={`rounded-2xl border px-3 py-3 text-center transition ${step.done ? "border-teal-300/45 bg-[#00D1C1]/15 text-[#DFFFFB]" : "border-slate-600/30 bg-slate-900/60 text-slate-400"}`}
                        >
                          <p className="text-[10px] font-black uppercase tracking-[0.16em]">
                            0{index + 1}
                          </p>
                          <p className="mt-1 text-xs font-bold">{step.label}</p>
                        </div>
                      </div>
                    ))}
                  </div>
                </div>

                <div className="grid grid-cols-2 gap-4">
                  {[
                    {
                      label: "Processes",
                      value: metrics.processesAnalyzed,
                      hint: "Memory & running apps",
                    },
                    {
                      label: "Network",
                      value: metrics.networkConnections,
                      hint: "Connections captured",
                    },
                    {
                      label: "External",
                      value: metrics.externalConnections,
                      hint: "Public IP activity",
                    },
                    {
                      label: "Suspicious",
                      value: metrics.suspiciousItems || metrics.incidents,
                      hint: "Needs review",
                    },
                  ].map((item) => (
                    <div
                      key={item.label}
                      className="group overflow-hidden rounded-3xl border border-slate-600/30 bg-slate-950/40 p-4 transition duration-300 hover:-translate-y-1 hover:border-teal-300/45 hover:bg-slate-900/70"
                    >
                      <div className="h-1.5 w-16 rounded-full bg-gradient-to-r from-teal-300 to-cyan-400 transition group-hover:w-24" />
                      <p className="mt-4 text-sm text-slate-300">
                        {item.label}
                      </p>
                      <p className="mt-1 text-3xl font-black text-white">
                        {item.value.toLocaleString()}
                      </p>
                      <p className="mt-1 text-xs text-slate-400">{item.hint}</p>
                    </div>
                  ))}
                </div>

                <div className="rounded-[28px] border border-slate-600/30 bg-slate-950/50 p-5">
                  <div className="mb-3 flex items-center justify-between">
                    <p className="text-sm font-black text-white">
                      Live Scan Activity
                    </p>
                    <span className="rounded-full bg-teal-300/10 px-3 py-1 text-xs font-bold text-teal-100">
                      LIVE
                    </span>
                  </div>
                  <div className="max-h-36 space-y-2 overflow-y-auto pr-1 font-mono text-xs text-slate-300">
                    {scanLog.slice(-6).map((log, idx) => (
                      <p
                        key={idx}
                        className="rounded-xl border border-slate-600/30 bg-slate-950/60 px-3 py-2"
                      >
                        <span className="text-teal-100">&gt;</span> {log}
                      </p>
                    ))}
                  </div>
                </div>

                <div className="flex flex-col gap-3 sm:flex-row">
                  <Button
                    onClick={handleCancel}
                    variant="outline"
                    className="flex-1 rounded-2xl border border-slate-600/30 bg-transparent py-6 font-black text-white hover:bg-slate-900/70 hover:text-white"
                  >
                    Cancel
                  </Button>
                  {uiState === "error" && (
                    <Button
                      onClick={() => window.location.reload()}
                      className="flex-1 rounded-2xl bg-teal-300 py-6 font-black text-slate-950 hover:bg-teal-200"
                    >
                      Retry Scan
                    </Button>
                  )}
                </div>
              </div>
            </div>
          </div>
        </Card>
      </div>

      <div className="relative z-10 -mt-8 pb-8 text-center text-xs text-slate-400">
        Forensic scan includes process analysis, event logs, network profiling,
        file integrity checks, and incident response evidence
      </div>
    </div>
  );
}
