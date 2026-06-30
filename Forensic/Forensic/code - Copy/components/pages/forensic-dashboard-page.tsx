// @ts-nocheck
"use client";

import { useEffect, useMemo, useState } from "react";
import {
    getScanHistory,
    getScanHistoryDetail,
    saveScanReport,
} from "@/lib/api";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";

type RiskLevel = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
type TabId = "dashboard" | "report" | "cases";

type AnyRecord = Record<string, any>;

const DFIR_API_BASE = (process.env.NEXT_PUBLIC_DFIR_API_URL || "http://127.0.0.1:8000").replace(/\/$/, "");

interface ScanResults {
    scanId?: string;
    status?: string;
    phase?: string;
    progress?: number;
    startedAt?: string;
    completedAt?: string;
    scanDate?: string;
    severity?: string;
    processesAnalyzed?: number;
    eventLogsScanned?: number;
    filesExamined?: number;
    suspiciousItems?: number;
    summary?: any;
    analysis?: any;
    analyzeResponse?: any;
    reportJson?: any;
    reportText?: any;
    topSuspiciousProcesses?: any;
    topExternalConnections?: any;
    topSuspiciousFiles?: any;
    topIncidents?: any;
    investigationContext?: any;
    isRealScan?: boolean;
    metadataOnly?: boolean;
}

interface ScanHistoryItem extends ScanResults {
    id?: string;
    title?: string;
    issue?: string;
    hasSummary?: boolean;
    hasAnalysis?: boolean;
    hasReport?: boolean;
    reportGenerated?: boolean;
    raw?: AnyRecord;
}

interface ScannerItem {
    key: string;
    label: string;
    description: string;
}

interface ScannerSection {
    id: string;
    label: string;
    description: string;
    color: string;
    items: ScannerItem[];
}

function asRecord(value: unknown): AnyRecord {
    return value && typeof value === "object" && !Array.isArray(value)
        ? (value as AnyRecord)
        : {};
}

function asArray(value: unknown): any[] {
    if (Array.isArray(value)) return value;
    if (value && typeof value === "object") {
        const record = value as AnyRecord;
        if (Array.isArray(record.items)) return record.items;
        if (Array.isArray(record.data)) return record.data;
        if (Array.isArray(record.results)) return record.results;
        if (Array.isArray(record.scans)) return record.scans;
        if (Array.isArray(record.history)) return record.history;
    }
    return [];
}

function parseMaybeJson(value: unknown): unknown {
    if (!value) return undefined;
    if (typeof value === "object") return value;
    if (typeof value !== "string") return undefined;
    const trimmed = value.trim();
    if (!trimmed) return undefined;
    try {
        return JSON.parse(trimmed);
    } catch {
        return undefined;
    }
}

function normalizeText(value: unknown): string {
    if (value == null || value === "") return "";
    if (typeof value === "string") return value;
    if (typeof value === "number" || typeof value === "boolean")
        return String(value);
    try {
        return JSON.stringify(value, null, 2);
    } catch {
        return String(value);
    }
}

function readString(source: AnyRecord, keys: string[], fallback = "") {
    for (const key of keys) {
        const value = source[key];
        if (typeof value === "string" && value.trim()) return value;
        if (typeof value === "number" || typeof value === "boolean")
            return String(value);
    }
    return fallback;
}

function readNumber(source: AnyRecord, keys: string[], fallback = 0) {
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

function valueCount(value: unknown): number {
    if (Array.isArray(value)) return value.length;
    if (typeof value === "string") return value.trim() ? 1 : 0;
    if (value && typeof value === "object")
        return Object.keys(value as AnyRecord).length ? 1 : 0;
    return 0;
}

function hasValue(value: unknown) {
    return valueCount(value) > 0;
}

function firstAvailable(sources: AnyRecord[], keys: string[]): unknown {
    for (const source of sources) {
        for (const key of keys) {
            if (hasValue(source[key])) return source[key];
        }
    }
    return undefined;
}

function titleCase(value: string) {
    return value
        .replace(/([A-Z])/g, " $1")
        .replace(/[_-]+/g, " ")
        .replace(/\s+/g, " ")
        .trim()
        .replace(/^./, (char) => char.toUpperCase());
}

function riskFromValue(value: unknown): RiskLevel | null {
    const text = normalizeText(value).toUpperCase();
    if (text.includes("CRITICAL")) return "CRITICAL";
    if (text.includes("HIGH")) return "HIGH";
    if (text.includes("MEDIUM")) return "MEDIUM";
    if (text.includes("LOW")) return "LOW";
    return null;
}

function collectRiskRecords(
    value: unknown,
    output: AnyRecord[] = [],
): AnyRecord[] {
    if (!value) return output;
    if (Array.isArray(value)) {
        value.forEach((item) => collectRiskRecords(item, output));
        return output;
    }
    if (typeof value !== "object") return output;
    const record = value as AnyRecord;
    if (record.risk_level || record.riskLevel || record.severity || record.status)
        output.push(record);
    Object.values(record).forEach((child) => {
        if (Array.isArray(child)) collectRiskRecords(child, output);
    });
    return output;
}

function formatDate(value?: string) {
    if (!value) return "Not provided";
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return value;
    return date.toLocaleString();
}

function shortId(value?: string) {
    if (!value) return "No Scan ID";
    return value.length > 18
        ? `${value.slice(0, 8)}...${value.slice(-6)}`
        : value;
}


function findNestedValue(value: unknown, keys: string[], depth = 0): unknown {
    if (!value || depth > 5) return undefined;
    if (Array.isArray(value)) {
        for (const item of value.slice(0, 8)) {
            const found = findNestedValue(item, keys, depth + 1);
            if (hasValue(found)) return found;
        }
        return undefined;
    }
    if (typeof value !== "object") return undefined;
    const record = value as AnyRecord;
    for (const key of keys) {
        if (hasValue(record[key])) return record[key];
    }
    for (const child of Object.values(record)) {
        if (child && typeof child === "object") {
            const found = findNestedValue(child, keys, depth + 1);
            if (hasValue(found)) return found;
        }
    }
    return undefined;
}

function readNestedString(sources: AnyRecord[], keys: string[], fallback = "Not returned") {
    for (const source of sources) {
        const direct = readString(source, keys, "");
        if (direct) return direct;
        const nested = findNestedValue(source, keys);
        if (typeof nested === "string" && nested.trim()) return nested;
        if (typeof nested === "number" || typeof nested === "boolean") return String(nested);
    }
    return fallback;
}

function formatDuration(start?: string, end?: string) {
    if (!start || !end) return "Not returned";
    const startDate = new Date(start);
    const endDate = new Date(end);
    if (Number.isNaN(startDate.getTime()) || Number.isNaN(endDate.getTime())) return "Not returned";
    const seconds = Math.max(0, Math.round((endDate.getTime() - startDate.getTime()) / 1000));
    const minutes = Math.floor(seconds / 60);
    const rest = seconds % 60;
    return minutes > 0 ? `${minutes}m ${rest}s` : `${rest}s`;
}


function splitWindowsAccount(value: string) {
    const cleaned = (value || "").trim();
    if (!cleaned) return { device: "", user: "" };
    const slash = cleaned.includes("\\") ? "\\" : cleaned.includes("/") ? "/" : "";
    if (!slash) return { device: "", user: cleaned };
    const parts = cleaned.split(slash).filter(Boolean);
    if (parts.length >= 2) {
        return {
            device: parts[0].trim(),
            user: parts.slice(1).join(slash).trim(),
        };
    }
    return { device: "", user: cleaned };
}

function browserWindowsLabel() {
    if (typeof navigator === "undefined") return "Windows endpoint";
    const ua = navigator.userAgent || "";
    const platform = (navigator as any).userAgentData?.platform || navigator.platform || "";
    const text = `${ua} ${platform}`.toLowerCase();
    if (text.includes("windows nt 10") || text.includes("win32") || text.includes("win64")) return "Windows 10/11 endpoint";
    if (text.includes("windows")) return "Windows endpoint";
    return "Windows endpoint";
}

function friendlyFallback(value: string, fallback: string) {
    const cleaned = (value || "").trim();
    if (!cleaned || cleaned === "Not returned" || cleaned === "Not provided") return fallback;
    return cleaned;
}

function readDeviceField(sources: AnyRecord[], keys: string[], fallback = "Not returned by agent") {
    const value = readNestedString(sources, keys, "");
    return value && value.trim() ? value : fallback;
}

function buildHeroDeviceFields(scanResults: ScanResults | null, scannerData: AnyRecord, sources: AnyRecord[]) {
    const root = asRecord(scanResults);
    const allSources = [
        asRecord(root.deviceInfo || root.device_info),
        asRecord(asRecord(root.summary).deviceInfo || asRecord(root.summary).device_info),
        asRecord(asRecord(root.raw).deviceInfo || asRecord(root.raw).device_info),
        asRecord(asRecord(asRecord(root.raw).rawResults).device_info || asRecord(asRecord(root.raw).rawResults).deviceInfo),
        scannerData,
        ...sources,
    ];

    const fullUser = readDeviceField(allSources, ["fullUser", "full_user", "userFullName", "accountFullName"], "");
    const username = readDeviceField(allSources, ["username", "userName", "user", "currentUser", "account"], "");
    const domain = readDeviceField(allSources, ["userDomain", "user_domain", "domain"], "");
    const accountParts = splitWindowsAccount(fullUser || username);

    const deviceName = readDeviceField(
        allSources,
        ["deviceName", "device_name", "hostname", "host", "computerName", "computer_name", "computer", "machineName", "machine_name", "machine"],
    );
    const userName = accountParts.user || username || fullUser || "Not returned by agent";
    const osName = readDeviceField(allSources, ["os", "osName", "os_name", "operatingSystem", "operating_system", "caption"], "Not returned by agent");
    const osVersion = readDeviceField(allSources, ["osVersion", "os_version", "windowsVersion", "windows_version", "version"], "");
    const osBuild = readDeviceField(allSources, ["osBuild", "os_build", "build", "buildNumber", "build_number"], "");
    const architecture = readDeviceField(allSources, ["architecture", "arch", "machineArchitecture"], "");
    const scanMode = readDeviceField(allSources, ["scanMode", "scan_mode", "mode", "profile"], "Not returned by agent");
    const readOnly = readDeviceField(allSources, ["readOnlyMode", "read_only_mode", "readOnly", "readonly"], "Not returned by agent");
    const startedAt = readDeviceField(allSources, ["startedAt", "started_at", "startTime", "start_time", "scanStartedAt", "scan_started_at"], "");
    const completedAt = readDeviceField(allSources, ["completedAt", "completed_at", "completedTime", "completed_time", "scanCompletedAt", "scan_completed_at", "scanDate"], "");
    const durationText = readDeviceField(allSources, ["durationText", "duration_text", "scanDuration", "scan_duration", "duration", "elapsedTime", "elapsed_time"], "");
    const durationSeconds = readDeviceField(allSources, ["durationSeconds", "duration_seconds", "elapsedSeconds", "elapsed_seconds"], "");

    const osParts = [osName, osVersion, osBuild ? `Build ${osBuild}` : "", architecture]
        .filter((part) => part && part !== "Not returned by agent");
    const startedValue = startedAt ? formatDate(startedAt) : "Not returned by agent";
    const completedValue = completedAt ? formatDate(completedAt) : "Not returned by agent";
    const durationValue = durationText || (durationSeconds ? `${durationSeconds}s` : "Not returned by agent");

    return {
        deviceName,
        deviceType: "Windows endpoint",
        osValue: osParts.length ? osParts.join(" | ") : "Not returned by agent",
        userName,
        userDomain: domain || accountParts.device || "Not returned by agent",
        scanMode,
        readOnly,
        startedValue,
        completedValue,
        durationValue,
    };
}

function DeviceScanDetailsCard({
    scanResults,
    scannerData,
    sources,
    status,
    scanId,
}: {
    scanResults: ScanResults | null;
    scannerData: AnyRecord;
    sources: AnyRecord[];
    status: string;
    scanId: string;
}) {
    const root = asRecord(scanResults);
    const progress = readNumber(root, ["progress"], readNumber(asRecord(root.summary), ["progress"], 0));
    const heroFields = buildHeroDeviceFields(scanResults, scannerData, sources);

    const details = [
        {
            label: "Device Name",
            value: heroFields.deviceName,
            hint: "Machine name inferred from scan/user context when the agent does not return hostname",
        },
        {
            label: "Device Type",
            value: heroFields.deviceType,
            hint: "Device category or platform",
        },
        {
            label: "Operating System",
            value: heroFields.osValue,
            hint: "Returned by the agent or inferred from the browser platform",
        },
        {
            label: "User / Account",
            value: heroFields.userName,
            hint: "User/account active during the scan",
        },
        {
            label: "Scan Mode",
            value: heroFields.scanMode,
            hint: "Quick / Full mode when returned; default quick if not supplied",
        },
        {
            label: "Read-only Mode",
            value: heroFields.readOnly,
            hint: "Whether the scan ran without direct changes",
        },
        {
            label: "Started At",
            value: heroFields.startedValue,
            hint: "Scan start time or inferred scan session timing",
        },
        {
            label: "Completed At",
            value: heroFields.completedValue,
            hint: "Scan completion time",
        },
        {
            label: "Duration",
            value: heroFields.durationValue,
            hint: "Approximate scan duration",
        },
    ];

    return (
        <Card className="rounded-3xl border border-[#00D1C1]/22 bg-[#061722]/72 p-5 shadow-[0_22px_70px_rgba(0,209,193,0.10)]">
            <div className="flex items-start justify-between gap-4">
                <div>
                    <p className="text-xs font-black uppercase tracking-[0.28em] text-[#B9FFFA]">Device Scan Details</p>
                    <h3 className="mt-2 text-2xl font-black text-white">Scanned machine profile</h3>
                    <p className="mt-2 text-sm leading-6 text-[#9BBFC0]">
                        Device and scan metadata used by the AI report writer.
                    </p>
                </div>
                <div className="rounded-2xl border border-[#00D1C1]/25 bg-[#00D1C1]/10 px-4 py-3 text-center">
                    <p className="text-2xl font-black text-white">{progress || 100}%</p>
                    <p className="text-[10px] font-black uppercase tracking-[0.22em] text-[#B9FFFA]/75">Progress</p>
                </div>
            </div>

            <div className="mt-4 grid gap-3 sm:grid-cols-2">
                <div className="rounded-2xl border border-[#00D1C1]/14 bg-black/22 p-3 sm:col-span-2">
                    <p className="text-[10px] font-black uppercase tracking-[0.22em] text-[#7FA8AA]">Scan Identity</p>
                    <div className="mt-2 flex flex-wrap gap-2 text-sm">
                        <span className="rounded-full border border-[#00D1C1]/20 bg-[#00D1C1]/8 px-3 py-1 font-bold text-[#E6FFFF]">Status: {status}</span>
                        <span className="rounded-full border border-[#00D1C1]/20 bg-[#00D1C1]/8 px-3 py-1 font-bold text-[#E6FFFF]">Scan ID: {shortId(scanId)}</span>
                    </div>
                </div>

                {details.map((detail) => (
                    <div key={detail.label} className="rounded-2xl border border-[#00D1C1]/14 bg-[#081A24]/80 p-3">
                        <p className="text-[10px] font-black uppercase tracking-[0.22em] text-[#7FA8AA]">{detail.label}</p>
                        <p className="mt-1 break-words text-sm font-black text-[#E6FFFF]">{detail.value}</p>
                        <p className="mt-1 text-[11px] leading-5 text-[#7FA8AA]">{detail.hint}</p>
                    </div>
                ))}
            </div>
        </Card>
    );
}


function DeviceScanDetailsPills({
    scanResults,
    scannerData,
    sources,
}: {
    scanResults: ScanResults | null;
    scannerData: AnyRecord;
    sources: AnyRecord[];
}) {
    const heroFields = buildHeroDeviceFields(scanResults, scannerData, sources);

    const pills = [
        {
            label: "Device",
            value: heroFields.deviceName,
        },
        {
            label: "Type",
            value: heroFields.deviceType,
        },
        {
            label: "OS",
            value: heroFields.osValue,
        },
        {
            label: "User",
            value: heroFields.userName,
        },
        {
            label: "Mode",
            value: heroFields.scanMode,
        },
        {
            label: "Read-only",
            value: heroFields.readOnly,
        },
        {
            label: "Started",
            value: heroFields.startedValue,
        },
        {
            label: "Duration",
            value: heroFields.durationValue,
        },
    ];

    return (
        <div className="mt-4 flex flex-wrap gap-3 text-sm">
            {pills.map((pill) => (
                <span
                    key={pill.label}
                    className="rounded-full border border-[#00D1C1]/30 bg-[#00D1C1]/10 px-4 py-2 font-bold text-[#E6FFFF]"
                >
                    {pill.label}: {pill.value}
                </span>
            ))}
        </div>
    );
}

const SCANNER_SECTIONS: ScannerSection[] = [
    {
        id: "needsReview",
        label: "Needs Review",
        description: "Suspicious evidence that needs investigator attention.",
        color: "from-rose-500 to-red-600",
        items: [
            {
                key: "suspiciousProcesses",
                label: "Suspicious Processes",
                description:
                    "Processes with dangerous names, paths, behavior, or command lines.",
            },
            {
                key: "topSuspiciousProcesses",
                label: "Top Suspicious Processes",
                description:
                    "Highest priority process findings returned by the scanner.",
            },
            {
                key: "processBehaviorAnalysis",
                label: "Process Behavior Analysis",
                description:
                    "Behavior scores, suspicion reasons, parent process, resource usage, and attack-chain hints.",
            },
            {
                key: "attackChains",
                label: "Attack Chains",
                description:
                    "Parent-child execution chains reconstructed from process evidence.",
            },
            {
                key: "suspiciousConnections",
                label: "Suspicious Connections",
                description: "Network connections using suspicious ports or behaviors.",
            },
            {
                key: "suspiciousFiles",
                label: "Suspicious Files",
                description:
                    "Files with suspicious extensions, paths, hashes, or strings.",
            },
            {
                key: "topSuspiciousFiles",
                label: "Top Suspicious Files",
                description: "Important suspicious file evidence from the summary.",
            },
            {
                key: "suspiciousRegistry",
                label: "Suspicious Registry",
                description:
                    "Registry entries that may be persistence or malware artifacts.",
            },
            {
                key: "suspiciousTasks",
                label: "Suspicious Tasks",
                description:
                    "Scheduled tasks that may run scripts or suspicious commands.",
            },
            {
                key: "services",
                label: "All Services",
                description: "Windows services collected from the device.",
            },
            {
                key: "suspiciousServices",
                label: "Suspicious Services",
                description: "Windows services with risky names, paths, or binaries.",
            },
            {
                key: "suspiciousStartups",
                label: "Suspicious Startups",
                description: "Startup folder entries that may survive reboot.",
            },
            {
                key: "suspiciousUsers",
                label: "Suspicious Users",
                description: "Local accounts with weak or suspicious properties.",
            },
            {
                key: "suspiciousDlls",
                label: "Suspicious DLLs",
                description:
                    "DLL hijack indicators and recently modified suspicious DLLs.",
            },
        ],
    },
    {
        id: "incidentResponse",
        label: "Incident & Response Center",
        description: "Hash analysis, incidents, quarantine, recovery, postmortem, and investigation outcome.",
        color: "from-slate-300 to-sky-500",
        items: [
            {
                key: "hashThreatAnalysis",
                label: "Hash Threat Analysis",
                description: "Files or hashes that require threat intelligence review.",
            },
            {
                key: "evidenceHashes",
                label: "Evidence Hashes",
                description: "Raw file hashes and file identity evidence collected by the cyber agent.",
            },
            {
                key: "signatureChecks",
                label: "Digital Signature Checks",
                description: "Publisher and Microsoft signature verification evidence used to reduce false positives.",
            },
            {
                key: "incidents",
                label: "Incidents",
                description: "Security incidents created from the device evidence.",
            },
            {
                key: "topIncidents",
                label: "Top Incidents",
                description: "Highest priority incidents returned by the scanner.",
            },
            {
                key: "correlatedIncidents",
                label: "Correlated Incidents",
                description: "Related evidence linked into an attack story.",
            },
            {
                key: "simpleIncidents",
                label: "Simple Incidents",
                description: "Basic incidents built from normalized evidence.",
            },
            {
                key: "normalizedEvidence",
                label: "Normalized Evidence",
                description: "Unified evidence format generated by the scanner.",
            },
            {
                key: "quarantine",
                label: "Quarantine",
                description: "Files or processes isolated by the DFIR tool.",
            },
            {
                key: "quarantineResults",
                label: "Quarantine Results",
                description: "Detailed quarantine actions and outcomes.",
            },
            {
                key: "quarantinedFiles",
                label: "Quarantined Files",
                description: "Files moved or prepared for quarantine.",
            },
            {
                key: "recovery",
                label: "Recovery",
                description: "Cleanup and integrity verification results.",
            },
            {
                key: "recoveryResults",
                label: "Recovery Results",
                description: "Detailed recovery manager output.",
            },
            {
                key: "postmortem",
                label: "Postmortem",
                description: "Timeline, root cause, lessons learned, and recommendations.",
            },
            {
                key: "postmortemReport",
                label: "Postmortem Report",
                description: "Generated postmortem report object.",
            },
            {
                key: "timeline",
                label: "Timeline",
                description: "Timeline events collected during investigation.",
            },
            {
                key: "incidentSummary",
                label: "Incident Summary",
                description: "Professional incident summary created by the DFIR engine.",
            },
        ],
    },
    {
        id: "network",
        label: "Network & Internet",
        description: "Internet connections, ports, DNS, and firewall evidence.",
        color: "from-cyan-400 to-blue-500",
        items: [
            {
                key: "networkConnections",
                label: "Network Connections",
                description: "All captured local and remote network connections.",
            },
            {
                key: "externalConnections",
                label: "External Connections",
                description: "Connections to public internet IP addresses.",
            },
            {
                key: "topExternalConnections",
                label: "Top External Connections",
                description: "Important external connections from scan summary.",
            },
            {
                key: "listeningPorts",
                label: "Listening Ports",
                description: "Open local ports waiting for inbound connections.",
            },
            {
                key: "dnsCache",
                label: "DNS Cache",
                description: "DNS entries and suspicious domain lookups.",
            },
            {
                key: "firewallStatus",
                label: "Firewall Status",
                description: "Windows Firewall profile status.",
            },
            {
                key: "firewallRules",
                label: "Firewall Rules",
                description: "Enabled firewall rules and suspicious permissive rules.",
            },
        ],
    },
    {
        id: "system",
        label: "System Activity",
        description: "Processes, users, event logs, and PowerShell activity.",
        color: "from-violet-400 to-purple-600",
        items: [
            {
                key: "dataCollection",
                label: "Raw Data Collection",
                description: "Original collected evidence before analysis and correlation.",
            },
            {
                key: "baseline",
                label: "Baseline Comparison",
                description: "Known-normal process baseline used to identify new or unusual processes.",
            },
            {
                key: "processes",
                label: "Processes",
                description: "Running processes collected from the machine.",
            },
            {
                key: "runningProcessesRaw",
                label: "Running Processes Raw",
                description: "All process records collected before filtering, scoring, or suspicious classification.",
            },
            {
                key: "processRelationships",
                label: "Process Relationships",
                description: "Parent-child process relationships and chains.",
            },
            {
                key: "parentChildRelationships",
                label: "Parent Child Relationships",
                description: "Suspicious parent/child execution patterns.",
            },
            {
                key: "securityEvents",
                label: "Security Events",
                description: "Windows Security log events such as logons and services.",
            },
            {
                key: "powershellEvents",
                label: "PowerShell Events",
                description: "PowerShell ScriptBlock and suspicious command activity.",
            },
            {
                key: "eventLogs",
                label: "Event Logs",
                description: "Event log data captured by the scanner.",
            },
            {
                key: "localUsers",
                label: "Local Users",
                description: "Local Windows accounts found on the device.",
            },
            {
                key: "adminUsers",
                label: "Admin Users",
                description: "Members of the local Administrators group.",
            },
        ],
    },
    {
        id: "persistence",
        label: "Persistence & Startup",
        description:
            "Autoruns, services, WMI, browser, prefetch, and hosts persistence.",
        color: "from-amber-400 to-orange-600",
        items: [
            {
                key: "registryAutoruns",
                label: "Registry Autoruns",
                description: "Run and RunOnce registry startup entries.",
            },
            {
                key: "registryServices",
                label: "Registry Services",
                description: "Service registry entries and image paths.",
            },
            {
                key: "scheduledTasks",
                label: "Scheduled Tasks",
                description: "Windows scheduled tasks collected from the device.",
            },
            {
                key: "startupItems",
                label: "Startup Items",
                description: "Startup folder entries launched when the user signs in.",
            },
            {
                key: "wmiConsumers",
                label: "WMI Consumers",
                description: "WMI event consumers used for persistence.",
            },
            {
                key: "wmiFilters",
                label: "WMI Filters",
                description: "WMI filters that can trigger persistence actions.",
            },
            {
                key: "chromeExtensions",
                label: "Chrome Extensions",
                description: "Chrome extensions and risky permissions.",
            },
            {
                key: "prefetchFiles",
                label: "Prefetch Files",
                description: "Windows Prefetch execution artifacts.",
            },
            {
                key: "suspiciousPrefetch",
                label: "Suspicious Prefetch",
                description: "Prefetch files matching suspicious executable names.",
            },
            {
                key: "hostsEntries",
                label: "Hosts Entries",
                description: "Hosts file entries on the system.",
            },
            {
                key: "suspiciousHosts",
                label: "Suspicious Hosts",
                description: "Hosts entries blocking or redirecting security domains.",
            },
        ],
    },
    {
        id: "protection",
        label: "Protection & Response",
        description: "Defender, quarantine, recovery, postmortem, and reports.",
        color: "from-emerald-400 to-teal-600",
        items: [
            {
                key: "defenderStatus",
                label: "Defender Status",
                description: "Windows Defender protection state.",
            },
            {
                key: "defenderExclusions",
                label: "Defender Exclusions",
                description:
                    "Configured Defender exclusions that may reduce protection.",
            },
            {
                key: "antivirusStatus",
                label: "Antivirus Status",
                description: "Antivirus/Defender status from the scanner.",
            },
            {
                key: "aiSummary",
                label: "AI Summary",
                description: "AI analysis generated from the scan evidence.",
            },
            {
                key: "reportPath",
                label: "Report Path",
                description: "Report file path returned by the scanner.",
            },
            {
                key: "reportLocation",
                label: "Report Location",
                description: "Location of generated scanner report.",
            },
            {
                key: "quarantineDirectory",
                label: "Quarantine Directory",
                description: "Folder used by quarantine actions.",
            },
        ],
    },
];

const ALL_KNOWN_KEYS = new Set(
    SCANNER_SECTIONS.flatMap((section) => section.items.map((item) => item.key)),
);

function buildDataSources(scanResults: ScanResults | null): AnyRecord[] {
    const root = asRecord(scanResults);
    const summary = asRecord(root.summary);
    const summaryInner = asRecord(summary.summary);
    const reportJson = asRecord(root.reportJson);
    const reportInner = asRecord(reportJson.summary);
    const analysis = asRecord(root.analysis);
    const analyzeResponse = asRecord(root.analyzeResponse);
    const parsedReportText = asRecord(parseMaybeJson(root.reportText));
    const raw = asRecord(root.raw);
    const rawResults = asRecord(raw.rawResults);
    const rootAllFindings = asRecord(root.allFindings || root.all_findings);
    const summaryAllFindings = asRecord(summary.allFindings || summary.all_findings);
    const reportAllFindings = asRecord(reportJson.allFindings || reportJson.all_findings);
    const analysisAllFindings = asRecord(analysis.allFindings || analysis.all_findings);
    const rawAllFindings = asRecord(raw.allFindings || raw.all_findings);
    const rawResultsAllFindings = asRecord(rawResults.allFindings || rawResults.all_findings);
    const rawPipeline = asRecord(raw.pipeline);
    const rootPipeline = asRecord(root.pipeline);
    const dataCollection = asRecord(
        rootPipeline["1_data_collection"] ||
        rawPipeline["1_data_collection"] ||
        root["1_data_collection"] ||
        raw["1_data_collection"],
    );
    const analysisPhaseRaw = asRecord(
        rootPipeline["2_analysis"] || rawPipeline["2_analysis"] || root["2_analysis"] || raw["2_analysis"],
    );
    const analysisPhase = hasValue(analysisPhaseRaw) ? { ...analysisPhaseRaw, _pipelinePhase: "2_analysis" } : {};
    const normalizationPhaseRaw = asRecord(
        rootPipeline["3_normalization"] || rawPipeline["3_normalization"] || root["3_normalization"] || raw["3_normalization"],
    );
    const normalizationPhase = hasValue(normalizationPhaseRaw) ? { ...normalizationPhaseRaw, _pipelinePhase: "3_normalization" } : {};
    const simpleIncidentsPhaseRaw = asRecord(
        rootPipeline["4_simple_incidents"] || rawPipeline["4_simple_incidents"] || root["4_simple_incidents"] || raw["4_simple_incidents"],
    );
    const simpleIncidentsPhase = hasValue(simpleIncidentsPhaseRaw) ? { ...simpleIncidentsPhaseRaw, _pipelinePhase: "4_simple_incidents" } : {};
    const correlationPhaseRaw = asRecord(
        rootPipeline["5_correlation"] || rawPipeline["5_correlation"] || root["5_correlation"] || raw["5_correlation"],
    );
    const correlationPhase = hasValue(correlationPhaseRaw) ? { ...correlationPhaseRaw, _pipelinePhase: "5_correlation" } : {};
    const quarantinePhaseRaw = asRecord(
        rootPipeline["6_quarantine"] || rawPipeline["6_quarantine"] || root["6_quarantine"] || raw["6_quarantine"],
    );
    const quarantinePhase = hasValue(quarantinePhaseRaw) ? { ...quarantinePhaseRaw, _pipelinePhase: "6_quarantine" } : {};
    const recoveryPhaseRaw = asRecord(
        rootPipeline["7_recovery"] || rawPipeline["7_recovery"] || root["7_recovery"] || raw["7_recovery"],
    );
    const recoveryPhase = hasValue(recoveryPhaseRaw) ? { ...recoveryPhaseRaw, _pipelinePhase: "7_recovery" } : {};
    const postmortemPhaseRaw = asRecord(
        rootPipeline["8_postmortem"] || rawPipeline["8_postmortem"] || root["8_postmortem"] || raw["8_postmortem"],
    );
    const postmortemPhase = hasValue(postmortemPhaseRaw) ? { ...postmortemPhaseRaw, _pipelinePhase: "8_postmortem" } : {};
    const aiSummaryPhaseRaw = asRecord(
        rootPipeline["9_ai_summary"] || rawPipeline["9_ai_summary"] || root["9_ai_summary"] || raw["9_ai_summary"],
    );
    const aiSummaryPhase = hasValue(aiSummaryPhaseRaw) ? { ...aiSummaryPhaseRaw, _pipelinePhase: "9_ai_summary" } : {};
    const advancedCandidates = [
        asRecord(root.advancedCyberFindings),
        asRecord(summary.advancedCyberFindings),
        asRecord(summaryInner.advancedCyberFindings),
        asRecord(reportJson.advancedCyberFindings),
        asRecord(reportInner.advancedCyberFindings),
        asRecord(analysis.advancedCyberFindings),
        asRecord(analyzeResponse.advancedCyberFindings),
        asRecord(raw.advancedCyberFindings),
        asRecord(dataCollection.advancedCyberFindings),
    ];
    const deviceCandidates = [
        asRecord(root.deviceInfo || root.device_info),
        asRecord(summary.deviceInfo || summary.device_info),
        asRecord(summaryInner.deviceInfo || summaryInner.device_info),
        asRecord(reportJson.deviceInfo || reportJson.device_info),
        asRecord(reportInner.deviceInfo || reportInner.device_info),
        asRecord(analysis.deviceInfo || analysis.device_info),
        asRecord(analyzeResponse.deviceInfo || analyzeResponse.device_info),
        asRecord(raw.deviceInfo || raw.device_info),
        asRecord(rawResults.device_info || rawResults.deviceInfo),
        asRecord(dataCollection.deviceInfo || dataCollection.device_info),
        ...advancedCandidates.map((candidate) => asRecord(candidate.deviceInfo || candidate.device_info)),
    ];

    return [
        root,
        ...deviceCandidates,
        summary,
        summaryInner,
        reportJson,
        reportInner,
        analysis,
        analyzeResponse,
        parsedReportText,
        raw,
        rawResults,
        rootPipeline,
        rawPipeline,
        dataCollection,
        analysisPhase,
        normalizationPhase,
        simpleIncidentsPhase,
        correlationPhase,
        quarantinePhase,
        recoveryPhase,
        postmortemPhase,
        aiSummaryPhase,
        rootAllFindings,
        summaryAllFindings,
        reportAllFindings,
        analysisAllFindings,
        rawAllFindings,
        rawResultsAllFindings,
        ...advancedCandidates,
    ];
}


function collectNamedRecords(value: unknown, keys: string[], output: AnyRecord[] = []): AnyRecord[] {
    if (!value) return output;
    if (Array.isArray(value)) {
        value.forEach((item) => collectNamedRecords(item, keys, output));
        return output;
    }
    if (typeof value !== "object") return output;
    const record = value as AnyRecord;
    if (keys.some((key) => hasValue(record[key]))) output.push(record);
    Object.values(record).forEach((child) => {
        if (Array.isArray(child)) collectNamedRecords(child, keys, output);
    });
    return output;
}

function buildAttackChainsFromScannerData(data: AnyRecord): AnyRecord[] {
    const sources = [
        data.processBehaviorAnalysis,
        data.suspiciousProcesses,
        data.topSuspiciousProcesses,
        data.runningProcessesRaw,
        data.processes,
        data.parentChildRelationships,
        data.processRelationships,
        data.incidents,
        data.normalizedEvidence,
        data.quarantineResults,
    ];

    const chains: AnyRecord[] = [];
    sources.forEach((source) => {
        collectNamedRecords(source, ["attack_chain", "attackChain", "parent_process", "parentProcess", "parentName", "parent_name"], chains);
    });

    const seen = new Set<string>();
    return chains
        .map((record, index) => {
            const chain = readString(record, ["attack_chain", "attackChain", "chain"], "");
            const parent = readString(record, ["parent_process", "parentProcess", "parentName", "parent_name"], "");
            const child = readString(record, ["name", "processName", "process_name", "image", "path", "exe"], "Unknown process");
            const title = chain || (parent ? `${parent} -> ${child}` : child);
            return {
                id: readString(record, ["id", "pid", "processId", "process_id"], `chain-${index + 1}`),
                process: child,
                parent: parent || "Not returned",
                chain: title,
                path: readString(record, ["path", "exe", "imagePath", "image_path", "commandLine", "command_line"], "Not returned"),
                risk: readString(record, ["risk_level", "riskLevel", "severity", "status"], "Needs review"),
                timestamp: pickRecordTime(record),
            };
        })
        .filter((item) => item.chain && !seen.has(item.chain) && seen.add(item.chain))
        .slice(0, 80);
}

function buildSignatureChecksFromScannerData(data: AnyRecord): AnyRecord[] {
    const records: AnyRecord[] = [];
    [data.suspiciousFiles, data.topSuspiciousFiles, data.evidenceHashes, data.hashThreatAnalysis, data.processBehaviorAnalysis, data.suspiciousProcesses].forEach((source) => {
        collectNamedRecords(source, ["signature", "signatureStatus", "signature_status", "signed", "verified", "signer", "publisher", "trusted"], records);
    });

    const seen = new Set<string>();
    return records
        .map((record, index) => {
            const path = readString(record, ["path", "file_path", "filePath", "exe", "imagePath", "image_path"], "Not returned");
            const signer = readString(record, ["signer", "publisher", "trustedPublisher", "trusted_publisher"], "Not returned");
            const signed = readString(record, ["signed", "verified", "trusted", "signatureStatus", "signature_status", "signature"], "Not returned");
            const key = `${path}|${signer}|${signed}`;
            return {
                id: readString(record, ["id", "hash", "sha256", "md5"], `signature-${index + 1}`),
                name: readString(record, ["name", "fileName", "file_name", "processName", "process_name"], "Signature evidence"),
                path,
                signer,
                status: signed,
                hash: readString(record, ["hash", "sha256", "md5", "file_hash", "fileHash"], "Not returned"),
            };
        })
        .filter((item) => !seen.has(`${item.path}|${item.signer}|${item.status}`) && seen.add(`${item.path}|${item.signer}|${item.status}`))
        .slice(0, 80);
}

function buildScannerData(scanResults: ScanResults | null) {
    const sources = buildDataSources(scanResults);
    const data: AnyRecord = {};

    const aliases: Record<string, string[]> = {
        suspiciousProcesses: ["suspiciousProcesses", "suspicious_processes"],
        topSuspiciousProcesses: ["topSuspiciousProcesses"],
        runningProcessesRaw: ["runningProcessesRaw", "running_processes_raw", "rawProcesses", "raw_processes"],
        processBehaviorAnalysis: ["processBehaviorAnalysis", "process_behavior_analysis", "behaviorAnalysis", "behavior_analysis", "processBehavior", "process_behavior"],
        attackChains: ["attackChains", "attack_chains", "processAttackChains", "process_attack_chains"],
        baseline: ["baseline", "baselineData", "baseline_data", "baselineProcesses", "baseline_processes"],
        systemInfo: ["systemInfo", "system_info", "deviceInfo", "device_info", "hostInfo", "host_info"],
        suspiciousConnections: ["suspiciousConnections", "suspicious_connections"],
        suspiciousFiles: ["suspiciousFiles", "suspicious_files"],
        topSuspiciousFiles: ["topSuspiciousFiles"],
        files: ["files", "fileRecords", "file_records", "scannedFiles", "scanned_files"],
        suspiciousRegistry: ["suspiciousRegistry", "suspicious_registry"],
        suspiciousTasks: ["suspiciousTasks", "suspicious_tasks"],
        services: ["services", "windowsServices", "windows_services"],
        suspiciousServices: ["suspiciousServices", "suspicious_services"],
        suspiciousStartups: ["suspiciousStartups", "suspicious_startups"],
        suspiciousUsers: [
            "suspiciousUsers",
            "suspicious_users",
            "suspiciousAccounts",
            "suspicious_accounts",
        ],
        suspiciousDlls: ["suspiciousDlls", "suspicious_dlls"],
        hashThreatAnalysis: [
            "hashThreatAnalysis",
            "hash_threat_analysis",
            "hashAnalysis",
            "hash_analysis",
            "suspiciousHashes",
            "suspicious_hashes",
        ],
        evidenceHashes: [
            "evidenceHashes",
            "evidence_hashes",
            "fileHashes",
            "file_hashes",
            "hashes",
        ],
        signatureChecks: [
            "signatureChecks",
            "signature_checks",
            "digitalSignatureChecks",
            "digital_signature_checks",
            "signatureAnalysis",
            "signature_analysis",
        ],
        incidents: ["incidents", "securityIncidents", "security_incidents"],
        topIncidents: ["topIncidents", "top_incidents"],
        correlatedIncidents: ["correlatedIncidents", "correlated_incidents"],
        simpleIncidents: ["simpleIncidents", "simple_incidents"],
        normalizedEvidence: ["normalizedEvidence", "normalized_evidence", "evidences", "evidence"],
        networkConnections: ["networkConnections", "network_connections"],
        externalConnections: ["externalConnections", "external_connections"],
        topExternalConnections: ["topExternalConnections"],
        listeningPorts: ["listeningPorts", "listening_ports"],
        dnsCache: ["dnsCache", "dns_cache"],
        firewallStatus: ["firewallStatus", "firewall_status"],
        firewallRules: ["firewallRules", "firewall_rules"],
        dataCollection: ["dataCollection", "data_collection", "raw_data", "1_data_collection"],
        processes: ["processes", "allProcesses", "processes_raw"],
        processRelationships: ["processRelationships", "process_relationships"],
        parentChildRelationships: [
            "parentChildRelationships",
            "parent_child_relationships",
        ],
        securityEvents: ["securityEvents", "security_events"],
        powershellEvents: ["powershellEvents", "powershell_events", "powerShellEvents", "powershell_logs"],
        eventLogs: ["eventLogs", "event_logs", "eventLogSummaries", "event_log_summaries"],
        localUsers: ["localUsers", "local_users"],
        adminUsers: ["adminUsers", "admin_users"],
        registryAutoruns: ["registryAutoruns", "registry_autoruns", "autoruns"],
        registryServices: ["registryServices", "registry_services"],
        scheduledTasks: ["scheduledTasks", "scheduled_tasks", "tasks"],
        startupItems: ["startupItems", "startup_items", "startupEntries", "startup_entries", "startups"],
        wmiConsumers: ["wmiConsumers", "wmi_consumers"],
        wmiFilters: ["wmiFilters", "wmi_filters"],
        chromeExtensions: ["chromeExtensions", "chrome_extensions"],
        prefetchFiles: ["prefetchFiles", "prefetch_files"],
        suspiciousPrefetch: ["suspiciousPrefetch", "suspicious_prefetch"],
        hostsEntries: ["hostsEntries", "hosts_entries"],
        suspiciousHosts: ["suspiciousHosts", "suspicious_hosts"],
        defenderStatus: ["defenderStatus", "defender_status"],
        defenderExclusions: ["defenderExclusions", "defender_exclusions"],
        antivirusStatus: ["antivirusStatus", "antivirus_status", "avStatus"],
        quarantine: ["quarantine", "quarantineData", "quarantine_data", "6_quarantine", "quarantine_phase"],
        quarantineResults: ["quarantineResults", "quarantine_results", "quarantine_result", "quarantine_actions", "items"],
        quarantinedFiles: ["quarantinedFiles", "quarantined_files"],
        recovery: ["recovery", "recoveryData", "recovery_data", "7_recovery", "recovery_phase"],
        recoveryResults: ["recoveryResults", "recovery_results", "recovery_result", "recovery_actions", "actions_taken"],
        postmortem: ["postmortem", "postMortem", "post_mortem", "8_postmortem", "postmortem_analysis"],
        postmortemReport: ["postmortemReport", "postmortem_report", "post_mortem_report"],
        timeline: ["timeline", "fullTimeline", "full_timeline", "timelineAnalysis", "timeline_analysis", "full_timeline", "timeline_events"],
        aiSummary: [
            "aiSummary",
            "ai_summary",
            "analysisText",
            "analysis",
            "modelOutput",
        ],
        incidentSummary: ["incidentSummary", "incident_summary", "9_ai_summary", "professional_summary"],
        reportPath: ["reportPath", "report_path"],
        reportLocation: ["reportLocation", "report_location"],
        quarantineDirectory: ["quarantineDirectory", "quarantine_directory"],
    };

    Object.entries(aliases).forEach(([key, keyAliases]) => {
        data[key] = firstAvailable(sources, keyAliases);
    });

    if (!hasValue(data.normalizedEvidence)) {
        const normalizationSource = sources.find((source) => source._pipelinePhase === "3_normalization");
        if (normalizationSource) data.normalizedEvidence = normalizationSource.items || normalizationSource;
    }
    if (!hasValue(data.simpleIncidents)) {
        const simpleSource = sources.find((source) => source._pipelinePhase === "4_simple_incidents");
        if (simpleSource) data.simpleIncidents = simpleSource.items || simpleSource;
    }
    if (!hasValue(data.incidents)) {
        const correlationSource = sources.find((source) => source._pipelinePhase === "5_correlation");
        if (correlationSource) data.incidents = correlationSource.items || correlationSource;
    }
    if (!hasValue(data.quarantineResults)) {
        const quarantineSource = sources.find((source) => source._pipelinePhase === "6_quarantine");
        if (quarantineSource) data.quarantineResults = quarantineSource.items || quarantineSource;
    }
    if (!hasValue(data.recoveryResults)) {
        const recoverySource = sources.find((source) => source._pipelinePhase === "7_recovery");
        if (recoverySource) data.recoveryResults = recoverySource.actions || recoverySource.actions_taken || recoverySource;
    }
    if (!hasValue(data.postmortem)) {
        const postmortemSource = sources.find((source) => source._pipelinePhase === "8_postmortem");
        if (postmortemSource) data.postmortem = postmortemSource;
    }
    if (!hasValue(data.incidentSummary)) {
        const aiSummarySource = sources.find((source) => source._pipelinePhase === "9_ai_summary");
        if (aiSummarySource) data.incidentSummary = aiSummarySource.professional_summary || aiSummarySource.summary || aiSummarySource;
    }
    if (!hasValue(data.processBehaviorAnalysis)) {
        const behaviorRecords: AnyRecord[] = [];
        [data.suspiciousProcesses, data.topSuspiciousProcesses, data.processes, data.runningProcessesRaw].forEach((source) => {
            collectNamedRecords(source, ["behavior_score", "behaviorScore", "score", "reasons", "reason", "risk_level", "riskLevel"], behaviorRecords);
        });
        if (behaviorRecords.length) data.processBehaviorAnalysis = behaviorRecords.slice(0, 100);
    }
    if (!hasValue(data.attackChains)) {
        data.attackChains = buildAttackChainsFromScannerData(data);
    }
    if (!hasValue(data.signatureChecks)) {
        data.signatureChecks = buildSignatureChecksFromScannerData(data);
    }
    if (!hasValue(data.runningProcessesRaw) && hasValue(data.processes)) {
        data.runningProcessesRaw = data.processes;
    }

    const other: AnyRecord = {};
    sources.forEach((source) => {
        Object.entries(source).forEach(([key, value]) => {
            const camelKey = key.replace(/_([a-z])/g, (_, char: string) =>
                char.toUpperCase(),
            );
            if (
                !ALL_KNOWN_KEYS.has(key) &&
                !ALL_KNOWN_KEYS.has(camelKey) &&
                hasValue(value)
            ) {
                if (!other[key]) other[key] = value;
            }
        });
    });

    data.otherScannerOutput = other;
    return data;
}

function calcRisk(scannerData: AnyRecord) {
    const counts: Record<RiskLevel, number> = {
        CRITICAL: 0,
        HIGH: 0,
        MEDIUM: 0,
        LOW: 0,
    };
    const records = collectRiskRecords(scannerData);

    records.forEach((record) => {
        const risk = riskFromValue(
            record.risk_level ?? record.riskLevel ?? record.severity ?? record.status,
        );
        if (risk) counts[risk] += 1;
    });

    return counts;
}

function getImportantTotal(scannerData: AnyRecord) {
    const keys = [
        "suspiciousProcesses",
        "topSuspiciousProcesses",
        "processBehaviorAnalysis",
        "attackChains",
        "suspiciousConnections",
        "suspiciousFiles",
        "topSuspiciousFiles",
        "suspiciousRegistry",
        "suspiciousTasks",
        "suspiciousServices",
        "suspiciousStartups",
        "suspiciousUsers",
        "suspiciousDlls",
        "hashThreatAnalysis",
        "evidenceHashes",
        "signatureChecks",
        "incidents",
        "topIncidents",
        "correlatedIncidents",
        "simpleIncidents",
    ];
    return keys.reduce<number>(
        (sum, key) => sum + valueCount(scannerData[key]),
        0,
    );
}


function sectionTotal(scannerData: AnyRecord, sectionId: string) {
    const section = SCANNER_SECTIONS.find((item) => item.id === sectionId);
    return section?.items.reduce<number>((sum, item) => sum + valueCount(scannerData[item.key]), 0) ?? 0;
}


function getNetworkConnectionRecords(scannerData: AnyRecord) {
    return Math.max(
        valueCount(scannerData.networkConnections),
        valueCount(scannerData.externalConnections),
        valueCount(scannerData.topExternalConnections),
        valueCount(scannerData.suspiciousConnections),
    );
}

function getExternalNetworkRecords(scannerData: AnyRecord) {
    return Math.max(
        valueCount(scannerData.externalConnections),
        valueCount(scannerData.topExternalConnections),
        valueCount(scannerData.suspiciousConnections),
    );
}

function getNetworkReviewRecords(scannerData: AnyRecord) {
    return Math.max(
        valueCount(scannerData.suspiciousConnections),
        valueCount(scannerData.topExternalConnections),
        valueCount(scannerData.externalConnections),
    );
}

function getNetworkSupportingRecords(scannerData: AnyRecord) {
    return (
        valueCount(scannerData.dnsCache) +
        valueCount(scannerData.listeningPorts) +
        valueCount(scannerData.firewallStatus) +
        valueCount(scannerData.firewallRules)
    );
}

function getNetworkEvidenceTotal(scannerData: AnyRecord) {
    return getNetworkConnectionRecords(scannerData) + getNetworkSupportingRecords(scannerData);
}

function moduleCountList(scannerData: AnyRecord) {
    return SCANNER_SECTIONS.flatMap((section) =>
        section.items.map((item) => ({
            ...item,
            sectionLabel: section.label,
            color: section.color,
            count: valueCount(scannerData[item.key]),
            value: scannerData[item.key],
        })),
    );
}

function getCaseVerdict(scannerData: AnyRecord, risk: Record<RiskLevel, number>) {
    const needsReview = getImportantTotal(scannerData);
    const quarantineCount = valueCount(scannerData.quarantine) + valueCount(scannerData.quarantineResults) + valueCount(scannerData.quarantinedFiles);
    if (risk.CRITICAL > 0) return "Critical evidence detected";
    if (risk.HIGH > 0) return "High risk evidence detected";
    if (quarantineCount > 0) return "Quarantine activity found";
    if (needsReview > 0) return "Review needed";
    return "No major risk detected";
}

function TablePreview({ value }: { value: unknown }) {
    const arr = asArray(value);
    const record = asRecord(value);

    if (arr.length > 0) {
        const rows = arr.slice(0, 6).map((item) => asRecord(item));
        const keys = Array.from(
            new Set(rows.flatMap((row) => Object.keys(row))),
        ).slice(0, 5);

        if (keys.length === 0) {
            return (
                <p className="text-sm text-[#B7D3D6]">
                    {arr.slice(0, 6).map(normalizeText).join(" • ")}
                </p>
            );
        }

        return (
            <div className="overflow-x-auto rounded-2xl border border-cyan-400/10">
                <table className="w-full min-w-[560px] text-left text-sm">
                    <thead className="bg-[#00D1C1]/10 text-[#E6FFFF]">
                        <tr>
                            {keys.map((key) => (
                                <th key={key} className="px-3 py-2 font-semibold">
                                    {titleCase(key)}
                                </th>
                            ))}
                        </tr>
                    </thead>
                    <tbody className="divide-y divide-cyan-400/10">
                        {rows.map((row, rowIndex) => (
                            <tr key={rowIndex} className="hover:bg-cyan-400/5">
                                {keys.map((key) => (
                                    <td
                                        key={key}
                                        className="max-w-[220px] truncate px-3 py-2 text-slate-200"
                                        title={normalizeText(row[key])}
                                    >
                                        {normalizeText(row[key]) || "-"}
                                    </td>
                                ))}
                            </tr>
                        ))}
                    </tbody>
                </table>
            </div>
        );
    }

    if (Object.keys(record).length > 0) {
        return (
            <div className="grid gap-2 md:grid-cols-2">
                {Object.entries(record)
                    .slice(0, 10)
                    .map(([key, item]) => (
                        <div
                            key={key}
                            className="rounded-2xl border border-cyan-400/10 bg-slate-950/40 p-3"
                        >
                            <p className="text-xs uppercase tracking-[0.2em] text-[#B9FFFA]/60">
                                {titleCase(key)}
                            </p>
                            <p className="mt-1 max-h-24 overflow-hidden break-words text-sm text-white">
                                {normalizeText(item) || "-"}
                            </p>
                        </div>
                    ))}
            </div>
        );
    }

    return (
        <p className="rounded-2xl border border-emerald-400/20 bg-emerald-400/5 p-3 text-sm text-emerald-200">
            No data returned from the device for this module.
        </p>
    );
}

function MetricCard({
    title,
    value,
    hint,
    tone = "cyan",
}: {
    title: string;
    value: number | string;
    hint: string;
    tone?: "cyan" | "red" | "orange" | "yellow" | "green" | "purple";
}) {
    const tones = {
        cyan: "border-[#00D1C1]/30 bg-[#00D1C1]/10 text-[#B9FFFA]",
        red: "border-rose-400/30 bg-rose-400/10 text-rose-200",
        orange: "border-orange-400/30 bg-orange-400/10 text-orange-200",
        yellow: "border-yellow-400/30 bg-yellow-400/10 text-yellow-200",
        green: "border-emerald-400/30 bg-emerald-400/10 text-emerald-200",
        purple: "border-purple-400/30 bg-purple-400/10 text-purple-200",
    };
    return (
        <Card
            className={`group rounded-3xl border p-5 shadow-2xl transition duration-300 hover:-translate-y-1 hover:shadow-cyan-500/10 ${tones[tone]}`}
        >
            <p className="text-sm text-[#B7D3D6]">{title}</p>
            <p className="mt-3 text-4xl font-black text-white">{value}</p>
            <p className="mt-2 text-xs leading-relaxed text-[#B7D3D6]">{hint}</p>
        </Card>
    );
}

function RiskOverview({ risk }: { risk: Record<RiskLevel, number> }) {
    const items: Array<{ key: RiskLevel; color: string; hint: string }> = [
        {
            key: "CRITICAL",
            color: "from-rose-500 to-red-700",
            hint: "Immediate containment",
        },
        {
            key: "HIGH",
            color: "from-orange-400 to-red-500",
            hint: "High priority review",
        },
        {
            key: "MEDIUM",
            color: "from-yellow-300 to-orange-400",
            hint: "Needs investigation",
        },
        {
            key: "LOW",
            color: "from-emerald-300 to-green-500",
            hint: "Monitor and document",
        },
    ];
    const max = Math.max(1, ...items.map((item) => risk[item.key]));

    return (
        <Card className="rounded-3xl border border-cyan-400/20 bg-slate-950/50 p-6 shadow-2xl">
            <div className="flex flex-col gap-2 md:flex-row md:items-end md:justify-between">
                <div>
                    <h2 className="text-2xl font-black text-white">Risk Overview</h2>
                    <p className="text-sm text-[#E6FFFF]/70">
                        Only real risk levels from the scan. Normal is intentionally hidden.
                    </p>
                </div>
                <span className="rounded-full border border-[#00D1C1]/30 px-4 py-2 text-sm text-[#E6FFFF]">
                    Critical / High / Medium / Low
                </span>
            </div>
            <div className="mt-6 grid gap-4 md:grid-cols-4">
                {items.map((item) => (
                    <div
                        key={item.key}
                        className="rounded-3xl border border-white/10 bg-white/[0.03] p-4 transition hover:-translate-y-1 hover:bg-white/[0.06]"
                    >
                        <div
                            className={`h-2 rounded-full bg-gradient-to-r ${item.color}`}
                        />
                        <p className="mt-4 text-sm font-semibold text-[#B7D3D6]">
                            {item.key}
                        </p>
                        <p className="text-4xl font-black text-white">{risk[item.key]}</p>
                        <div className="mt-3 h-2 rounded-full bg-slate-800">
                            <div
                                className={`h-2 rounded-full bg-gradient-to-r ${item.color}`}
                                style={{
                                    width: `${Math.max(4, (risk[item.key] / max) * 100)}%`,
                                }}
                            />
                        </div>
                        <p className="mt-2 text-xs text-[#7FA8AA]">{item.hint}</p>
                    </div>
                ))}
            </div>
        </Card>
    );
}

function pickReadableAnalysis(
    scanResults: ScanResults | null,
    scannerData: AnyRecord,
) {
    const candidates = [
        scanResults?.reportText,
        scannerData.aiSummary,
        scannerData.incidentSummary,
        scanResults?.analysis,
        scanResults?.analyzeResponse,
    ];

    for (const candidate of candidates) {
        if (!candidate) continue;
        if (typeof candidate === "string") {
            const parsed = parseMaybeJson(candidate);
            if (parsed && typeof parsed === "object") {
                const record = asRecord(parsed);
                const text = readString(
                    record,
                    ["analysis", "summary", "message", "report", "text"],
                    "",
                );
                if (text.trim()) return text;
                continue;
            }
            if (candidate.trim()) return candidate.trim();
        }

        const record = asRecord(candidate);
        const text = readString(
            record,
            ["analysis", "summary", "message", "report", "text"],
            "",
        );
        if (text.trim()) return text;
    }

    return "No written AI analysis returned yet. The cards below still summarize the real scanner evidence.";
}



function firstRecord(value: unknown): AnyRecord {
    const arr = asArray(value);
    if (arr.length > 0) return asRecord(arr[0]);
    return asRecord(value);
}

function pickRecordTime(record: AnyRecord) {
    return readString(record, [
        "time",
        "timestamp",
        "date",
        "createdAt",
        "creationTime",
        "created",
        "eventTime",
        "firstSeen",
        "first_seen",
        "lastRunTime",
        "last_run_time",
        "lastRun",
        "last_run",
        "startedAt",
        "completedAt",
    ], "Not returned");
}

function pickRecordName(record: AnyRecord, fallback: string) {
    return readString(record, [
        "name",
        "processName",
        "process_name",
        "taskName",
        "task_name",
        "image",
        "imagePath",
        "path",
        "file",
        "domain",
        "remoteAddress",
        "remote_address",
        "remoteIp",
        "remote_ip",
        "ip",
        "commandLine",
        "command_line",
        "action",
        "event",
        "title",
    ], fallback);
}


type TimelineStatus =
    | "FOUND_WITH_TIMESTAMP"
    | "FOUND_WITHOUT_TIMESTAMP"
    | "INFERRED_FROM_SCAN"
    | "MISSING"
    | "NOT_APPLICABLE"
    | "PARSER_FAILED"
    | "LOW_CONFIDENCE";

type TimelineSeverity = "critical" | "high" | "medium" | "low" | "info";

interface IncidentTimelineRow {
    event_id: string;
    event_type: string;
    title: string;
    timestamp: string;
    timestamp_status: TimelineStatus;
    source_module: string;
    source_record_id: string;
    entity_type: string;
    entity_name: string;
    entity_path: string;
    user: string;
    host: string;
    severity: TimelineSeverity;
    confidence: "high" | "medium" | "low";
    status: TimelineStatus;
    category: string;
    evidence: string;
    reason: string;
    ai_hint: string;
    related_events: string[];
    missing_fields: string[];
}

function readRecordField(record: AnyRecord, keys: string[], fallback = "Not returned") {
    return readString(record, keys, fallback);
}

function recordHasAny(record: AnyRecord, keys: string[]) {
    return keys.some((key) => hasValue(record[key]));
}

function eventStatus(record: AnyRecord, exists: boolean, inferred = false): TimelineStatus {
    if (!exists) return "MISSING";
    if (inferred) return "INFERRED_FROM_SCAN";
    const time = pickRecordTime(record);
    if (time && time !== "Not returned") return "FOUND_WITH_TIMESTAMP";
    return "FOUND_WITHOUT_TIMESTAMP";
}

function missingFromRecord(record: AnyRecord, fields: Array<{ label: string; keys: string[] }>) {
    return fields.filter((field) => !recordHasAny(record, field.keys)).map((field) => field.label);
}

function timelineStatusTone(status: TimelineStatus) {
    switch (status) {
        case "FOUND_WITH_TIMESTAMP":
            return "border-emerald-300/25 bg-emerald-300/10 text-emerald-100";
        case "FOUND_WITHOUT_TIMESTAMP":
            return "border-[#00D1C1]/25 bg-[#00D1C1]/10 text-[#B9FFFA]";
        case "INFERRED_FROM_SCAN":
            return "border-sky-300/25 bg-sky-300/10 text-sky-100";
        case "LOW_CONFIDENCE":
            return "border-amber-300/25 bg-amber-300/10 text-amber-100";
        case "PARSER_FAILED":
            return "border-rose-300/25 bg-rose-300/10 text-rose-100";
        case "NOT_APPLICABLE":
            return "border-slate-300/20 bg-slate-300/10 text-slate-200";
        default:
            return "border-amber-300/25 bg-amber-300/10 text-amber-100";
    }
}

function timelineSeverityTone(severity: TimelineSeverity) {
    switch (severity) {
        case "critical":
            return "border-rose-300/25 bg-rose-300/10 text-rose-100";
        case "high":
            return "border-orange-300/25 bg-orange-300/10 text-orange-100";
        case "medium":
            return "border-amber-300/25 bg-amber-300/10 text-amber-100";
        case "low":
            return "border-emerald-300/25 bg-emerald-300/10 text-emerald-100";
        default:
            return "border-[#00D1C1]/20 bg-[#00D1C1]/10 text-[#B9FFFA]";
    }
}

function buildTimelineEvent(args: {
    index: number;
    event_type: string;
    title: string;
    source_module: string;
    entity_type: string;
    record: AnyRecord;
    exists: boolean;
    category: string;
    evidence: string;
    reason: string;
    ai_hint: string;
    related_events?: string[];
    required_fields?: Array<{ label: string; keys: string[] }>;
    severity?: TimelineSeverity;
    confidence?: "high" | "medium" | "low";
    inferred?: boolean;
}): IncidentTimelineRow {
    const status = eventStatus(args.record, args.exists, args.inferred);
    const missing = args.exists ? missingFromRecord(args.record, args.required_fields ?? []) : (args.required_fields ?? []).map((field) => field.label);
    const entityName = readRecordField(args.record, [
        "processName",
        "process_name",
        "taskName",
        "task_name",
        "serviceName",
        "service_name",
        "displayName",
        "display_name",
        "fileName",
        "file_name",
        "name",
        "domain",
        "remoteAddress",
        "remote_address",
        "remoteIp",
        "remote_ip",
        "path",
        "imagePath",
        "binaryPath",
        "action",
        "commandLine",
        "command_line",
        "title",
    ], args.exists ? args.title : "Not returned");
    const entityPath = readRecordField(args.record, [
        "path",
        "filePath",
        "file_path",
        "imagePath",
        "image_path",
        "binaryPath",
        "binary_path",
        "originalPath",
        "original_path",
        "targetPath",
        "target_path",
        "commandLine",
        "command_line",
        "action",
        "executable",
        "scriptPath",
        "script_path",
    ]);
    const sourceRecordId = readRecordField(args.record, ["id", "pid", "processId", "process_id", "eventId", "event_id", "recordId", "record_id", "hash"], `${args.source_module}_record`);
    const user = readRecordField(args.record, ["user", "username", "runAs", "run_as", "account", "owner", "author"]);
    const host = readRecordField(args.record, ["host", "hostname", "computer", "computerName", "device", "machine"], "Current scanned device");
    return {
        event_id: `TL-${String(args.index).padStart(3, "0")}`,
        event_type: args.event_type,
        title: args.title,
        timestamp: pickRecordTime(args.record),
        timestamp_status: status,
        source_module: args.source_module,
        source_record_id: sourceRecordId,
        entity_type: args.entity_type,
        entity_name: entityName,
        entity_path: entityPath,
        user,
        host,
        severity: args.exists ? (args.severity ?? "medium") : "info",
        confidence: args.exists ? (missing.length > 4 ? "low" : args.confidence ?? "medium") : "low",
        status,
        category: args.category,
        evidence: args.evidence,
        reason: args.exists ? args.reason : `No ${args.title.toLowerCase()} evidence was returned by the scan.`,
        ai_hint: args.ai_hint,
        related_events: args.related_events ?? [],
        missing_fields: missing,
    };
}

function buildIncidentTimelineRows(scanResults: ScanResults | null, scannerData: AnyRecord) {
    const sources = buildDataSources(scanResults);
    const rawTimeline = firstAvailable(sources, [
        "timeline",
        "fullTimeline",
        "full_timeline",
        "timelineAnalysis",
        "timeline_analysis",
        "timeline_events",
    ]);

    const pick = (...values: unknown[]) => {
        for (const value of values) {
            const record = firstRecord(value);
            if (hasValue(record)) return record;
        }
        return {};
    };

    const timelineCount = valueCount(rawTimeline) || valueCount(scannerData.timeline);
    const baseline = pick(scannerData.baseline, scannerData.systemInfo, scannerData.hostInfo, scannerData.defenderStatus, scanResults);
    const rawData = pick(scannerData.dataCollection, scannerData.otherScannerOutput, scanResults?.summary, scanResults);
    const processes = pick(scannerData.suspiciousProcesses, scannerData.topSuspiciousProcesses, scannerData.processes);
    const network = pick(scannerData.externalConnections, scannerData.topExternalConnections, scannerData.networkConnections);
    const registry = pick(scannerData.suspiciousRegistry, scannerData.registryAutoruns, scannerData.registryServices);
    const tasks = pick(scannerData.suspiciousTasks, scannerData.scheduledTasks);
    const services = pick(scannerData.suspiciousServices, scannerData.services, scannerData.registryServices);
    const startup = pick(scannerData.suspiciousStartups, scannerData.startupItems, scannerData.registryAutoruns);
    const files = pick(scannerData.suspiciousFiles, scannerData.topSuspiciousFiles, scannerData.hashThreatAnalysis);
    const eventLogs = pick(scannerData.eventLogs, scannerData.securityEvents, scannerData.powershellEvents);
    const wmi = pick(scannerData.wmiConsumers, scannerData.wmiFilters);
    const browser = pick(scannerData.chromeExtensions);
    const prefetch = pick(scannerData.suspiciousPrefetch, scannerData.prefetchFiles);
    const hosts = pick(scannerData.suspiciousHosts, scannerData.hostsEntries);
    const firewall = pick(scannerData.firewallRules, scannerData.firewallStatus);
    const users = pick(scannerData.suspiciousUsers, scannerData.adminUsers, scannerData.localUsers);
    const dlls = pick(scannerData.suspiciousDlls);
    const defender = pick(scannerData.defenderStatus, scannerData.antivirusStatus, scannerData.defenderExclusions);
    const relationships = pick(scannerData.parentChildRelationships, scannerData.processRelationships);
    const behaviorHashes = pick(scannerData.hashThreatAnalysis, scannerData.normalizedEvidence, scannerData.suspiciousFiles);
    const normalized = pick(scannerData.normalizedEvidence);
    const simpleIncidents = pick(scannerData.simpleIncidents, scannerData.incidents);
    const investigator = pick(scannerData.incidentSummary, scannerData.aiSummary, scanResults?.analysis, scanResults?.analyzeResponse);
    const correlated = pick(scannerData.correlatedIncidents, scannerData.topIncidents, scannerData.incidents);
    const quarantine = pick(scannerData.quarantineResults, scannerData.quarantine, scannerData.quarantinedFiles);
    const recovery = pick(scannerData.recoveryResults, scannerData.recovery);
    const postmortem = pick(scannerData.postmortemReport, scannerData.postmortem);
    const aiSummary = pick(scannerData.aiSummary, scannerData.incidentSummary, scanResults?.analysis, scanResults?.analyzeResponse);
    const reports = pick(scanResults?.reportJson, scanResults?.reportText, scannerData.reportPath, scannerData.reportLocation);

    const counts = {
        baseline: valueCount(scannerData.baseline) + valueCount(scannerData.systemInfo) + valueCount(scannerData.hostInfo) + valueCount(scannerData.defenderStatus),
        rawData: valueCount(scannerData.dataCollection) + valueCount(scannerData.otherScannerOutput),
        processes: valueCount(scannerData.processes) + valueCount(scannerData.suspiciousProcesses) + valueCount(scannerData.topSuspiciousProcesses),
        network: valueCount(scannerData.networkConnections) + valueCount(scannerData.externalConnections) + valueCount(scannerData.topExternalConnections) + valueCount(scannerData.listeningPorts) + valueCount(scannerData.dnsCache),
        registry: valueCount(scannerData.suspiciousRegistry) + valueCount(scannerData.registryAutoruns) + valueCount(scannerData.registryServices),
        tasks: valueCount(scannerData.scheduledTasks) + valueCount(scannerData.suspiciousTasks),
        services: valueCount(scannerData.services) + valueCount(scannerData.suspiciousServices) + valueCount(scannerData.registryServices),
        startup: valueCount(scannerData.startupItems) + valueCount(scannerData.suspiciousStartups) + valueCount(scannerData.registryAutoruns),
        files: valueCount(scannerData.suspiciousFiles) + valueCount(scannerData.topSuspiciousFiles) + valueCount(scannerData.files) + valueCount(scannerData.hashThreatAnalysis),
        eventLogs: valueCount(scannerData.eventLogs) + valueCount(scannerData.securityEvents) + valueCount(scannerData.powershellEvents),
        wmi: valueCount(scannerData.wmiConsumers) + valueCount(scannerData.wmiFilters),
        browser: valueCount(scannerData.chromeExtensions),
        prefetch: valueCount(scannerData.prefetchFiles) + valueCount(scannerData.suspiciousPrefetch),
        hosts: valueCount(scannerData.hostsEntries) + valueCount(scannerData.suspiciousHosts),
        firewall: valueCount(scannerData.firewallStatus) + valueCount(scannerData.firewallRules),
        users: valueCount(scannerData.localUsers) + valueCount(scannerData.adminUsers) + valueCount(scannerData.suspiciousUsers),
        dlls: valueCount(scannerData.suspiciousDlls),
        defender: valueCount(scannerData.defenderStatus) + valueCount(scannerData.defenderExclusions) + valueCount(scannerData.antivirusStatus),
        relationships: valueCount(scannerData.processRelationships) + valueCount(scannerData.parentChildRelationships),
        behaviorHashes: valueCount(scannerData.hashThreatAnalysis) + valueCount(scannerData.suspiciousFiles) + valueCount(scannerData.topSuspiciousFiles) + valueCount(scannerData.normalizedEvidence),
        normalized: valueCount(scannerData.normalizedEvidence),
        simpleIncidents: valueCount(scannerData.simpleIncidents) + valueCount(scannerData.incidents),
        investigator: valueCount(scannerData.incidentSummary) + valueCount(scannerData.aiSummary) + valueCount(scanResults?.analysis) + valueCount(scanResults?.analyzeResponse),
        correlated: valueCount(scannerData.correlatedIncidents) + valueCount(scannerData.topIncidents) + valueCount(scannerData.incidents),
        quarantine: valueCount(scannerData.quarantine) + valueCount(scannerData.quarantineResults) + valueCount(scannerData.quarantinedFiles),
        recovery: valueCount(scannerData.recovery) + valueCount(scannerData.recoveryResults),
        postmortem: valueCount(scannerData.postmortem) + valueCount(scannerData.postmortemReport),
        aiSummary: valueCount(scannerData.aiSummary) + valueCount(scannerData.incidentSummary) + valueCount(scanResults?.analysis) + valueCount(scanResults?.analyzeResponse),
        reports: valueCount(scanResults?.reportJson) + valueCount(scanResults?.reportText) + valueCount(scannerData.reportPath) + valueCount(scannerData.reportLocation),
    };

    const pipeline: Array<{
        index: number;
        event_type: string;
        title: string;
        source_module: string;
        entity_type: string;
        record: AnyRecord;
        count: number;
        category: string;
        evidenceFound: string;
        evidenceMissing: string;
        reason: string;
        ai_hint: string;
        related_events: string[];
        required_fields: Array<{ label: string; keys: string[] }>;
        severity: TimelineSeverity;
        inferred?: boolean;
    }> = [
            {
                index: 0,
                event_type: "windows_baseline_check",
                title: "Check Windows + baseline",
                source_module: "baseline_system_defender",
                entity_type: "host_baseline",
                record: baseline,
                count: counts.baseline || valueCount(scanResults),
                category: "BASELINE",
                evidenceFound: "Windows baseline or scan metadata was returned",
                evidenceMissing: "No dedicated Windows baseline object was returned",
                reason: "Baseline tells the AI what host was scanned, whether read-only mode was used, and what security posture existed before deeper analysis.",
                ai_hint: "Start the explanation by saying what device/context was scanned. If baseline is missing, explain that later conclusions rely on module evidence only.",
                related_events: ["TL-001", "TL-017", "TL-028"],
                required_fields: [
                    { label: "host", keys: ["host", "hostname", "computerName", "device"] },
                    { label: "os_version", keys: ["os", "osVersion", "windowsVersion"] },
                    { label: "scan_time", keys: ["timestamp", "time", "scanDate", "startedAt", "completedAt"] },
                    { label: "read_only_mode", keys: ["readOnly", "readOnlyMode"] },
                ],
                severity: "info",
                inferred: counts.baseline === 0 && Boolean(scanResults),
            },
            {
                index: 1,
                event_type: "collect_raw_data",
                title: "Collect raw data",
                source_module: "data_collection",
                entity_type: "raw_collection",
                record: rawData,
                count: counts.rawData || valueCount(scanResults?.summary),
                category: "COLLECTION",
                evidenceFound: "Raw scan collection data was returned",
                evidenceMissing: "No separate raw collection object was returned",
                reason: "Raw collection is the source that the cyber engine and AI must use before making any interpretation.",
                ai_hint: "Tell the user that every conclusion should come from collected evidence, not guesses. If raw data is partial, mark confidence lower.",
                related_events: ["TL-002", "TL-020", "TL-028"],
                required_fields: [
                    { label: "collection_time", keys: ["timestamp", "time", "createdAt", "scanDate"] },
                    { label: "collector_version", keys: ["version", "collectorVersion"] },
                    { label: "modules", keys: ["modules", "sections", "items"] },
                ],
                severity: "info",
                inferred: counts.rawData === 0 && Boolean(scanResults?.summary),
            },
            {
                index: 2,
                event_type: "analyze_processes",
                title: "Analyze processes",
                source_module: "processes",
                entity_type: "process",
                record: processes,
                count: counts.processes,
                category: "PROCESS EVIDENCE",
                evidenceFound: `${counts.processes} process record(s) were returned`,
                evidenceMissing: "No process records were returned",
                reason: "Processes can reveal the first visible execution point, suspicious paths, unusual parents, high resource usage, and unsigned binaries.",
                ai_hint: "The AI should identify the first suspicious process if possible, then explain path, parent, command line, user, signature, hash, and timing in simple language.",
                related_events: ["TL-018", "TL-019", "TL-003", "TL-024"],
                required_fields: [
                    { label: "process_name", keys: ["processName", "process_name", "name", "image"] },
                    { label: "pid", keys: ["pid", "processId", "process_id"] },
                    { label: "parent_process", keys: ["parentProcess", "parent_process", "parentName", "parent_name"] },
                    { label: "command_line", keys: ["commandLine", "command_line", "cmdline"] },
                    { label: "process_path", keys: ["path", "imagePath", "image_path", "executable"] },
                    { label: "user", keys: ["user", "username", "owner"] },
                    { label: "start_time", keys: ["startTime", "start_time", "createdAt", "timestamp", "time"] },
                    { label: "hash", keys: ["hash", "sha256", "md5"] },
                    { label: "signature_status", keys: ["signature", "signatureStatus", "signed", "verified"] },
                ],
                severity: valueCount(scannerData.suspiciousProcesses) + valueCount(scannerData.topSuspiciousProcesses) > 0 ? "high" : counts.processes > 0 ? "medium" : "info",
            },
            {
                index: 3,
                event_type: "analyze_network",
                title: "Analyze network",
                source_module: "network_connections_dns_ports",
                entity_type: "network_connection",
                record: network,
                count: counts.network,
                category: "NETWORK EVIDENCE",
                evidenceFound: `${counts.network} network/DNS/port record(s) were returned`,
                evidenceMissing: "No network records were returned",
                reason: "Network evidence answers whether outbound communication happened after suspicious execution, and whether there may be download, command-and-control, or exfiltration risk.",
                ai_hint: "Link network activity to process evidence only when PID, process name, path, or timing matches. If not, tell the user network impact is unconfirmed.",
                related_events: ["TL-002", "TL-007", "TL-014", "TL-023"],
                required_fields: [
                    { label: "process_name_or_pid", keys: ["processName", "process_name", "pid", "processId"] },
                    { label: "local_ip_port", keys: ["localAddress", "local_address", "localPort", "local_port"] },
                    { label: "remote_ip_port", keys: ["remoteAddress", "remote_address", "remoteIp", "remote_ip", "remotePort", "remote_port"] },
                    { label: "protocol", keys: ["protocol", "proto"] },
                    { label: "timestamp", keys: ["timestamp", "time", "createdAt"] },
                    { label: "domain", keys: ["domain", "hostname", "dns"] },
                ],
                severity: valueCount(scannerData.externalConnections) + valueCount(scannerData.topExternalConnections) > 0 ? "high" : counts.network > 0 ? "medium" : "info",
            },
            {
                index: 4,
                event_type: "analyze_registry",
                title: "Analyze registry",
                source_module: "registry_autoruns_services",
                entity_type: "registry_artifact",
                record: registry,
                count: counts.registry,
                category: "REGISTRY",
                evidenceFound: `${counts.registry} registry record(s) were returned`,
                evidenceMissing: "No registry records were returned",
                reason: "Registry artifacts may indicate persistence through Run keys, service paths, or suspicious autoruns.",
                ai_hint: "Explain whether registry evidence creates startup/persistence. If timestamps are missing, mark persistence present but execution unconfirmed.",
                related_events: ["TL-007", "TL-006", "TL-023"],
                required_fields: [
                    { label: "registry_key", keys: ["key", "registryKey", "registry_key"] },
                    { label: "value_name", keys: ["value", "valueName", "name"] },
                    { label: "command_or_path", keys: ["path", "command", "data", "imagePath"] },
                    { label: "modified_time", keys: ["modified", "modifiedTime", "timestamp", "time"] },
                ],
                severity: valueCount(scannerData.suspiciousRegistry) > 0 ? "high" : counts.registry > 0 ? "medium" : "info",
            },
            {
                index: 5,
                event_type: "analyze_scheduled_tasks",
                title: "Analyze scheduled tasks",
                source_module: "scheduled_tasks",
                entity_type: "scheduled_task",
                record: tasks,
                count: counts.tasks,
                category: "SCHEDULED TASKS",
                evidenceFound: `${counts.tasks} scheduled task record(s) were returned`,
                evidenceMissing: "No scheduled task records were returned",
                reason: "Scheduled tasks can restart suspicious files, run scripts, and keep activity alive after logon or reboot.",
                ai_hint: "Verify task name, action, trigger, run-as user, creation time, last run time, enabled state, author, and linked executable/script.",
                related_events: ["TL-002", "TL-006", "TL-007", "TL-024", "TL-026"],
                required_fields: [
                    { label: "task_name", keys: ["taskName", "task_name", "name"] },
                    { label: "task_path", keys: ["taskPath", "task_path", "path"] },
                    { label: "action_command", keys: ["action", "command", "commandLine", "command_line"] },
                    { label: "trigger", keys: ["trigger", "triggers"] },
                    { label: "run_as_user", keys: ["runAs", "run_as", "user", "author"] },
                    { label: "created_time", keys: ["created", "createdAt", "creationTime", "timestamp"] },
                    { label: "last_run_time", keys: ["lastRunTime", "last_run_time", "lastRun"] },
                    { label: "enabled_status", keys: ["enabled", "status", "state"] },
                ],
                severity: valueCount(scannerData.suspiciousTasks) > 0 ? "high" : counts.tasks > 0 ? "medium" : "info",
            },
            {
                index: 6,
                event_type: "analyze_services",
                title: "Analyze services",
                source_module: "services_registry_services",
                entity_type: "service",
                record: services,
                count: counts.services,
                category: "SERVICES",
                evidenceFound: `${counts.services} service record(s) were returned`,
                evidenceMissing: "No service records were returned",
                reason: "Suspicious services can provide persistence, privilege execution, or masquerade as legitimate Windows services.",
                ai_hint: "Explain service name, display name, binary path, start type, account, and whether it looks like persistence or masquerading.",
                related_events: ["TL-004", "TL-007", "TL-024", "TL-026"],
                required_fields: [
                    { label: "service_name", keys: ["serviceName", "service_name", "name"] },
                    { label: "display_name", keys: ["displayName", "display_name"] },
                    { label: "binary_path", keys: ["binaryPath", "binary_path", "imagePath", "path"] },
                    { label: "start_type", keys: ["startType", "start_type"] },
                    { label: "account", keys: ["account", "user", "runAs"] },
                    { label: "status", keys: ["status", "state"] },
                    { label: "created_or_modified_time", keys: ["created", "modified", "timestamp", "time"] },
                ],
                severity: valueCount(scannerData.suspiciousServices) > 0 ? "high" : counts.services > 0 ? "medium" : "info",
            },
            {
                index: 7,
                event_type: "analyze_startup_items",
                title: "Analyze startup items",
                source_module: "startup_autoruns",
                entity_type: "startup_item",
                record: startup,
                count: counts.startup,
                category: "STARTUP / AUTORUN",
                evidenceFound: `${counts.startup} startup/autorun record(s) were returned`,
                evidenceMissing: "No startup/autorun records were returned",
                reason: "Startup entries can make suspicious activity run again when the user signs in.",
                ai_hint: "Check startup folder, registry autoruns, services, WMI, and browser extension persistence. Explain scope: user or system.",
                related_events: ["TL-004", "TL-005", "TL-006", "TL-026"],
                required_fields: [
                    { label: "persistence_type", keys: ["type", "persistenceType", "source"] },
                    { label: "name", keys: ["name", "title"] },
                    { label: "path", keys: ["path", "target", "command", "imagePath"] },
                    { label: "enabled_status", keys: ["enabled", "status", "state"] },
                    { label: "created_or_modified_time", keys: ["created", "modified", "timestamp", "time"] },
                ],
                severity: valueCount(scannerData.suspiciousStartups) > 0 ? "high" : counts.startup > 0 ? "medium" : "info",
            },
            {
                index: 8,
                event_type: "analyze_files",
                title: "Analyze files",
                source_module: "files_suspicious_files",
                entity_type: "file",
                record: files,
                count: counts.files,
                category: "FILES",
                evidenceFound: `${counts.files} file/hash record(s) were returned`,
                evidenceMissing: "No file/hash records were returned",
                reason: "File evidence links processes, persistence, quarantine, hashes, signatures, and threat classification.",
                ai_hint: "Explain the suspicious file path, hash, signature, and whether it was later quarantined or still referenced by persistence.",
                related_events: ["TL-002", "TL-019", "TL-024", "TL-028"],
                required_fields: [
                    { label: "file_name", keys: ["fileName", "file_name", "name", "file"] },
                    { label: "path", keys: ["path", "filePath", "originalPath"] },
                    { label: "hash", keys: ["hash", "sha256", "md5"] },
                    { label: "signature_status", keys: ["signature", "signed", "verified"] },
                    { label: "timestamp", keys: ["timestamp", "time", "created", "modified"] },
                ],
                severity: valueCount(scannerData.suspiciousFiles) + valueCount(scannerData.topSuspiciousFiles) > 0 ? "high" : counts.files > 0 ? "medium" : "info",
            },
            {
                index: 9,
                event_type: "analyze_event_logs",
                title: "Analyze event logs",
                source_module: "event_logs_security_powershell",
                entity_type: "event_log_group",
                record: eventLogs,
                count: counts.eventLogs,
                category: "EVENT LOGS",
                evidenceFound: `${counts.eventLogs} event log group(s) were returned`,
                evidenceMissing: "No Windows Event Log groups were returned",
                reason: "Event logs provide stronger timestamps for logons, service creation, PowerShell execution, task activity, reboot, and Defender activity.",
                ai_hint: "Use event logs to confirm order. If event logs are missing, warn the user that timeline ordering may be inferred.",
                related_events: ["TL-002", "TL-005", "TL-017", "TL-026"],
                required_fields: [
                    { label: "event_id", keys: ["eventId", "event_id", "id"] },
                    { label: "log_name", keys: ["logName", "log_name", "channel"] },
                    { label: "timestamp", keys: ["timestamp", "time", "createdAt"] },
                    { label: "message", keys: ["message", "description", "details"] },
                ],
                severity: counts.eventLogs > 0 ? "medium" : "info",
            },
            {
                index: 10,
                event_type: "analyze_wmi",
                title: "Analyze WMI",
                source_module: "wmi_consumers_filters",
                entity_type: "wmi_persistence",
                record: wmi,
                count: counts.wmi,
                category: "WMI",
                evidenceFound: `${counts.wmi} WMI record(s) were returned`,
                evidenceMissing: "No WMI persistence records were returned",
                reason: "WMI filters and consumers can be used for stealthy persistence and automated execution.",
                ai_hint: "If WMI evidence exists, explain the filter, consumer, command, and whether it can relaunch suspicious activity.",
                related_events: ["TL-004", "TL-007", "TL-026"],
                required_fields: [
                    { label: "consumer", keys: ["consumer", "name"] },
                    { label: "filter", keys: ["filter", "query"] },
                    { label: "command", keys: ["command", "commandLine", "action"] },
                    { label: "timestamp", keys: ["timestamp", "time", "created"] },
                ],
                severity: counts.wmi > 0 ? "high" : "info",
            },
            {
                index: 11,
                event_type: "analyze_browser_extensions",
                title: "Analyze browser extensions",
                source_module: "browser_extensions",
                entity_type: "browser_extension",
                record: browser,
                count: counts.browser,
                category: "BROWSER",
                evidenceFound: `${counts.browser} browser extension record(s) were returned`,
                evidenceMissing: "No browser extension records were returned",
                reason: "Browser extensions can explain unwanted redirections, credential risk, persistence in browser context, or suspicious permissions.",
                ai_hint: "Explain extension name, permissions, profile path, and why it may be risky. Do not call it malware without supporting evidence.",
                related_events: ["TL-003", "TL-007"],
                required_fields: [
                    { label: "extension_name", keys: ["name", "extensionName", "title"] },
                    { label: "extension_id", keys: ["id", "extensionId"] },
                    { label: "permissions", keys: ["permissions"] },
                    { label: "profile", keys: ["profile", "profilePath", "path"] },
                ],
                severity: counts.browser > 0 ? "medium" : "info",
            },
            {
                index: 12,
                event_type: "analyze_prefetch",
                title: "Analyze prefetch",
                source_module: "prefetch",
                entity_type: "execution_artifact",
                record: prefetch,
                count: counts.prefetch,
                category: "PREFETCH",
                evidenceFound: `${counts.prefetch} prefetch record(s) were returned`,
                evidenceMissing: "No prefetch records were returned",
                reason: "Prefetch can support whether an executable ran and may help with first/last execution timing.",
                ai_hint: "Use prefetch as execution support. If timestamps are present, mention first/last run. If not, mark execution timing unconfirmed.",
                related_events: ["TL-002", "TL-026"],
                required_fields: [
                    { label: "executable_name", keys: ["executable", "exe", "name", "fileName"] },
                    { label: "run_count", keys: ["runCount", "run_count", "count"] },
                    { label: "last_run_time", keys: ["lastRunTime", "last_run_time", "timestamp", "time"] },
                ],
                severity: valueCount(scannerData.suspiciousPrefetch) > 0 ? "medium" : counts.prefetch > 0 ? "low" : "info",
            },
            {
                index: 13,
                event_type: "analyze_hosts_file",
                title: "Analyze hosts file",
                source_module: "hosts_file",
                entity_type: "hosts_entry",
                record: hosts,
                count: counts.hosts,
                category: "HOSTS FILE",
                evidenceFound: `${counts.hosts} hosts file record(s) were returned`,
                evidenceMissing: "No hosts file records were returned",
                reason: "Hosts file entries can block security domains, redirect traffic, or indicate tampering.",
                ai_hint: "Explain whether the host file redirects or blocks security/AV/update domains. Link to network/DNS evidence if possible.",
                related_events: ["TL-003", "TL-017"],
                required_fields: [
                    { label: "domain", keys: ["domain", "host", "hostname"] },
                    { label: "mapped_ip", keys: ["ip", "address", "mappedIp"] },
                    { label: "reason", keys: ["reason", "description", "risk"] },
                ],
                severity: valueCount(scannerData.suspiciousHosts) > 0 ? "high" : counts.hosts > 0 ? "medium" : "info",
            },
            {
                index: 14,
                event_type: "analyze_firewall",
                title: "Analyze firewall",
                source_module: "firewall",
                entity_type: "firewall_rule",
                record: firewall,
                count: counts.firewall,
                category: "FIREWALL",
                evidenceFound: `${counts.firewall} firewall record(s) were returned`,
                evidenceMissing: "No firewall status/rule records were returned",
                reason: "Firewall evidence explains whether inbound/outbound rules may allow suspicious communication.",
                ai_hint: "Explain risky allow rules, disabled firewall profiles, and how they affect exposure. Do not claim compromise from a firewall rule alone.",
                related_events: ["TL-003", "TL-028"],
                required_fields: [
                    { label: "rule_name", keys: ["name", "ruleName"] },
                    { label: "direction", keys: ["direction"] },
                    { label: "action", keys: ["action"] },
                    { label: "profile", keys: ["profile"] },
                    { label: "enabled", keys: ["enabled", "status"] },
                ],
                severity: counts.firewall > 0 ? "medium" : "info",
            },
            {
                index: 15,
                event_type: "analyze_users_admins",
                title: "Analyze users/admins",
                source_module: "users_admins",
                entity_type: "user_account",
                record: users,
                count: counts.users,
                category: "USERS / ADMINS",
                evidenceFound: `${counts.users} user/admin record(s) were returned`,
                evidenceMissing: "No user/admin records were returned",
                reason: "Suspicious users or admin group changes may indicate privilege abuse or account persistence.",
                ai_hint: "If admin/user changes exist, explain who changed, whether admin rights exist, and whether timing links to suspicious activity.",
                related_events: ["TL-009", "TL-023", "TL-026"],
                required_fields: [
                    { label: "username", keys: ["user", "username", "name", "account"] },
                    { label: "admin_status", keys: ["isAdmin", "admin", "group", "role"] },
                    { label: "created_or_modified_time", keys: ["created", "modified", "timestamp", "time"] },
                ],
                severity: valueCount(scannerData.suspiciousUsers) > 0 ? "high" : counts.users > 0 ? "medium" : "info",
            },
            {
                index: 16,
                event_type: "analyze_dlls",
                title: "Analyze DLLs",
                source_module: "dll_hijack_analysis",
                entity_type: "dll_artifact",
                record: dlls,
                count: counts.dlls,
                category: "DLLS",
                evidenceFound: `${counts.dlls} suspicious DLL record(s) were returned`,
                evidenceMissing: "No suspicious DLL records were returned",
                reason: "DLL hijacking or suspicious DLL placement may allow stealthy execution when trusted programs run.",
                ai_hint: "Explain the DLL path, related executable, whether it is in a risky folder, and whether signature/hash evidence supports concern.",
                related_events: ["TL-002", "TL-008", "TL-019"],
                required_fields: [
                    { label: "dll_name", keys: ["dll", "dllName", "name", "fileName"] },
                    { label: "path", keys: ["path", "filePath"] },
                    { label: "related_executable", keys: ["relatedProcess", "executable", "processName"] },
                    { label: "reason", keys: ["reason", "risk", "description"] },
                ],
                severity: counts.dlls > 0 ? "high" : "info",
            },
            {
                index: 17,
                event_type: "analyze_defender_av",
                title: "Analyze Defender/AV",
                source_module: "defender_antivirus",
                entity_type: "defender_av_status",
                record: defender,
                count: counts.defender,
                category: "DEFENDER / AV",
                evidenceFound: `${counts.defender} Defender/AV record(s) were returned`,
                evidenceMissing: "No Defender/AV records were returned",
                reason: "Defender/AV evidence shows protection state, exclusions, detections, and possible isolation actions.",
                ai_hint: "Explain whether protection was enabled, whether exclusions weaken scanning, and whether detection/quarantine occurred.",
                related_events: ["TL-013", "TL-024", "TL-025"],
                required_fields: [
                    { label: "protection_status", keys: ["status", "enabled", "realTimeProtection"] },
                    { label: "detection_name", keys: ["detection", "threatName", "malwareName"] },
                    { label: "action_taken", keys: ["action", "actionTaken", "remediation"] },
                    { label: "exclusions", keys: ["exclusions", "path", "process", "extension"] },
                    { label: "timestamp", keys: ["timestamp", "time", "detectionTime"] },
                ],
                severity: valueCount(scannerData.defenderExclusions) > 0 ? "high" : counts.defender > 0 ? "medium" : "info",
            },
            {
                index: 18,
                event_type: "analyze_parent_child_relationships",
                title: "Analyze parent-child process relationships",
                source_module: "process_relationships",
                entity_type: "process_tree",
                record: relationships,
                count: counts.relationships,
                category: "PROCESS TREE",
                evidenceFound: `${counts.relationships} parent-child relationship record(s) were returned`,
                evidenceMissing: "No parent-child process relationships were returned",
                reason: "Process tree evidence shows what launched what and whether execution came from a user action, Office/browser/script engine, or suspicious parent.",
                ai_hint: "Use this to explain the execution chain. If missing, say the starting point cannot be fully confirmed.",
                related_events: ["TL-002", "TL-005", "TL-019"],
                required_fields: [
                    { label: "parent_process", keys: ["parentProcess", "parent_process", "parentName", "parent_name"] },
                    { label: "child_process", keys: ["childProcess", "child_process", "processName", "process_name", "name"] },
                    { label: "command_line", keys: ["commandLine", "command_line"] },
                    { label: "timestamp", keys: ["timestamp", "time", "startTime", "createdAt"] },
                ],
                severity: counts.relationships > 0 ? "medium" : "info",
            },
            {
                index: 19,
                event_type: "analyze_behavior_hashes",
                title: "Analyze behavior + hashes",
                source_module: "behavior_hash_analysis",
                entity_type: "behavior_hash",
                record: behaviorHashes,
                count: counts.behaviorHashes,
                category: "BEHAVIOR / HASHES",
                evidenceFound: `${counts.behaviorHashes} behavior/hash indicator record(s) were returned`,
                evidenceMissing: "No behavior/hash indicator records were returned",
                reason: "Behavior and hashes help classify unknown files and link the same artifact across process, task, file, and quarantine modules.",
                ai_hint: "Correlate hashes and paths across process, files, Defender, and quarantine. If hash is missing, explain why confidence is lower.",
                related_events: ["TL-002", "TL-008", "TL-024"],
                required_fields: [
                    { label: "hash", keys: ["hash", "sha256", "md5"] },
                    { label: "behavior", keys: ["behavior", "risk", "reason", "description"] },
                    { label: "path", keys: ["path", "filePath", "imagePath"] },
                    { label: "classification", keys: ["classification", "severity", "riskLevel"] },
                ],
                severity: counts.behaviorHashes > 0 ? "high" : "info",
            },
            {
                index: 20,
                event_type: "normalize_evidence",
                title: "Normalize evidence",
                source_module: "normalized_evidence",
                entity_type: "normalized_evidence",
                record: normalized,
                count: counts.normalized,
                category: "NORMALIZATION",
                evidenceFound: `${counts.normalized} normalized evidence record(s) were returned`,
                evidenceMissing: "No normalized evidence records were returned",
                reason: "Normalization converts different raw artifacts into one format so AI can compare process, file, network, registry, and response evidence.",
                ai_hint: "Use normalized evidence as the AI input layer. If missing, explain that correlation may rely on raw module cards.",
                related_events: ["TL-001", "TL-021", "TL-023"],
                required_fields: [
                    { label: "evidence_id", keys: ["id", "evidenceId", "event_id"] },
                    { label: "source_module", keys: ["source", "sourceModule", "module"] },
                    { label: "entity", keys: ["entity", "entityName", "name", "path"] },
                    { label: "risk", keys: ["risk", "severity", "riskLevel"] },
                ],
                severity: counts.normalized > 0 ? "medium" : "info",
            },
            {
                index: 21,
                event_type: "build_simple_incidents",
                title: "Build simple incidents",
                source_module: "simple_incidents",
                entity_type: "incident",
                record: simpleIncidents,
                count: counts.simpleIncidents,
                category: "INCIDENTS",
                evidenceFound: `${counts.simpleIncidents} simple incident record(s) were returned`,
                evidenceMissing: "No simple incident records were returned",
                reason: "Simple incidents group related evidence into initial investigation units before advanced correlation.",
                ai_hint: "Explain each simple incident as a mini story: what evidence triggered it, why it matters, and what data is missing.",
                related_events: ["TL-020", "TL-022", "TL-023"],
                required_fields: [
                    { label: "incident_id", keys: ["id", "incidentId", "incident_id"] },
                    { label: "title", keys: ["title", "name"] },
                    { label: "severity", keys: ["severity", "risk", "riskLevel"] },
                    { label: "evidence", keys: ["evidence", "items", "records"] },
                ],
                severity: counts.simpleIncidents > 0 ? "high" : "info",
            },
            {
                index: 22,
                event_type: "add_investigator_explanations",
                title: "Add investigator explanations",
                source_module: "investigator_explanations",
                entity_type: "investigator_note",
                record: investigator,
                count: counts.investigator,
                category: "EXPLANATION",
                evidenceFound: `${counts.investigator} investigator/AI explanation record(s) were returned`,
                evidenceMissing: "No investigator explanation was returned",
                reason: "Investigator explanations translate technical records into user-friendly meaning.",
                ai_hint: "Use this stage to speak to the user: what happened, what is confirmed, what is uncertain, and what the next safe step is.",
                related_events: ["TL-021", "TL-023", "TL-027"],
                required_fields: [
                    { label: "explanation", keys: ["explanation", "summary", "analysis", "message", "text"] },
                    { label: "confidence", keys: ["confidence"] },
                    { label: "next_actions", keys: ["nextActions", "next_actions", "recommendations"] },
                ],
                severity: counts.investigator > 0 ? "medium" : "info",
                inferred: counts.investigator === 0 && (counts.simpleIncidents > 0 || counts.correlated > 0),
            },
            {
                index: 23,
                event_type: "correlate_threats_into_incidents",
                title: "Correlate threats into incidents",
                source_module: "correlated_incidents",
                entity_type: "correlated_incident",
                record: correlated,
                count: counts.correlated,
                category: "CORRELATION",
                evidenceFound: `${counts.correlated} correlated incident/threat record(s) were returned`,
                evidenceMissing: "No correlated incident records were returned",
                reason: "Correlation links process, task, network, Defender, quarantine, and cleanup into one attack story.",
                ai_hint: "Link suspicious processes to tasks by command/path/hash/time; link processes to network by PID/name/time; link Defender/quarantine by path/hash; link cleanup to remaining persistence.",
                related_events: ["TL-002", "TL-005", "TL-003", "TL-024", "TL-025", "TL-026"],
                required_fields: [
                    { label: "incident_id", keys: ["id", "incidentId", "incident_id"] },
                    { label: "linked_evidence", keys: ["linkedEvidence", "related", "evidence", "items"] },
                    { label: "correlation_reason", keys: ["reason", "correlation", "description"] },
                    { label: "confidence", keys: ["confidence"] },
                ],
                severity: counts.correlated > 0 ? "high" : "info",
            },
            {
                index: 24,
                event_type: "quarantine_suspicious_files",
                title: "Quarantine suspicious files",
                source_module: "quarantine",
                entity_type: "quarantine_action",
                record: quarantine,
                count: counts.quarantine,
                category: "QUARANTINE",
                evidenceFound: `${counts.quarantine} quarantine record(s) were returned`,
                evidenceMissing: "No quarantine action records were returned",
                reason: "Quarantine verifies whether suspicious files were isolated and whether original paths are now clean.",
                ai_hint: "Explain what was isolated, original path, quarantine status, result, hash, and whether persistence still points to the removed file.",
                related_events: ["TL-008", "TL-017", "TL-019", "TL-025", "TL-026"],
                required_fields: [
                    { label: "file_name", keys: ["fileName", "file_name", "name", "file"] },
                    { label: "original_path", keys: ["originalPath", "original_path", "path"] },
                    { label: "quarantine_status", keys: ["status", "quarantineStatus", "result"] },
                    { label: "action_result", keys: ["action", "actionResult", "result"] },
                    { label: "time", keys: ["timestamp", "time", "quarantineTime"] },
                    { label: "hash", keys: ["hash", "sha256", "md5"] },
                ],
                severity: counts.quarantine > 0 ? "high" : "info",
            },
            {
                index: 25,
                event_type: "recovery_cleanup",
                title: "Recovery / cleanup",
                source_module: "recovery_cleanup",
                entity_type: "recovery_action",
                record: recovery,
                count: counts.recovery,
                category: "RECOVERY",
                evidenceFound: `${counts.recovery} recovery/cleanup record(s) were returned`,
                evidenceMissing: "No recovery/cleanup records were returned",
                reason: "Recovery confirms whether cleanup and integrity checks succeeded and what suspicious items remain.",
                ai_hint: "Explain cleanup actions, failed checks, remaining suspicious items, cleanup time, verification time, and what the user should do next.",
                related_events: ["TL-023", "TL-024", "TL-026"],
                required_fields: [
                    { label: "cleanup_action", keys: ["action", "cleanupAction", "actions_taken"] },
                    { label: "integrity_check_status", keys: ["integrity", "integrityStatus", "verification"] },
                    { label: "failed_checks", keys: ["failed", "failedChecks", "errors"] },
                    { label: "remaining_suspicious_items", keys: ["remaining", "remainingItems", "suspiciousItems"] },
                    { label: "cleanup_time", keys: ["cleanupTime", "timestamp", "time"] },
                    { label: "verification_time", keys: ["verificationTime", "verifiedAt"] },
                ],
                severity: counts.recovery > 0 ? "medium" : "info",
            },
            {
                index: 26,
                event_type: "postmortem",
                title: "Postmortem",
                source_module: "postmortem_timeline_recurrence",
                entity_type: "postmortem_report",
                record: postmortem,
                count: counts.postmortem + timelineCount + counts.prefetch + counts.eventLogs,
                category: "POSTMORTEM / RECURRENCE",
                evidenceFound: `${counts.postmortem + timelineCount + counts.prefetch + counts.eventLogs} postmortem/timeline/reboot evidence item(s) were returned`,
                evidenceMissing: "No postmortem or post-reboot recurrence records were returned",
                reason: "Postmortem should answer whether activity returned after reboot and whether persistence survived cleanup.",
                ai_hint: "Check reboot detected, post-reboot scan time, task still exists, process reappeared, network reappeared, Defender repeated detection. If not present, recurrence is not verified.",
                related_events: ["TL-005", "TL-024", "TL-025", "TL-027", "TL-028"],
                required_fields: [
                    { label: "reboot_detected", keys: ["reboot", "bootTime", "boot_time", "eventId"] },
                    { label: "post_reboot_scan_time", keys: ["postRebootScanTime", "scanTime", "timestamp", "time"] },
                    { label: "task_still_exists", keys: ["taskStillExists", "task_exists"] },
                    { label: "process_reappeared", keys: ["processReappeared", "reappeared"] },
                    { label: "network_connection_reappeared", keys: ["networkReappeared", "connectionReappeared"] },
                    { label: "defender_detection_repeated", keys: ["detectionRepeated", "defenderRepeated"] },
                ],
                severity: counts.postmortem + timelineCount + valueCount(scannerData.suspiciousPrefetch) > 0 ? "medium" : "info",
                inferred: counts.postmortem === 0 && (timelineCount > 0 || counts.prefetch > 0),
            },
            {
                index: 27,
                event_type: "ai_incident_summary",
                title: "AI incident summary",
                source_module: "ai_summary_incident_summary",
                entity_type: "ai_summary",
                record: aiSummary,
                count: counts.aiSummary,
                category: "AI SUMMARY",
                evidenceFound: `${counts.aiSummary} AI summary/analysis record(s) were returned`,
                evidenceMissing: "No AI incident summary was returned",
                reason: "AI summary should convert technical cyber output into a clear user explanation.",
                ai_hint: "Explain confirmed facts first, then uncertain/inferred points, then practical next actions. Do not invent missing timestamps or missing causality.",
                related_events: ["TL-022", "TL-023", "TL-028"],
                required_fields: [
                    { label: "summary", keys: ["summary", "analysis", "message", "text", "report"] },
                    { label: "recommendations", keys: ["recommendations", "nextActions", "next_actions"] },
                    { label: "confidence", keys: ["confidence"] },
                ],
                severity: counts.aiSummary > 0 ? "medium" : "info",
                inferred: counts.aiSummary === 0 && counts.correlated > 0,
            },
            {
                index: 28,
                event_type: "generate_reports",
                title: "Generate reports",
                source_module: "report_generation",
                entity_type: "report_output",
                record: reports,
                count: counts.reports,
                category: "REPORT",
                evidenceFound: `${counts.reports} report output record(s) were returned`,
                evidenceMissing: "No report output was returned yet",
                reason: "The final report packages the cyber findings, timeline, AI explanation, quarantine, recovery, and recommendations.",
                ai_hint: "Use this final stage to give the user a clear story and a safe action plan based on cyber data and timeline checkpoints.",
                related_events: ["TL-000", "TL-023", "TL-024", "TL-025", "TL-026", "TL-027"],
                required_fields: [
                    { label: "report_text_or_json", keys: ["report", "reportText", "summary", "sections"] },
                    { label: "generated_time", keys: ["generatedAt", "timestamp", "time"] },
                    { label: "report_path", keys: ["path", "reportPath", "reportLocation"] },
                ],
                severity: counts.reports > 0 ? "low" : "info",
                inferred: counts.reports === 0 && Boolean(scanResults),
            },
        ];

    const rows = pipeline.map((step) => buildTimelineEvent({
        index: step.index,
        event_type: step.event_type,
        title: step.title,
        source_module: step.source_module,
        entity_type: step.entity_type,
        record: step.record,
        exists: step.count > 0,
        category: step.category,
        evidence: step.count > 0 ? step.evidenceFound : step.evidenceMissing,
        reason: step.reason,
        ai_hint: step.ai_hint,
        related_events: step.related_events,
        required_fields: step.required_fields,
        severity: step.severity,
        inferred: step.inferred,
    }));

    const rawTimelineRows = asArray(rawTimeline).slice(0, 8).map((item, index) => {
        const record = asRecord(item);
        const exists = hasValue(record) || hasValue(item);
        return buildTimelineEvent({
            index: rows.length + index,
            event_type: "raw_timeline_event",
            title: readString(record, ["title", "event", "activity", "action", "type", "name"], `Raw timeline event ${index + 1}`),
            source_module: "raw_timeline",
            entity_type: "timeline_event",
            record,
            exists,
            category: "RAW TIMELINE",
            evidence: "Raw timeline item returned by cyber tool",
            reason: readString(record, ["description", "details", "message", "summary"], normalizeText(item)),
            ai_hint: "Use this raw event as supporting evidence, but still check timestamps and source module before claiming exact order.",
            related_events: ["TL-026", "TL-027", "TL-028"],
            required_fields: [
                { label: "timestamp", keys: ["timestamp", "time", "date", "eventTime"] },
                { label: "source", keys: ["source", "sourceModule", "module"] },
                { label: "entity", keys: ["entity", "name", "processName", "path"] },
            ],
            severity: riskFromValue(readString(record, ["severity", "risk", "riskLevel", "status"], ""))?.toLowerCase() as TimelineSeverity || "info",
        });
    });

    return [...rows, ...rawTimelineRows];
}

function IncidentTimelineCard({ scanResults, scannerData }: { scanResults: ScanResults | null; scannerData: AnyRecord }) {
    const rows = buildIncidentTimelineRows(scanResults, scannerData);
    const rawTimelineCount = valueCount(scannerData.timeline);
    const eventLogCount = valueCount(scannerData.eventLogs) + valueCount(scannerData.securityEvents) + valueCount(scannerData.powershellEvents);
    const foundCount = rows.filter((row) => row.status === "FOUND_WITH_TIMESTAMP" || row.status === "FOUND_WITHOUT_TIMESTAMP" || row.status === "INFERRED_FROM_SCAN").length;
    const missingCount = rows.filter((row) => row.status === "MISSING").length;

    return (
        <Card className="forensic-motion-card rounded-[2rem] border border-[#00D1C1]/20 bg-gradient-to-br from-slate-950 via-[#071923] to-slate-950 p-6 shadow-2xl">
            <div className="flex flex-col gap-2 md:flex-row md:items-end md:justify-between">
                <div>
                    <p className="text-xs font-bold uppercase tracking-[0.3em] text-[#B9FFFA]/80">Incident Timeline - Cyber pipeline + AI-ready investigation sequence</p>
                    <h2 className="mt-2 text-2xl font-black text-white">Cyber pipeline in exact execution order</h2>
                    <p className="mt-1 max-w-4xl text-sm leading-6 text-[#B7D3D6]">
                        This incident timeline is designed for AI-assisted investigation. The AI should reconstruct the likely attack sequence,
                        correlate evidence across modules, identify missing evidence, assess confidence, and recommend next actions. If timestamps
                        are missing, the AI must avoid claiming exact order and clearly mark the sequence as inferred.
                    </p>
                </div>
                <div className="flex flex-wrap gap-2">
                    <span className="rounded-full border border-[#00D1C1]/20 bg-[#00D1C1]/10 px-4 py-2 text-sm font-black text-[#E6FFFF]">
                        {foundCount} useful checkpoints
                    </span>
                    <span className="rounded-full border border-amber-300/20 bg-amber-300/10 px-4 py-2 text-sm font-black text-amber-100">
                        {missingCount} missing checkpoints
                    </span>
                    <span className="rounded-full border border-[#00D1C1]/20 bg-[#00D1C1]/10 px-4 py-2 text-sm font-black text-[#E6FFFF]">
                        {rawTimelineCount > 0 ? `${rawTimelineCount} raw timeline items` : "structured checkpoints"}
                    </span>
                </div>
            </div>

            {eventLogCount === 0 && (
                <div className="mt-5 rounded-3xl border border-amber-300/25 bg-amber-300/10 p-5 text-amber-100">
                    <p className="font-black">Timeline confidence warning</p>
                    <p className="mt-2 text-sm leading-6">
                        No Windows Event Log groups were returned by the scan. Some event ordering may be inferred from scan evidence instead of
                        confirmed by native event timestamps. The AI should avoid overclaiming exact execution order unless timestamps are present.
                    </p>
                </div>
            )}

            <div className="mt-5 rounded-3xl border border-[#00D1C1]/16 bg-[#0A1726]/78 p-5">
                <p className="text-xs font-black uppercase tracking-[0.25em] text-[#B9FFFA]">AI Correlation Instructions</p>
                <div className="mt-3 grid gap-3 md:grid-cols-2">
                    {[
                        "Link suspicious processes to scheduled tasks when command lines, paths, hashes, or timestamps match.",
                        "Link processes to network connections when PID, process name, or timing matches.",
                        "Link Defender quarantine to the suspicious file or process when path or hash matches.",
                        "Link cleanup/recovery status to remaining persistence items.",
                        "If persistence exists but no execution timestamp exists, mark persistence as present but execution as unconfirmed.",
                        "If external network activity exists but no process mapping exists, mark network impact as unconfirmed.",
                        "If no post-reboot scan exists, mark recurrence as not verified.",
                    ].map((instruction) => (
                        <div key={instruction} className="rounded-2xl border border-[#00D1C1]/12 bg-black/20 p-3 text-sm leading-6 text-[#B7D3D6]">
                            {instruction}
                        </div>
                    ))}
                </div>
            </div>

            <div className="mt-6 space-y-4">
                {rows.map((row, index) => (
                    <div key={`${row.event_id}-${row.title}-${index}`} className="relative rounded-3xl border border-[#00D1C1]/16 bg-[#0A1726]/78 p-5 pl-16">
                        <div className="absolute left-5 top-5 flex h-9 w-9 items-center justify-center rounded-full border border-[#00D1C1]/30 bg-[#00D1C1]/10 text-sm font-black text-[#B9FFFA]">
                            {String(index + 1).padStart(2, "0")}
                        </div>
                        {index < rows.length - 1 && <div className="absolute left-[37px] top-14 h-[calc(100%-1rem)] w-px bg-[#00D1C1]/20" />}
                        <div className="flex flex-col gap-3 md:flex-row md:items-start md:justify-between">
                            <div className="min-w-0 flex-1">
                                <div className="flex flex-wrap items-center gap-2">
                                    <span className="rounded-full border border-[#00D1C1]/15 bg-[#00D1C1]/8 px-2 py-0.5 text-[10px] font-black uppercase tracking-[0.18em] text-[#9BBFC0]">{row.event_id}</span>
                                    <span className={`rounded-full border px-2 py-0.5 text-[10px] font-black uppercase tracking-[0.16em] ${timelineStatusTone(row.status)}`}>{row.status}</span>
                                    <span className="rounded-full border border-[#00D1C1]/15 bg-[#00D1C1]/8 px-2 py-0.5 text-[10px] font-black uppercase tracking-[0.16em] text-[#9BBFC0]">{row.category}</span>
                                    <span className={`rounded-full border px-2 py-0.5 text-[10px] font-black uppercase tracking-[0.16em] ${timelineSeverityTone(row.severity)}`}>{row.severity}</span>
                                </div>
                                <h3 className="mt-3 text-xl font-black text-white">{row.title}</h3>
                                <p className="mt-2 text-sm leading-6 text-[#B7D3D6]">{row.reason}</p>

                                <div className="mt-4 grid gap-3 md:grid-cols-2 xl:grid-cols-3">
                                    {[
                                        ["Time", row.timestamp_status === "FOUND_WITH_TIMESTAMP" ? row.timestamp : row.timestamp_status === "FOUND_WITHOUT_TIMESTAMP" ? "Evidence found, timestamp missing" : row.timestamp],
                                        ["Source", row.source_module],
                                        ["Evidence", row.evidence],
                                        ["Entity", row.entity_name],
                                        ["Entity path", row.entity_path],
                                        ["User", row.user],
                                        ["Host", row.host],
                                        ["Confidence", row.confidence],
                                        ["Source record", row.source_record_id],
                                    ].map(([label, value]) => (
                                        <div key={`${row.event_id}-${label}`} className="rounded-2xl border border-[#00D1C1]/12 bg-black/20 p-3">
                                            <p className="text-[10px] font-black uppercase tracking-[0.2em] text-[#7FA8AA]">{label}</p>
                                            <p className="mt-1 break-words text-sm font-bold text-[#E6FFFF]">{value}</p>
                                        </div>
                                    ))}
                                </div>

                                <div className="mt-4 rounded-2xl border border-[#00D1C1]/12 bg-[#071923]/85 p-4">
                                    <p className="text-[10px] font-black uppercase tracking-[0.2em] text-[#B9FFFA]">AI interpretation</p>
                                    <p className="mt-2 text-sm leading-6 text-[#B7D3D6]">{row.ai_hint}</p>
                                </div>

                                <div className="mt-4 grid gap-3 lg:grid-cols-2">
                                    <div className="rounded-2xl border border-amber-300/15 bg-amber-300/5 p-4">
                                        <p className="text-[10px] font-black uppercase tracking-[0.2em] text-amber-100">Missing data</p>
                                        <p className="mt-2 text-sm leading-6 text-amber-50/90">
                                            {row.missing_fields.length ? row.missing_fields.join(", ") : "No major missing fields for this checkpoint."}
                                        </p>
                                    </div>
                                    <div className="rounded-2xl border border-[#00D1C1]/12 bg-[#00D1C1]/5 p-4">
                                        <p className="text-[10px] font-black uppercase tracking-[0.2em] text-[#B9FFFA]">Related records</p>
                                        <p className="mt-2 text-sm leading-6 text-[#B7D3D6]">
                                            {row.related_events.length ? row.related_events.join(", ") : "No direct related timeline events."}
                                        </p>
                                    </div>
                                </div>
                            </div>
                        </div>
                    </div>
                ))}
            </div>
        </Card>
    );
}

function SmartAiExplanationCard({ scanResults, scannerData, risk, importantTotal }: { scanResults: ScanResults | null; scannerData: AnyRecord; risk: Record<RiskLevel, number>; importantTotal: number }) {
    const readableAnalysis = pickReadableAnalysis(scanResults, scannerData);
    const timelineRows = buildIncidentTimelineRows(scanResults, scannerData);
    const network = getNetworkEvidenceTotal(scannerData);
    const external = getExternalNetworkRecords(scannerData);
    const suspiciousProcesses = valueCount(scannerData.suspiciousProcesses) + valueCount(scannerData.topSuspiciousProcesses);
    const tasks = valueCount(scannerData.suspiciousTasks) + valueCount(scannerData.scheduledTasks);
    const autoruns = valueCount(scannerData.suspiciousStartups) + valueCount(scannerData.startupItems) + valueCount(scannerData.registryAutoruns);
    const services = valueCount(scannerData.suspiciousServices) + valueCount(scannerData.services);
    const quarantineCount = valueCount(scannerData.quarantine) + valueCount(scannerData.quarantineResults) + valueCount(scannerData.quarantinedFiles);
    const recoveryCount = valueCount(scannerData.recovery) + valueCount(scannerData.recoveryResults);
    const eventLogCount = valueCount(scannerData.eventLogs) + valueCount(scannerData.securityEvents);
    const verdict = getCaseVerdict(scannerData, risk);
    const missingCritical = timelineRows.filter((row) => row.status === "MISSING").slice(0, 5).map((row) => row.title);

    const userStory = [
        suspiciousProcesses > 0
            ? `I found ${suspiciousProcesses} suspicious process record(s). I would explain this to the user as the first visible execution point, then check path, parent process, command line, signature, user, and timing.`
            : "I did not receive a clear suspicious-process starting point, so I cannot honestly claim when the incident started.",
        tasks + autoruns + services > 0
            ? `I found ${tasks + autoruns + services} persistence-related record(s). I would tell the user this means something may have been configured to run again later, but I still need timestamps and commands to confirm exact behavior.`
            : "I did not receive confirmed persistence evidence, so I should not claim that malware survived reboot unless another module proves it.",
        network > 0
            ? `I found ${network} network record(s). I would check whether the outbound connection happened after the suspicious process or task execution before calling it command-and-control or exfiltration.`
            : "I did not receive network timing evidence, so I should say external communication is not confirmed.",
        quarantineCount > 0
            ? `I found ${quarantineCount} quarantine/containment record(s). I would explain what was isolated, whether action succeeded, and whether persistence still points to the removed file.`
            : "I did not receive quarantine action evidence, so I cannot claim Defender isolated the threat.",
        recoveryCount > 0
            ? `I found ${recoveryCount} recovery record(s). I would explain whether cleanup passed, what was fixed, and what still requires manual verification.`
            : "I did not receive cleanup verification, so I should recommend follow-up checks before saying the device is clean.",
        eventLogCount > 0
            ? "Event log evidence exists, so I can use timestamps more confidently where available."
            : "No Windows Event Log groups were returned, so I must avoid overclaiming exact sequence and clearly mark inferred ordering.",
    ];

    const explanationSteps = [
        {
            title: "User-friendly incident story",
            text: `Tell the user: \"I reviewed the scan evidence and the current verdict is: ${verdict}. I will separate confirmed evidence from missing evidence so you know what actually happened and what still needs verification.\"`,
        },
        {
            title: "What probably happened first?",
            text: suspiciousProcesses > 0
                ? "Start with the suspicious process evidence. Explain which process looked unusual, why it mattered, and whether the exact start time was returned."
                : "Say that the first execution point was not returned. Do not invent a process start time.",
        },
        {
            title: "Was persistence created?",
            text: tasks + autoruns + services > 0
                ? "Explain scheduled tasks, autoruns, startup items, services, WMI, or browser extension evidence as possible persistence. Confirm only what the data proves."
                : "Say no persistence checkpoint was confirmed in the returned scan data.",
        },
        {
            title: "Did it communicate outside?",
            text: network > 0
                ? "Explain the external/local connection evidence, but only link it to a process when PID, name, path, or timing matches."
                : "Say there was not enough network evidence to prove communication after execution.",
        },
        {
            title: "Did protection respond?",
            text: quarantineCount > 0
                ? "Explain quarantine in simple words: what file was isolated, where it came from, and whether the original path should be checked."
                : "Say Defender/quarantine did not return a confirmed isolation action in this scan result.",
        },
        {
            title: "Is the device clean now?",
            text: recoveryCount > 0
                ? "Explain recovery verification and remaining checks. If anything is missing, recommend a post-reboot scan."
                : "Do not say the device is clean. Recommend cleanup verification and a post-reboot scan.",
        },
    ];

    return (
        <Card className="rounded-[2rem] border border-[#00D1C1]/20 bg-gradient-to-br from-[#071923] via-[#0A1726] to-slate-950 p-6 shadow-2xl print:break-inside-avoid">
            <div className="flex flex-col gap-2 md:flex-row md:items-end md:justify-between">
                <div>
                    <p className="text-xs font-bold uppercase tracking-[0.3em] text-[#B9FFFA]/80">AI Investigation Explanation</p>
                    <h2 className="mt-2 text-2xl font-black text-white">Explain it like a real investigator talking to the user</h2>
                    <p className="mt-1 max-w-4xl text-sm leading-6 text-[#B7D3D6]">
                        This section turns cyber data into a human explanation. The AI should speak clearly, separate confirmed facts from missing data,
                        avoid guessing timestamps, and tell the user what to verify next.
                    </p>
                </div>
                <span className="rounded-full border border-[#00D1C1]/20 bg-[#00D1C1]/10 px-4 py-2 text-sm font-black text-[#E6FFFF]">
                    {verdict}
                </span>
            </div>

            <div className="mt-5 grid gap-3 md:grid-cols-4">
                <div className="rounded-2xl border border-[#00D1C1]/16 bg-[#0A1726]/78 p-4">
                    <p className="text-xs font-black uppercase tracking-[0.2em] text-[#7FA8AA]">Needs Review</p>
                    <p className="mt-2 text-3xl font-black text-white">{importantTotal}</p>
                    <p className="mt-1 text-xs text-[#7FA8AA]">Suspicious evidence for user review</p>
                </div>
                <div className="rounded-2xl border border-[#00D1C1]/16 bg-[#0A1726]/78 p-4">
                    <p className="text-xs font-black uppercase tracking-[0.2em] text-[#7FA8AA]">Persistence</p>
                    <p className="mt-2 text-3xl font-black text-white">{tasks + autoruns + services}</p>
                    <p className="mt-1 text-xs text-[#7FA8AA]">Tasks, autoruns, services</p>
                </div>
                <div className="rounded-2xl border border-[#00D1C1]/16 bg-[#0A1726]/78 p-4">
                    <p className="text-xs font-black uppercase tracking-[0.2em] text-[#7FA8AA]">Network Evidence</p>
                    <p className="mt-2 text-3xl font-black text-white">{network}</p>
                    <p className="mt-1 text-xs text-[#7FA8AA]">Outbound/local network records</p>
                </div>
                <div className="rounded-2xl border border-[#00D1C1]/16 bg-[#0A1726]/78 p-4">
                    <p className="text-xs font-black uppercase tracking-[0.2em] text-[#7FA8AA]">Response</p>
                    <p className="mt-2 text-3xl font-black text-white">{quarantineCount + recoveryCount}</p>
                    <p className="mt-1 text-xs text-[#7FA8AA]">Quarantine + recovery records</p>
                </div>
            </div>

            <div className="mt-5 rounded-[2rem] border border-[#00D1C1]/20 bg-[#071923]/80 p-6">
                <p className="text-xs font-black uppercase tracking-[0.3em] text-[#B9FFFA]">Plain-language AI narrative</p>
                <h3 className="mt-2 text-2xl font-black text-white">What I would tell the user</h3>
                <div className="mt-4 space-y-3 text-sm leading-7 text-[#E6FFFF]">
                    <p>
                        I reviewed the cyber scan as a digital investigator. The current result is <span className="font-black text-[#B9FFFA]">{verdict}</span>.
                        This does not automatically mean the device is fully clean or fully compromised; it means we must follow the evidence in order.
                    </p>
                    <p>
                        First, I look for the first suspicious execution point. Then I check whether that activity created persistence through scheduled tasks,
                        startup items, services, WMI, or registry autoruns. After that, I check whether network activity happened after execution, and whether
                        Defender, quarantine, cleanup, or recovery responded.
                    </p>
                    <p>
                        If a timestamp, process parent, command line, hash, or post-reboot scan is missing, I will say it is missing. I will not invent the attack order.
                        Missing evidence is important because it tells the user what must be verified next.
                    </p>
                </div>
            </div>

            <div className="mt-5 rounded-3xl border border-[#00D1C1]/16 bg-black/20 p-5">
                <p className="text-xs font-black uppercase tracking-[0.22em] text-[#B9FFFA]">Suggested explanation to the user</p>
                <div className="mt-3 space-y-3">
                    {userStory.map((line) => (
                        <p key={line} className="rounded-2xl border border-[#00D1C1]/10 bg-[#071923]/70 p-3 text-sm leading-6 text-[#E6FFFF]">{line}</p>
                    ))}
                </div>
            </div>

            <div className="mt-5 grid gap-4 lg:grid-cols-2">
                {explanationSteps.map((step, index) => (
                    <div key={step.title} className="rounded-3xl border border-[#00D1C1]/16 bg-[#081A24]/80 p-4">
                        <p className="text-xs font-black uppercase tracking-[0.22em] text-[#B9FFFA]">AI Section {index + 1}</p>
                        <h3 className="mt-2 text-lg font-black text-white">{step.title}</h3>
                        <p className="mt-2 text-sm leading-6 text-[#B7D3D6]">{step.text}</p>
                    </div>
                ))}
            </div>

            {missingCritical.length > 0 && (
                <div className="mt-5 rounded-3xl border border-amber-300/20 bg-amber-300/10 p-5 text-amber-100">
                    <p className="font-black">Important missing evidence</p>
                    <p className="mt-2 text-sm leading-6">
                        The AI should clearly tell the user that these checkpoints were not confirmed: {missingCritical.join(", ")}.
                    </p>
                </div>
            )}

            <div className="mt-5 rounded-3xl border border-[#00D1C1]/16 bg-[#071923]/80 p-5">
                <p className="text-xs font-black uppercase tracking-[0.22em] text-[#B9FFFA]">How the AI should talk to the user</p>
                <div className="mt-3 space-y-3 text-sm leading-7 text-[#E6FFFF]">
                    <p>1. Start by saying what the scan actually checked: Windows baseline, raw data, processes, network, registry, tasks, services, startup, files, event logs, WMI, browser, prefetch, hosts, firewall, users/admins, DLLs, Defender/AV, relationships, behavior, hashes, quarantine, recovery, postmortem, AI summary, and reports.</p>
                    <p>2. Explain the incident as a story: first visible execution, possible persistence, network activity, security response, cleanup, and whether recurrence after reboot is verified.</p>
                    <p>3. Separate facts from uncertainty. If timestamp, parent process, hash, command line, or event logs are missing, the AI must say that ordering or causality is not fully confirmed.</p>
                    <p>4. End with practical next steps for the user: review suspicious items, confirm quarantine, run cleanup verification, and repeat a post-reboot scan if recurrence is not proven.</p>
                </div>
            </div>

            <div className="mt-5 rounded-3xl border border-[#00D1C1]/16 bg-black/20 p-5">
                <p className="text-xs font-black uppercase tracking-[0.22em] text-[#7FA8AA]">AI Written Output</p>
                <p className="mt-3 whitespace-pre-wrap text-sm leading-7 text-slate-200">{readableAnalysis}</p>
            </div>
        </Card>
    );
}

function SectionMiniSummary({ scannerData }: { scannerData: AnyRecord }) {
    return (
        <div className="grid gap-3 md:grid-cols-2 lg:grid-cols-5">
            {SCANNER_SECTIONS.map((section) => {
                const total = section.items.reduce<number>(
                    (sum, item) => sum + valueCount(scannerData[item.key]),
                    0,
                );
                return (
                    <div
                        key={section.id}
                        className="rounded-2xl border border-[#00D1C1]/16 bg-[#0A1726]/78 p-4"
                    >
                        <div
                            className={`mb-3 h-1.5 w-20 rounded-full bg-gradient-to-r ${section.color}`}
                        />
                        <p className="text-sm font-black text-slate-100">{section.label}</p>
                        <p className="mt-2 text-3xl font-black text-white">{total}</p>
                        <p className="mt-1 text-xs leading-relaxed text-[#7FA8AA]">
                            {section.description}
                        </p>
                    </div>
                );
            })}
        </div>
    );
}

function ExecutiveSummaryCard({
    scanResults,
    scannerData,
    risk,
    importantTotal,
}: {
    scanResults: ScanResults | null;
    scannerData: AnyRecord;
    risk: Record<RiskLevel, number>;
    importantTotal: number;
}) {
    const status = readString(
        asRecord(scanResults),
        ["status", "phase"],
        "Not provided",
    );
    const scanId = readString(asRecord(scanResults), ["scanId"], "Not provided");
    const processes =
        valueCount(scannerData.processes) ||
        readNumber(asRecord(scanResults), ["processesAnalyzed"]);
    const network = getNetworkEvidenceTotal(scannerData);
    const external =
        valueCount(scannerData.externalConnections) ||
        valueCount(scannerData.topExternalConnections);
    const persistence =
        SCANNER_SECTIONS.find(
            (section) => section.id === "persistence",
        )?.items.reduce<number>(
            (sum, item) => sum + valueCount(scannerData[item.key]),
            0,
        ) ?? 0;
    const protection =
        SCANNER_SECTIONS.find(
            (section) => section.id === "protection",
        )?.items.reduce<number>(
            (sum, item) => sum + valueCount(scannerData[item.key]),
            0,
        ) ?? 0;
    const readableAnalysis = pickReadableAnalysis(scanResults, scannerData);
    const verdict =
        risk.CRITICAL > 0
            ? "Critical action required"
            : risk.HIGH > 0
                ? "High priority review"
                : importantTotal > 0
                    ? "Review recommended"
                    : "No major risk detected";

    const facts = [
        { label: "Verdict", value: verdict, hint: "Based only on scan evidence" },
        { label: "Scan Status", value: status, hint: shortId(scanId) },
        { label: "Processes", value: processes, hint: "Collected from device" },
        {
            label: "Network Evidence",
            value: network,
            hint: `${external} external connections`,
        },
        {
            label: "Persistence Evidence",
            value: persistence,
            hint: "Autoruns, tasks, WMI, startup",
        },
        {
            label: "Response Evidence",
            value: protection,
            hint: "Defender, quarantine, recovery",
        },
    ];

    return (
        <Card className="rounded-[2rem] border border-[#00D1C1]/20 bg-[#071923]/82 p-6 shadow-2xl">
            <div className="flex flex-col gap-2 md:flex-row md:items-end md:justify-between">
                <div>
                    <h2 className="text-2xl font-black text-white">Executive Summary</h2>
                    <p className="mt-1 text-sm text-[#B7D3D6]">
                        Organized for the user. Raw JSON is hidden and converted into
                        readable cards.
                    </p>
                </div>
                <span className="rounded-full border border-slate-500/30 bg-slate-900/70 px-4 py-2 text-sm text-slate-200">
                    Real scan data only
                </span>
            </div>

            <div className="mt-5 grid gap-3 md:grid-cols-3">
                {facts.map((fact) => (
                    <div
                        key={fact.label}
                        className="rounded-2xl border border-[#00D1C1]/16 bg-[#0A1726]/78 p-4"
                    >
                        <p className="text-xs uppercase tracking-[0.2em] text-[#7FA8AA]">
                            {fact.label}
                        </p>
                        <p className="mt-2 break-words text-2xl font-black text-white">
                            {fact.value}
                        </p>
                        <p className="mt-1 text-xs text-[#7FA8AA]">{fact.hint}</p>
                    </div>
                ))}
            </div>

            <div className="mt-5 rounded-2xl border border-slate-600/30 bg-black/20 p-5">
                <p className="text-xs uppercase tracking-[0.2em] text-[#7FA8AA]">
                    Readable Analysis
                </p>
                <p className="mt-3 whitespace-pre-wrap text-sm leading-7 text-slate-200">
                    {readableAnalysis}
                </p>
            </div>
        </Card>
    );
}

function CaseExplanation({ scan }: { scan: ScanResults }) {
    const scannerData = useMemo(() => buildScannerData(scan), [scan]);
    const risk = useMemo(() => calcRisk(scannerData), [scannerData]);
    const importantTotal = getImportantTotal(scannerData);
    const status = readString(asRecord(scan), ["status", "phase"], "unknown");
    const scanId = readString(asRecord(scan), ["scanId", "id"], "");
    const verdict = getCaseVerdict(scannerData, risk);
    const quarantineTotal = valueCount(scannerData.quarantine) + valueCount(scannerData.quarantineResults) + valueCount(scannerData.quarantinedFiles);

    return (
        <div className="mt-5 rounded-3xl border border-slate-600/30 bg-slate-950/60 p-5">
            <div className="flex flex-col gap-2 md:flex-row md:items-center md:justify-between">
                <div>
                    <h4 className="text-xl font-black text-white">
                        What this case found
                    </h4>
                    <p className="text-sm text-[#7FA8AA]">
                        Scan {shortId(scanId)} - status: {status}
                    </p>
                </div>
                <div className="flex flex-wrap gap-2">
                    <span className="rounded-full border border-slate-500/30 bg-slate-900/70 px-4 py-2 text-sm text-slate-200">{verdict}</span>
                    <span className="rounded-full border border-emerald-300/20 bg-emerald-300/10 px-4 py-2 text-sm text-emerald-100">Quarantine: {quarantineTotal}</span>
                    <span className="rounded-full border border-slate-500/30 bg-slate-900/70 px-4 py-2 text-sm text-slate-200">Needs Review: {importantTotal}</span>
                </div>
            </div>

            <div className="mt-5 rounded-3xl border border-[#00D1C1]/20 bg-[#071923]/80 p-5 shadow-[0_18px_50px_rgba(0,209,193,0.08)]">
                <div className="flex flex-col gap-2 md:flex-row md:items-start md:justify-between">
                    <div>
                        <p className="text-xs font-black uppercase tracking-[0.3em] text-[#B9FFFA]">Scan Evidence Report</p>
                        <h5 className="mt-2 text-2xl font-black text-white">Report-style summary for this scan</h5>
                        <p className="mt-2 max-w-3xl text-sm leading-6 text-[#9BBFC0]">
                            This section gives the user a quick report beside every scan: verdict, risk counts, quarantine status,
                            evidence groups, and real module output. Use More info cards below to inspect the actual returned rows.
                        </p>
                    </div>
                    <div className="rounded-2xl border border-[#00D1C1]/25 bg-[#00D1C1]/10 px-5 py-4 text-center">
                        <p className="text-3xl font-black text-[#B9FFFA]">{importantTotal}</p>
                        <p className="text-[10px] font-black uppercase tracking-[0.25em] text-[#9BBFC0]">Needs Review</p>
                    </div>
                </div>
            </div>

            <div className="mt-4 grid gap-3 md:grid-cols-4">
                <div className="rounded-2xl border border-rose-400/20 bg-rose-950/20 p-4">
                    <p className="text-sm text-rose-200">Critical</p>
                    <p className="text-3xl font-black text-white">{risk.CRITICAL}</p>
                </div>
                <div className="rounded-2xl border border-orange-400/20 bg-orange-950/20 p-4">
                    <p className="text-sm text-orange-200">High</p>
                    <p className="text-3xl font-black text-white">{risk.HIGH}</p>
                </div>
                <div className="rounded-2xl border border-amber-400/20 bg-amber-950/20 p-4">
                    <p className="text-sm text-amber-200">Medium</p>
                    <p className="text-3xl font-black text-white">{risk.MEDIUM}</p>
                </div>
                <div className="rounded-2xl border border-sky-400/20 bg-sky-950/20 p-4">
                    <p className="text-sm text-sky-200">Low</p>
                    <p className="text-3xl font-black text-white">{risk.LOW}</p>
                </div>
            </div>

            <div className="mt-4">
                <SectionMiniSummary scannerData={scannerData} />
            </div>
            <CaseCyberHighlights scannerData={scannerData} />
            <div className="mt-5">
                <QuarantineControlCenter scannerData={scannerData} scanResults={scanResults} />
            </div>
        </div>
    );
}


function pickAiField(record: AnyRecord, keys: string[], fallback = "Not returned") {
    for (const key of keys) {
        const value = record[key];
        if (value !== undefined && value !== null && normalizeText(value).trim()) {
            return normalizeText(value);
        }
    }
    return fallback;
}

function AiSummaryUserExplanation({ value }: { value: unknown }) {
    const parsed = parseMaybeJson(value);
    const record = asRecord(parsed || value);
    const nestedSummary = asRecord(record.summary);
    const source = Object.keys(record).length ? record : nestedSummary;

    const summaryText = pickAiField(source, ["summary", "report", "analysis", "text", "message"], normalizeText(value) || "No AI summary text returned.");
    const severity = pickAiField(source, ["severity", "risk", "risk_level", "riskLevel"], "Not classified");
    const incidentType = pickAiField(source, ["incident_type", "incidentType", "type"], "Not returned");
    const rootCause = pickAiField(source, ["root_cause", "rootCause", "cause"], "Not returned");
    const entryPoint = pickAiField(source, ["entry_point", "entryPoint", "initial_access", "initialAccess"], "Not returned");
    const containment = pickAiField(source, ["containment", "containment_status", "containmentStatus"], "Not returned");
    const incidentCount = pickAiField(source, ["incident_count", "incidentCount", "count"], "Not returned");

    const userLines = [
        `What happened: the scan marked this case as ${severity}. ${incidentType !== "Not returned" ? `The likely incident type is ${incidentType}.` : "The exact incident type was not clearly returned."}`,
        rootCause !== "Not returned"
            ? `Why it matters: the likely root cause is ${rootCause}. This is the main evidence the user should understand first.`
            : "Why it matters: the scan did not return a clear root cause, so the AI should explain the evidence without guessing.",
        entryPoint !== "Not returned"
            ? `How it may have started: the entry point appears to be ${entryPoint}. The AI should connect this with timeline, process, scheduled-task, and network evidence before making a final claim.`
            : "How it may have started: no clear entry point was returned, so the AI should say the starting point is not confirmed.",
        containment !== "Not returned"
            ? `Current response: containment status is ${containment}. The user still needs to verify persistence, quarantine results, and recovery status.`
            : "Current response: containment was not clearly returned, so the user should not assume the device is fully clean.",
    ];

    const nextActions = [
        "Check the Incident Timeline first: process → persistence → network → quarantine → cleanup → reboot verification.",
        "If timestamps are missing, treat the order as inferred and do not claim exact execution order.",
        "Open suspicious process, scheduled task, Defender/quarantine, and recovery sections to confirm the story.",
        "Run a post-reboot verification scan if recurrence was not checked.",
    ];

    return (
        <div className="space-y-5">
            <div className="rounded-[2rem] border border-[#00D1C1]/20 bg-gradient-to-br from-[#071923] via-[#0A1726] to-[#06111D] p-6 shadow-[0_18px_60px_rgba(0,209,193,0.08)]">
                <div className="flex flex-col gap-4 lg:flex-row lg:items-start lg:justify-between">
                    <div>
                        <p className="text-xs font-black uppercase tracking-[0.35em] text-[#B9FFFA]">AI User Explanation</p>
                        <h4 className="mt-2 text-2xl font-black text-white">What happened on this device?</h4>
                        <p className="mt-2 max-w-4xl text-sm leading-7 text-[#9BBFC0]">
                            This section expands the AI output into a user-friendly explanation. It separates what is confirmed from what still needs verification.
                        </p>
                    </div>
                    <div className="grid grid-cols-2 gap-2 sm:grid-cols-3">
                        {[
                            ["Severity", severity],
                            ["Incidents", incidentCount],
                            ["Containment", containment],
                        ].map(([label, itemValue]) => (
                            <div key={label} className="rounded-2xl border border-[#00D1C1]/15 bg-[#081A24]/85 p-3 text-center">
                                <p className="text-[10px] font-black uppercase tracking-[0.22em] text-[#9BBFC0]">{label}</p>
                                <p className="mt-1 break-words text-sm font-black text-[#E6FFFF]">{itemValue}</p>
                            </div>
                        ))}
                    </div>
                </div>

                <div className="mt-5 grid gap-3 lg:grid-cols-2">
                    {userLines.map((line, index) => (
                        <div key={line} className="rounded-2xl border border-[#00D1C1]/14 bg-black/20 p-4">
                            <p className="text-xs font-black uppercase tracking-[0.22em] text-[#B9FFFA]">Explanation {index + 1}</p>
                            <p className="mt-2 text-sm leading-7 text-[#E6FFFF]">{line}</p>
                        </div>
                    ))}
                </div>
            </div>

            <div className="grid gap-4 lg:grid-cols-[1.1fr_0.9fr]">
                <div className="rounded-[2rem] border border-[#00D1C1]/20 bg-[#071923]/80 p-5">
                    <p className="text-xs font-black uppercase tracking-[0.28em] text-[#B9FFFA]">Original AI Output</p>
                    <p className="mt-3 whitespace-pre-wrap text-sm leading-7 text-[#E6FFFF]">{summaryText}</p>
                </div>
                <div className="rounded-[2rem] border border-amber-300/20 bg-amber-300/10 p-5">
                    <p className="text-xs font-black uppercase tracking-[0.28em] text-amber-100">What the user should do next</p>
                    <div className="mt-3 space-y-2">
                        {nextActions.map((action) => (
                            <p key={action} className="rounded-2xl border border-amber-300/15 bg-black/20 p-3 text-sm leading-6 text-amber-50">{action}</p>
                        ))}
                    </div>
                </div>
            </div>

            <div className="rounded-[2rem] border border-[#00D1C1]/16 bg-[#0A1726]/78 p-5">
                <p className="text-xs font-black uppercase tracking-[0.25em] text-[#B9FFFA]">Structured AI Fields</p>
                <div className="mt-4 grid gap-3 md:grid-cols-2">
                    {[
                        ["Root cause", rootCause],
                        ["Entry point", entryPoint],
                        ["Incident type", incidentType],
                        ["Containment", containment],
                    ].map(([label, itemValue]) => (
                        <div key={label} className="rounded-2xl border border-[#00D1C1]/14 bg-[#081A24]/85 p-4">
                            <p className="text-xs font-black uppercase tracking-[0.22em] text-[#9BBFC0]">{label}</p>
                            <p className="mt-2 break-words text-sm leading-6 text-[#E6FFFF]">{itemValue}</p>
                        </div>
                    ))}
                </div>
            </div>
        </div>
    );
}


function ScannerModuleCard({
    item,
    value,
    gradient,
}: {
    item: ScannerItem;
    value: unknown;
    gradient: string;
}) {
    const count = valueCount(value);
    const [open, setOpen] = useState(true);

    return (
        <Card className="overflow-hidden rounded-3xl border border-cyan-400/15 bg-slate-950/50 shadow-xl transition duration-300 hover:-translate-y-1 hover:border-cyan-300/40">
            <button
                className="w-full p-5 text-left"
                onClick={() => setOpen((current) => !current)}
                type="button"
            >
                <div className="flex items-start justify-between gap-4">
                    <div>
                        <div
                            className={`mb-3 h-2 w-24 rounded-full bg-gradient-to-r ${gradient}`}
                        />
                        <h3 className="text-lg font-black text-white">{item.label}</h3>
                        <p className="mt-1 text-sm leading-relaxed text-[#B7D3D6]">
                            {item.description}
                        </p>
                    </div>
                    <div className="rounded-2xl border border-cyan-400/20 bg-[#00D1C1]/10 px-4 py-3 text-center">
                        <p className="text-2xl font-black text-[#E6FFFF]">{count}</p>
                        <p className="text-[10px] uppercase tracking-[0.18em] text-[#B9FFFA]/70">
                            items
                        </p>
                    </div>
                </div>
                <p className="mt-4 text-xs font-semibold text-[#B9FFFA]">
                    {open ? "Hide details" : "Show details"}
                </p>
            </button>
            {open && (
                <div className="border-t border-cyan-400/10 p-5">
                    {item.key === "aiSummary" || item.key === "incidentSummary" ? (
                        <AiSummaryUserExplanation value={value} />
                    ) : (
                        <TablePreview value={value} />
                    )}
                </div>
            )}
        </Card>
    );
}

function CommandStatsShowcase({ scannerData, risk, importantTotal }: { scannerData: AnyRecord; risk: Record<RiskLevel, number>; importantTotal: number }) {
    const processes = valueCount(scannerData.processes);
    const suspiciousProcesses = valueCount(scannerData.suspiciousProcesses) + valueCount(scannerData.topSuspiciousProcesses);
    const suspiciousFiles = valueCount(scannerData.suspiciousFiles) + valueCount(scannerData.topSuspiciousFiles) + valueCount(scannerData.hashThreatAnalysis) + valueCount(scannerData.suspiciousDlls);
    const network = getNetworkReviewRecords(scannerData);
    const networkTotal = getNetworkEvidenceTotal(scannerData);
    const persistence = valueCount(scannerData.suspiciousRegistry) + valueCount(scannerData.suspiciousTasks) + valueCount(scannerData.suspiciousServices) + valueCount(scannerData.suspiciousStartups) + valueCount(scannerData.registryAutoruns) + valueCount(scannerData.scheduledTasks) + valueCount(scannerData.wmiConsumers) + valueCount(scannerData.wmiFilters) + valueCount(scannerData.hostsEntries) + valueCount(scannerData.suspiciousHosts);
    const response = valueCount(scannerData.defenderStatus) + valueCount(scannerData.defenderExclusions) + valueCount(scannerData.quarantine) + valueCount(scannerData.quarantineResults) + valueCount(scannerData.quarantinedFiles) + valueCount(scannerData.recovery) + valueCount(scannerData.recoveryResults) + valueCount(scannerData.postmortem);
    const incidents = valueCount(scannerData.incidents) + valueCount(scannerData.topIncidents) + valueCount(scannerData.correlatedIncidents) + valueCount(scannerData.simpleIncidents);
    const eventLogs = valueCount(scannerData.eventLogs) + valueCount(scannerData.securityEvents) + valueCount(scannerData.powershellEvents);
    const timelineSupport = eventLogs + valueCount(scannerData.prefetchFiles) + valueCount(scannerData.suspiciousPrefetch) + valueCount(scannerData.postmortem) + valueCount(scannerData.postmortemReport);

    const bars = [
        {
            label: "Processes",
            short: "PROC",
            value: suspiciousProcesses || processes,
            hint: `${suspiciousProcesses} suspicious / ${processes} total`,
            color: "#34F5EA",
            glow: "rgba(52,245,234,0.38)",
        },
        {
            label: "Files",
            short: "FILE",
            value: suspiciousFiles,
            hint: "Files, hashes, DLL evidence",
            color: "#FB7185",
            glow: "rgba(251,113,133,0.34)",
        },
        {
            label: "Network",
            short: "NET",
            value: network,
            hint: `${network} review / ${networkTotal} total`,
            color: "#67E8F9",
            glow: "rgba(103,232,249,0.34)",
        },
        {
            label: "Persistence",
            short: "PERSIST",
            value: persistence,
            hint: "Tasks, startup, registry, WMI",
            color: "#FBBF24",
            glow: "rgba(251,191,36,0.34)",
        },
        {
            label: "Response",
            short: "RESP",
            value: response,
            hint: "Defender, quarantine, recovery",
            color: "#34D399",
            glow: "rgba(52,211,153,0.34)",
        },
        {
            label: "Incidents",
            short: "INC",
            value: incidents,
            hint: "Simple + correlated incidents",
            color: "#C084FC",
            glow: "rgba(192,132,252,0.34)",
        },
    ];

    const max = Math.max(1, ...bars.map((bar) => bar.value));
    const totalRisk = risk.CRITICAL + risk.HIGH + risk.MEDIUM + risk.LOW;
    const readinessParts = [suspiciousProcesses || processes, suspiciousFiles, network, persistence, response, incidents].filter((value) => value > 0).length;
    const aiReadiness = Math.min(100, Math.round((readinessParts / 6) * 100));
    const threatPressure = Math.min(100, Math.max(importantTotal > 0 ? 15 : 0, importantTotal * 7 + risk.CRITICAL * 25 + risk.HIGH * 15 + risk.MEDIUM * 7));
    const confidence = Math.min(100, Math.max(20, aiReadiness + (timelineSupport > 0 ? 12 : 0) + (response > 0 ? 8 : 0) + (incidents > 0 ? 8 : 0)));
    const strongestBars = [...bars].sort((a, b) => b.value - a.value).slice(0, 2);

    const riskItems = [
        { label: "Critical", value: risk.CRITICAL, color: "#FB7185", description: "Immediate attention" },
        { label: "High", value: risk.HIGH, color: "#FB923C", description: "Strong warning" },
        { label: "Medium", value: risk.MEDIUM, color: "#FACC15", description: "Needs review" },
        { label: "Low", value: risk.LOW, color: "#34D399", description: "Mostly normal" },
    ];

    let riskCursor = 0;
    const riskGradient = riskItems
        .map((item) => {
            const start = totalRisk > 0 ? (riskCursor / totalRisk) * 100 : 0;
            riskCursor += item.value;
            const stop = totalRisk > 0 ? (riskCursor / totalRisk) * 100 : 100;
            return `${item.color} ${start}% ${stop}%`;
        })
        .join(", ");

    const summaryStats = [
        { label: "AI Review Items", value: importantTotal, hint: "Evidence the AI should explain" },
        { label: "Threat Pressure", value: `${threatPressure}%`, hint: "How urgent the case looks" },
        { label: "AI Readiness", value: `${aiReadiness}%`, hint: "Useful context for report" },
        { label: "Confidence", value: `${confidence}%`, hint: "Timeline + response support" },
    ];

    return (
        <Card className="relative overflow-hidden rounded-[2.75rem] border border-[#00D1C1]/25 bg-gradient-to-br from-[#071923] via-[#06111D] to-[#0A1024] p-6 shadow-[0_35px_120px_rgba(0,209,193,0.16)]">
            <div className="absolute -right-24 -top-24 h-80 w-80 rounded-full bg-cyan-400/20 blur-3xl" />
            <div className="absolute -bottom-28 left-20 h-80 w-80 rounded-full bg-violet-500/12 blur-3xl" />
            <div className="absolute inset-0 opacity-[0.08]" style={{ backgroundImage: "linear-gradient(rgba(185,255,250,.35) 1px, transparent 1px), linear-gradient(90deg, rgba(185,255,250,.35) 1px, transparent 1px)", backgroundSize: "42px 42px" }} />

            <div className="relative flex flex-col gap-4 lg:flex-row lg:items-end lg:justify-between">
                <div>
                    <p className="text-xs font-black uppercase tracking-[0.35em] text-[#B9FFFA]">Live Cyber Statistics</p>
                    <h2 className="mt-2 text-3xl font-black text-white md:text-4xl">3D Evidence Statistics</h2>
                    <p className="mt-2 max-w-3xl text-sm leading-7 text-[#B7D3D6]">
                        A visual statistics scene for the dashboard. The 3D bars show where the scan found the most evidence,
                        while the risk disc shows how urgent the case should look before the AI writes the report.
                    </p>
                </div>
                <div className="grid grid-cols-3 gap-2 rounded-[1.5rem] border border-[#00D1C1]/20 bg-[#00D1C1]/10 p-2 text-center">
                    <div className="rounded-2xl bg-black/25 px-4 py-3">
                        <p className="text-2xl font-black text-white">{threatPressure}%</p>
                        <p className="text-[9px] font-black uppercase tracking-[0.18em] text-[#B9FFFA]/75">Threat</p>
                    </div>
                    <div className="rounded-2xl bg-black/25 px-4 py-3">
                        <p className="text-2xl font-black text-white">{aiReadiness}%</p>
                        <p className="text-[9px] font-black uppercase tracking-[0.18em] text-[#B9FFFA]/75">AI Ready</p>
                    </div>
                    <div className="rounded-2xl bg-black/25 px-4 py-3">
                        <p className="text-2xl font-black text-white">{confidence}%</p>
                        <p className="text-[9px] font-black uppercase tracking-[0.18em] text-[#B9FFFA]/75">Confidence</p>
                    </div>
                </div>
            </div>

            <div className="relative mt-7 grid gap-6 xl:grid-cols-[1.15fr_0.85fr]">
                <div className="rounded-[2rem] border border-[#00D1C1]/15 bg-black/25 p-5">
                    <div className="flex items-center justify-between gap-3">
                        <div>
                            <p className="text-xs font-black uppercase tracking-[0.25em] text-[#7FA8AA]">Evidence volume by category</p>
                            <h3 className="mt-1 text-xl font-black text-white">3D evidence bars</h3>
                        </div>
                        <span className="rounded-full border border-[#00D1C1]/20 bg-[#00D1C1]/10 px-4 py-2 text-xs font-black text-[#E6FFFF]">
                            {importantTotal} AI review items
                        </span>
                    </div>

                    <div className="mt-6 overflow-hidden rounded-[1.75rem] border border-[#00D1C1]/10 bg-gradient-to-b from-[#06111D] to-[#020A12] p-5">
                        <div className="relative h-[360px] rounded-[1.5rem] border border-[#00D1C1]/10 bg-[radial-gradient(circle_at_50%_20%,rgba(52,245,234,0.12),transparent_35%),linear-gradient(180deg,rgba(255,255,255,0.04),rgba(255,255,255,0.01))]">
                            <div className="absolute left-6 right-6 top-10 h-px bg-[#B9FFFA]/10" />
                            <div className="absolute left-6 right-6 top-24 h-px bg-[#B9FFFA]/10" />
                            <div className="absolute left-6 right-6 top-[9.5rem] h-px bg-[#B9FFFA]/10" />
                            <div className="absolute left-6 right-6 top-[13rem] h-px bg-[#B9FFFA]/10" />
                            <div className="absolute bottom-16 left-8 right-8 h-10 skew-x-[-18deg] rounded-full bg-[#00D1C1]/10 blur-sm" />

                            <div className="absolute inset-x-7 bottom-16 flex h-[250px] items-end justify-between gap-3">
                                {bars.map((bar) => {
                                    const height = Math.max(18, Math.round((bar.value / max) * 210));
                                    return (
                                        <div key={bar.label} className="group flex min-w-0 flex-1 flex-col items-center">
                                            <div className="relative mb-3 flex h-[230px] w-full items-end justify-center">
                                                <div className="relative w-[70%] max-w-[72px] transition duration-300 group-hover:-translate-y-2" style={{ height }}>
                                                    <div className="absolute -inset-2 rounded-t-xl blur-xl" style={{ backgroundColor: bar.glow }} />
                                                    <div className="absolute inset-0 rounded-t-xl shadow-[0_20px_40px_rgba(0,0,0,0.35)]" style={{ background: `linear-gradient(180deg, ${bar.color}, rgba(255,255,255,0.14))` }} />
                                                    <div className="absolute -right-4 top-3 h-full w-4 skew-y-[38deg] rounded-r-lg opacity-75" style={{ background: `linear-gradient(180deg, ${bar.color}99, rgba(0,0,0,0.45))` }} />
                                                    <div className="absolute -top-3 left-2 h-5 w-full skew-x-[-38deg] rounded-t-lg opacity-90" style={{ background: `linear-gradient(90deg, rgba(255,255,255,0.65), ${bar.color})` }} />
                                                    <div className="absolute inset-x-0 top-0 h-14 rounded-t-xl bg-white/25 blur-md" />
                                                    <p className="absolute -top-9 left-1/2 -translate-x-1/2 text-2xl font-black text-white drop-shadow">{bar.value}</p>
                                                </div>
                                            </div>
                                            <p className="truncate text-center text-[11px] font-black uppercase tracking-[0.12em] text-[#E6FFFF]">{bar.short}</p>
                                        </div>
                                    );
                                })}
                            </div>
                        </div>

                        <div className="mt-5 grid gap-3 md:grid-cols-3">
                            {strongestBars.map((bar) => (
                                <div key={bar.label} className="rounded-2xl border border-[#00D1C1]/12 bg-[#071923]/75 p-4">
                                    <p className="text-xs font-black uppercase tracking-[0.2em] text-[#7FA8AA]">Strong signal</p>
                                    <p className="mt-2 text-lg font-black text-white">{bar.label}</p>
                                    <p className="mt-1 text-sm text-[#B7D3D6]">{bar.hint}</p>
                                </div>
                            ))}
                            <div className="rounded-2xl border border-[#00D1C1]/12 bg-[#071923]/75 p-4">
                                <p className="text-xs font-black uppercase tracking-[0.2em] text-[#7FA8AA]">AI usage</p>
                                <p className="mt-2 text-lg font-black text-white">Explain highest bars first</p>
                                <p className="mt-1 text-sm text-[#B7D3D6]">The Report page should focus on evidence-heavy categories before minor findings.</p>
                            </div>
                        </div>
                    </div>
                </div>

                <div className="grid gap-6">
                    <div className="rounded-[2rem] border border-[#00D1C1]/15 bg-black/25 p-5">
                        <p className="text-xs font-black uppercase tracking-[0.25em] text-[#7FA8AA]">Risk distribution</p>
                        <h3 className="mt-1 text-xl font-black text-white">3D risk disc</h3>
                        <div className="mt-6 flex justify-center">
                            <div className="relative h-60 w-60">
                                <div className="absolute inset-8 translate-y-8 rounded-full bg-black/40 blur-xl" />
                                <div className="absolute inset-0 rounded-full border border-white/20 shadow-[0_30px_70px_rgba(0,0,0,0.45)]" style={{ background: `conic-gradient(${riskGradient || "#34D399 0% 100%"})` }} />
                                <div className="absolute inset-5 rounded-full border border-white/10 bg-gradient-to-br from-white/25 to-black/20" />
                                <div className="absolute inset-16 flex flex-col items-center justify-center rounded-full border border-[#00D1C1]/30 bg-[#071923] text-center shadow-inner">
                                    <p className="text-4xl font-black text-white">{totalRisk}</p>
                                    <p className="mt-1 text-[10px] font-black uppercase tracking-[0.2em] text-[#B9FFFA]">Risk records</p>
                                </div>
                            </div>
                        </div>
                        <div className="mt-5 grid gap-3 sm:grid-cols-2">
                            {riskItems.map((item) => (
                                <div key={item.label} className="rounded-2xl border border-[#00D1C1]/12 bg-[#081A24]/85 p-3">
                                    <div className="flex items-center gap-2">
                                        <span className="h-3 w-3 rounded-full" style={{ backgroundColor: item.color }} />
                                        <p className="text-xs font-black uppercase tracking-[0.18em] text-[#9BBFC0]">{item.label}</p>
                                    </div>
                                    <p className="mt-2 text-3xl font-black text-white">{item.value}</p>
                                    <p className="text-xs text-[#7FA8AA]">{item.description}</p>
                                </div>
                            ))}
                        </div>
                    </div>

                    <div className="rounded-[2rem] border border-[#00D1C1]/15 bg-[#00D1C1]/8 p-5">
                        <p className="text-xs font-black uppercase tracking-[0.25em] text-[#B9FFFA]">Dashboard note</p>
                        <p className="mt-2 text-sm leading-6 text-[#D9FFFF]">
                            This section is now a visual statistics illustration, not a plain list. It gives the dashboard a strong university-demo look while still giving the AI useful numbers.
                        </p>
                    </div>
                </div>
            </div>

            <div className="relative mt-5 grid gap-3 md:grid-cols-4">
                {summaryStats.map((stat) => (
                    <div key={stat.label} className="rounded-3xl border border-[#00D1C1]/16 bg-[#0A1726]/78 p-4">
                        <p className="text-[10px] font-black uppercase tracking-[0.22em] text-[#7FA8AA]">{stat.label}</p>
                        <p className="mt-2 text-3xl font-black text-white">{stat.value}</p>
                        <p className="mt-1 text-xs leading-5 text-[#9BBFC0]">{stat.hint}</p>
                    </div>
                ))}
            </div>
        </Card>
    );
}

function AiUsefulTimelineCard({ scanResults, scannerData }: { scanResults: ScanResults | null; scannerData: AnyRecord }) {
    const behaviorEvidence = valueCount(scannerData.processBehaviorAnalysis) + valueCount(scannerData.attackChains);
    const suspiciousProcesses = valueCount(scannerData.suspiciousProcesses) + valueCount(scannerData.topSuspiciousProcesses) + behaviorEvidence;
    const suspiciousFiles = valueCount(scannerData.suspiciousFiles) + valueCount(scannerData.topSuspiciousFiles) + valueCount(scannerData.hashThreatAnalysis) + valueCount(scannerData.evidenceHashes) + valueCount(scannerData.signatureChecks);
    const network = getNetworkEvidenceTotal(scannerData);
    const persistence = valueCount(scannerData.suspiciousRegistry) + valueCount(scannerData.suspiciousTasks) + valueCount(scannerData.suspiciousServices) + valueCount(scannerData.suspiciousStartups) + valueCount(scannerData.registryAutoruns) + valueCount(scannerData.scheduledTasks) + valueCount(scannerData.wmiConsumers) + valueCount(scannerData.wmiFilters);
    const response = valueCount(scannerData.defenderStatus) + valueCount(scannerData.defenderExclusions) + valueCount(scannerData.quarantine) + valueCount(scannerData.quarantineResults) + valueCount(scannerData.quarantinedFiles) + valueCount(scannerData.recovery) + valueCount(scannerData.recoveryResults);
    const incidents = valueCount(scannerData.incidents) + valueCount(scannerData.topIncidents) + valueCount(scannerData.correlatedIncidents) + valueCount(scannerData.simpleIncidents);
    const eventLogs = valueCount(scannerData.securityEvents) + valueCount(scannerData.powershellEvents) + valueCount(scannerData.eventLogs);
    const postmortem = valueCount(scannerData.postmortem) + valueCount(scannerData.postmortemReport);
    const hasTimeProof = eventLogs + valueCount(scannerData.prefetchFiles) + valueCount(scannerData.suspiciousPrefetch) + postmortem > 0;
    const status = readString(asRecord(scanResults), ["status", "phase"], "unknown");

    const stages = [
        {
            title: "1. Start from confirmed evidence",
            badge: suspiciousProcesses + incidents > 0 ? "FOUND" : "MISSING",
            count: suspiciousProcesses + incidents,
            tone: "from-rose-500 to-orange-400",
            ai: suspiciousProcesses > 0
                ? "Start the report with the suspicious process: name, PID, path, parent, command line, user, hash, and reason."
                : incidents > 0
                    ? "Start with the incident object, then explain the linked evidence that created it."
                    : "Do not invent an entry point. Say the scan did not return a clear starting process.",
        },
        {
            title: "2. Identify the risky file or hash",
            badge: suspiciousFiles > 0 ? "FOUND" : "LOW DATA",
            count: suspiciousFiles,
            tone: "from-orange-400 to-amber-300",
            ai: suspiciousFiles > 0
                ? "Explain the suspicious file path, hash, signature status, and whether it appears in process, task, or quarantine evidence."
                : "If no file/hash was returned, explain that file attribution is not confirmed.",
        },
        {
            title: "3. Check external communication",
            badge: network > 0 ? "CHECK" : "NOT CONFIRMED",
            count: network,
            tone: "from-cyan-300 to-blue-500",
            ai: network > 0
                ? "Only link network activity to the threat when PID, process name, path, or timing matches. Otherwise say network impact is unconfirmed."
                : "Do not claim C2 or exfiltration because no useful network evidence was returned.",
        },
        {
            title: "4. Look for persistence",
            badge: persistence > 0 ? "FOUND" : "NOT FOUND",
            count: persistence,
            tone: "from-amber-300 to-yellow-500",
            ai: persistence > 0
                ? "Explain whether tasks, autoruns, services, startup, or WMI can relaunch the activity after reboot."
                : "Say persistence was not confirmed in the returned data, not that recurrence is impossible.",
        },
        {
            title: "5. Explain response and containment",
            badge: response > 0 ? "RETURNED" : "MISSING",
            count: response,
            tone: "from-emerald-300 to-teal-400",
            ai: response > 0
                ? "Translate Defender, quarantine, recovery, access denied, and integrity checks into human language."
                : "Do not say the device is clean. Recommend verification or a follow-up scan.",
        },
        {
            title: "6. Confidence before report",
            badge: hasTimeProof ? "HIGHER" : "INFERRED",
            count: eventLogs + postmortem,
            tone: "from-violet-300 to-sky-400",
            ai: hasTimeProof
                ? "Use timestamps/event logs/prefetch/postmortem where present. Still separate confirmed facts from assumptions."
                : "Tell the user the timeline order is inferred because event timestamps were not returned.",
        },
    ];
    const readyStages = stages.filter((stage) => stage.count > 0).length;

    return (
        <Card className="relative overflow-hidden rounded-[2.5rem] border border-[#00D1C1]/25 bg-gradient-to-br from-slate-950 via-[#081A24] to-[#110B2E] p-6 shadow-[0_30px_100px_rgba(14,165,233,0.10)]">
            <div className="absolute right-0 top-0 h-64 w-64 rounded-full bg-violet-500/15 blur-3xl" />
            <div className="absolute bottom-0 left-0 h-64 w-64 rounded-full bg-cyan-400/15 blur-3xl" />
            <div className="relative flex flex-col gap-3 md:flex-row md:items-end md:justify-between">
                <div>
                    <p className="text-xs font-black uppercase tracking-[0.35em] text-[#B9FFFA]">Useful AI Timeline</p>
                    <h2 className="mt-2 text-3xl font-black text-white">Only the checkpoints the AI needs for the report</h2>
                    <p className="mt-2 max-w-4xl text-sm leading-7 text-[#9BBFC0]">
                        This replaces the noisy long timeline with the six investigation checkpoints that matter: entry point, file evidence, network impact, persistence, response, and confidence. The AI should use this order when writing the Report tab.
                    </p>
                </div>
                <div className="flex flex-wrap gap-2">
                    <span className="rounded-full border border-[#00D1C1]/25 bg-[#00D1C1]/10 px-4 py-2 text-sm font-black text-[#E6FFFF]">{readyStages}/6 useful stages</span>
                    <span className="rounded-full border border-violet-300/20 bg-violet-300/10 px-4 py-2 text-sm font-black text-violet-100">Status: {status}</span>
                </div>
            </div>

            <div className="relative mt-7 grid gap-4 xl:grid-cols-6">
                {stages.map((stage, index) => (
                    <div key={stage.title} className="group relative rounded-[2rem] border border-[#00D1C1]/16 bg-black/25 p-4 transition duration-300 hover:-translate-y-1 hover:border-[#00D1C1]/40 hover:bg-black/35">
                        {index < stages.length - 1 && <div className="absolute -right-4 top-1/2 hidden h-px w-8 bg-[#00D1C1]/25 xl:block" />}
                        <div className={`h-2 rounded-full bg-gradient-to-r ${stage.tone}`} />
                        <div className="mt-4 flex items-start justify-between gap-3">
                            <div>
                                <p className="text-[10px] font-black uppercase tracking-[0.2em] text-[#7FA8AA]">Step {index + 1}</p>
                                <h3 className="mt-1 text-lg font-black leading-6 text-white">{stage.title}</h3>
                            </div>
                            <span className="rounded-full border border-[#00D1C1]/20 bg-[#00D1C1]/10 px-2 py-1 text-[10px] font-black text-[#B9FFFA]">{stage.badge}</span>
                        </div>
                        <p className="mt-4 text-4xl font-black text-[#E6FFFF]">{stage.count}</p>
                        <p className="mt-3 min-h-[112px] text-xs leading-6 text-[#9BBFC0]">{stage.ai}</p>
                    </div>
                ))}
            </div>

            <div className="relative mt-6 rounded-3xl border border-amber-300/18 bg-amber-300/8 p-5 text-amber-50">
                <p className="font-black">AI rule</p>
                <p className="mt-2 text-sm leading-7">
                    The Report must say what is confirmed, what is missing, and what is only inferred. If timestamps, event logs, parent process, hash, or process-to-network mapping are missing, the AI should say that clearly instead of guessing.
                </p>
            </div>
        </Card>
    );
}


function toReasonList(value: unknown): string[] {
    if (!value) return [];
    if (Array.isArray(value)) return value.map(normalizeText).filter(Boolean).slice(0, 6);
    if (typeof value === "string") return value.trim() ? [value] : [];
    return [];
}

function pickRiskReason(record: AnyRecord) {
    const directReasons = [
        ...toReasonList(record.reasons),
        ...toReasonList(record.suspicion_reasons),
        ...toReasonList(record.suspicionReasons),
        ...toReasonList(record.explanations),
        ...toReasonList(record.suspicious_strings),
        ...toReasonList(record.suspiciousStrings),
    ];

    const textReason = readString(record, ["reason", "message", "description", "details", "status", "risk_reason", "riskReason"], "");
    if (textReason) directReasons.push(textReason);

    const risk = riskFromValue(record.risk_level ?? record.riskLevel ?? record.severity ?? record.status) || "MEDIUM";
    const score = readString(record, ["combined_score", "combinedScore", "suspicion_score", "suspicionScore", "behavior_score", "behaviorScore", "score"], "");
    if (score) directReasons.push(`Score returned by scanner: ${score}`);

    const unique = Array.from(new Set(directReasons.map((item) => item.trim()).filter(Boolean)));
    if (unique.length > 0) return unique.slice(0, 4);
    return [`Scanner marked this record as ${risk}. The report should explain the visible evidence and say which fields are missing.`];
}

function classifyFindingType(label: string, record: AnyRecord) {
    const text = `${label} ${normalizeText(record.type)} ${normalizeText(record.event_type)} ${normalizeText(record.incident_type)}`.toLowerCase();
    if (text.includes("process")) return "Suspicious Process";
    if (text.includes("file") || text.includes("hash") || text.includes("dll")) return "File / Hash Evidence";
    if (text.includes("network") || text.includes("connection") || text.includes("dns") || text.includes("port")) return "Network Evidence";
    if (text.includes("registry") || text.includes("task") || text.includes("startup") || text.includes("wmi") || text.includes("service")) return "Persistence Evidence";
    if (text.includes("quarantine") || text.includes("recovery") || text.includes("defender")) return "Response Evidence";
    if (text.includes("incident")) return "Incident";
    return label;
}

function buildRiskReasonRows(scannerData: AnyRecord) {
    const groups: Array<{ label: string; value: unknown; priority: number }> = [
        { label: "Suspicious Processes", value: scannerData.suspiciousProcesses || scannerData.topSuspiciousProcesses, priority: 1 },
        { label: "Top Incidents", value: scannerData.topIncidents || scannerData.incidents || scannerData.simpleIncidents, priority: 2 },
        { label: "Suspicious Files", value: scannerData.suspiciousFiles || scannerData.topSuspiciousFiles || scannerData.hashThreatAnalysis, priority: 3 },
        { label: "Suspicious Network", value: scannerData.suspiciousConnections || scannerData.externalConnections || scannerData.topExternalConnections, priority: 4 },
        { label: "Persistence", value: scannerData.suspiciousTasks || scannerData.suspiciousRegistry || scannerData.suspiciousServices || scannerData.suspiciousStartups, priority: 5 },
        { label: "Defender / Quarantine", value: scannerData.quarantineResults || scannerData.quarantine || scannerData.defenderExclusions, priority: 6 },
    ];

    const rows = groups.flatMap((group) => {
        const items = asArray(group.value);
        if (items.length === 0 && hasValue(group.value)) return [{ groupLabel: group.label, record: asRecord(group.value) }];
        return items.map((item) => ({ groupLabel: group.label, record: asRecord(item) }));
    }).filter((item) => Object.keys(item.record).length > 0);

    const mapped = rows.map((item, index) => {
        const record = item.record;
        const type = classifyFindingType(item.groupLabel || "Evidence", record);
        const risk = riskFromValue(record.risk_level ?? record.riskLevel ?? record.severity ?? record.status) || (type === "Incident" ? "HIGH" : "MEDIUM");
        const reasons = pickRiskReason(record);
        const evidenceName = readString(record, ["name", "process_name", "processName", "file_name", "fileName", "TaskName", "taskName", "service_name", "serviceName", "incident_id", "incidentId", "type", "path", "remote_addr", "remoteAddress"], "Evidence item");
        const path = readString(record, ["exe", "path", "file_path", "filePath", "original_path", "originalPath", "image_path", "imagePath", "quarantine_path", "quarantinePath", "commandLine", "cmdline"], "Not returned");
        const time = pickRecordTime(record);
        const hash = readString(record, ["hash", "sha256", "md5", "file_hash", "fileHash"], "Not returned");
        const missing = [
            path === "Not returned" ? "path" : "",
            time === "Not returned" ? "timestamp" : "",
            hash === "Not returned" && type.includes("File") ? "hash" : "",
        ].filter(Boolean);
        const confidence = missing.length === 0 ? "High" : missing.length <= 1 ? "Medium" : "Low";
        return {
            id: `RR-${String(index + 1).padStart(2, "0")}`,
            type,
            risk,
            title: evidenceName,
            path,
            time,
            hash,
            reasons,
            confidence,
            missing,
            aiHint: type.includes("Network")
                ? "Only link this network evidence to malware if PID, process name, path, or timing matches."
                : type.includes("File")
                    ? "Explain file path, hash, signature/string evidence, and quarantine status. Do not claim confirmed malware without external proof."
                    : type.includes("Persistence")
                        ? "Explain that persistence means possible recurrence after restart, not guaranteed infection by itself."
                        : "Explain why the scanner raised this item and what still needs verification.",
        };
    });

    const riskOrder: Record<string, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
    return mapped.sort((a, b) => (riskOrder[a.risk] ?? 9) - (riskOrder[b.risk] ?? 9)).slice(0, 8);
}

function DashboardRiskExplanationPanel({ scannerData }: { scannerData: AnyRecord }) {
    const rows = buildRiskReasonRows(scannerData);

    return (
        <Card className="rounded-[2rem] border border-rose-300/20 bg-gradient-to-br from-rose-950/20 via-[#071923]/86 to-[#06111D] p-6 shadow-2xl">
            <div className="flex flex-col gap-2 md:flex-row md:items-end md:justify-between">
                <div>
                    <p className="text-xs font-black uppercase tracking-[0.3em] text-rose-100">Risk Explanation Engine</p>
                    <h2 className="mt-2 text-3xl font-black text-white">Why the scanner thinks this matters</h2>
                    <p className="mt-2 max-w-4xl text-sm leading-7 text-[#B7D3D6]">
                        This replaces raw noise with the exact reasons the AI must explain: finding type, risk level, evidence name, path, confidence, and missing proof.
                    </p>
                </div>
                <span className="rounded-full border border-rose-300/20 bg-rose-300/10 px-4 py-2 text-sm font-black text-rose-100">{rows.length} explanations</span>
            </div>

            {rows.length === 0 ? (
                <div className="mt-5 rounded-2xl border border-emerald-300/20 bg-emerald-950/20 p-4 text-sm leading-7 text-emerald-100/80">
                    No high-priority explanation records were returned. The AI should say that the scan did not provide a clear risky finding, not that the device is guaranteed clean.
                </div>
            ) : (
                <div className="mt-5 grid gap-4 xl:grid-cols-2">
                    {rows.map((row) => (
                        <div key={row.id} className="rounded-3xl border border-[#00D1C1]/14 bg-[#071923]/82 p-4">
                            <div className="flex flex-wrap items-start justify-between gap-3">
                                <div>
                                    <p className="text-[10px] font-black uppercase tracking-[0.24em] text-[#7FA8AA]">{row.type}</p>
                                    <h3 className="mt-1 break-words text-lg font-black text-white">{row.title}</h3>
                                </div>
                                <div className="flex gap-2">
                                    <span className="rounded-full border border-rose-300/20 bg-rose-300/10 px-3 py-1 text-xs font-black text-rose-100">{row.risk}</span>
                                    <span className="rounded-full border border-[#00D1C1]/20 bg-[#00D1C1]/10 px-3 py-1 text-xs font-black text-[#E6FFFF]">{row.confidence} confidence</span>
                                </div>
                            </div>
                            <div className="mt-3 grid gap-2 text-xs md:grid-cols-2">
                                <div className="rounded-2xl border border-[#00D1C1]/10 bg-black/22 p-3">
                                    <p className="font-black uppercase tracking-[0.18em] text-[#7FA8AA]">Path / command</p>
                                    <p className="mt-1 break-words text-[#E6FFFF]">{row.path}</p>
                                </div>
                                <div className="rounded-2xl border border-[#00D1C1]/10 bg-black/22 p-3">
                                    <p className="font-black uppercase tracking-[0.18em] text-[#7FA8AA]">Time / hash</p>
                                    <p className="mt-1 break-words text-[#E6FFFF]">{row.time} {row.hash !== "Not returned" ? `| ${row.hash}` : ""}</p>
                                </div>
                            </div>
                            <div className="mt-3 rounded-2xl border border-rose-300/12 bg-rose-950/10 p-3">
                                <p className="text-xs font-black uppercase tracking-[0.2em] text-rose-100/80">Reasons to explain</p>
                                <ul className="mt-2 space-y-1 text-sm leading-6 text-[#E6FFFF]">
                                    {row.reasons.map((reason) => <li key={reason}>• {reason}</li>)}
                                </ul>
                            </div>
                            <p className="mt-3 rounded-2xl border border-[#00D1C1]/12 bg-[#00D1C1]/8 p-3 text-xs leading-6 text-[#B9FFFA]">
                                <span className="font-black">AI rule: </span>{row.aiHint} {row.missing.length ? `Missing: ${row.missing.join(", ")}.` : "Core proof fields are present."}
                            </p>
                        </div>
                    ))}
                </div>
            )}
        </Card>
    );
}

function DashboardConfidencePanel({ scannerData, risk }: { scannerData: AnyRecord; risk: Record<RiskLevel, number> }) {
    const confirmedProcess = valueCount(scannerData.suspiciousProcesses) + valueCount(scannerData.topSuspiciousProcesses) + valueCount(scannerData.processBehaviorAnalysis) + valueCount(scannerData.attackChains);
    const confirmedFiles = valueCount(scannerData.suspiciousFiles) + valueCount(scannerData.topSuspiciousFiles) + valueCount(scannerData.hashThreatAnalysis) + valueCount(scannerData.evidenceHashes) + valueCount(scannerData.signatureChecks);
    const confirmedNetwork = valueCount(scannerData.externalConnections) + valueCount(scannerData.topExternalConnections) + valueCount(scannerData.suspiciousConnections);
    const confirmedPersistence = valueCount(scannerData.suspiciousRegistry) + valueCount(scannerData.suspiciousTasks) + valueCount(scannerData.suspiciousServices) + valueCount(scannerData.suspiciousStartups);
    const response = valueCount(scannerData.quarantineResults) + valueCount(scannerData.quarantinedFiles) + valueCount(scannerData.recoveryResults) + valueCount(scannerData.defenderStatus);
    const timeline = valueCount(scannerData.securityEvents) + valueCount(scannerData.powershellEvents) + valueCount(scannerData.prefetchFiles) + valueCount(scannerData.timeline) + valueCount(scannerData.postmortem);
    const missingCritical = [
        confirmedFiles === 0 ? "file/hash proof" : "",
        confirmedNetwork === 0 ? "process-linked network proof" : "",
        timeline === 0 ? "event timeline proof" : "",
        response === 0 ? "containment proof" : "",
    ].filter(Boolean);

    const cards = [
        { label: "Confirmed evidence", value: confirmedProcess + confirmedFiles + confirmedNetwork + confirmedPersistence, text: "Evidence the report may describe as returned by the scanner." },
        { label: "Needs verification", value: risk.CRITICAL + risk.HIGH + risk.MEDIUM, text: "Risk records that should be explained carefully before user action." },
        { label: "Timeline support", value: timeline, text: "Events, prefetch, or postmortem data that help order the story." },
        { label: "Missing proof", value: missingCritical.length, text: missingCritical.length ? missingCritical.join(", ") : "No major proof gap detected from dashboard fields." },
    ];

    return (
        <Card className="rounded-[2rem] border border-[#00D1C1]/20 bg-[#071923]/82 p-6 shadow-2xl">
            <div className="flex flex-col gap-2 md:flex-row md:items-end md:justify-between">
                <div>
                    <p className="text-xs font-black uppercase tracking-[0.3em] text-[#B9FFFA]">Evidence Confidence</p>
                    <h2 className="mt-2 text-3xl font-black text-white">What is confirmed, uncertain, or missing</h2>
                    <p className="mt-2 max-w-4xl text-sm leading-7 text-[#9BBFC0]">
                        This helps the AI avoid overclaiming. It should explain confirmed evidence first, then clearly say what still needs verification.
                    </p>
                </div>
                <span className="rounded-full border border-[#00D1C1]/20 bg-[#00D1C1]/10 px-4 py-2 text-sm font-black text-[#E6FFFF]">No antivirus-style guessing</span>
            </div>
            <div className="mt-5 grid gap-4 md:grid-cols-2 xl:grid-cols-4">
                {cards.map((card) => (
                    <div key={card.label} className="rounded-3xl border border-[#00D1C1]/16 bg-[#0A1726]/78 p-4">
                        <p className="text-xs font-black uppercase tracking-[0.22em] text-[#7FA8AA]">{card.label}</p>
                        <p className="mt-2 text-4xl font-black text-white">{card.value}</p>
                        <p className="mt-2 text-xs leading-6 text-[#9BBFC0]">{card.text}</p>
                    </div>
                ))}
            </div>
        </Card>
    );
}



function dashboardExplanationForKey(key: string, label: string) {
    const explanations: Record<string, string> = {
        suspiciousProcesses: "Processes that the cyber agent marked for review. The report explains the process name, path, command line, parent process, risk reason, and why this is not automatically confirmed malware.",
        topSuspiciousProcesses: "The highest-priority process findings. The report starts with these when describing the possible entry point or first visible activity.",
        runningProcessesRaw: "The raw process list collected before filtering. The report uses it to show that the agent collected broad evidence first, then narrowed it down to suspicious behavior.",
        processes: "Normal and collected process inventory. The report mentions it as supporting context, not as an attack by itself.",
        processBehaviorAnalysis: "Behavior scoring output. The report explains the exact reasons behind suspicion, such as strange path, parent process, CPU/RAM usage, external connection, or baseline change.",
        attackChains: "Parent-child process chains. The report explains the execution story: which process started another process and how that can support an incident timeline.",
        processRelationships: "Process relationship evidence. The report uses it to connect suspicious processes to their parents or children.",
        parentChildRelationships: "Parent and child process links. The report explains whether a process was launched by a normal parent or a risky parent like PowerShell or CMD.",
        suspiciousConnections: "Network connections that need review. The report explains destination, port, process link, and whether the communication is confirmed or only suspicious.",
        externalConnections: "Public IP communication. The report explains possible internet impact, but only links it to a process when PID, name, path, or timing supports that.",
        topExternalConnections: "Highest-priority external connections. The report uses them to explain possible outbound communication.",
        networkConnections: "All network connection records. The report uses them as context and separates normal local traffic from risky external traffic.",
        dnsCache: "DNS cache evidence. The report explains domains contacted or resolved, but avoids claiming compromise from DNS alone.",
        listeningPorts: "Open/listening ports. The report explains whether the device had services waiting for connections.",
        firewallStatus: "Firewall state. The report explains whether Windows Firewall was enabled and how that affects exposure.",
        firewallRules: "Firewall rules. The report explains any allowed/blocked rules that may matter to the investigation.",
        suspiciousFiles: "Suspicious file artifacts. The report explains path, extension, hash, signature status, and why the file needs review.",
        topSuspiciousFiles: "Highest-priority file findings. The report uses these as file proof when explaining a suspected incident.",
        hashThreatAnalysis: "Hash analysis output. The report explains the file identity and whether the hash needs threat intelligence verification.",
        evidenceHashes: "Raw hashes collected for evidence integrity. The report uses them as file fingerprints, not as automatic proof of malware.",
        signatureChecks: "Digital signature verification. The report explains whether a file is trusted, unsigned, Microsoft-signed, or requires manual review.",
        suspiciousRegistry: "Registry entries that may indicate persistence. The report explains whether an item can run again after reboot or login.",
        registryAutoruns: "Autorun registry locations. The report explains startup persistence and whether entries look normal or suspicious.",
        registryServices: "Registry service entries. The report explains services that may persist on the system.",
        scheduledTasks: "Scheduled task inventory. The report explains recurring execution and whether commands/scripts are risky.",
        suspiciousTasks: "Scheduled tasks that need review. The report explains the trigger, command, path, and persistence risk.",
        startupItems: "Startup folder or startup application items. The report explains what may launch automatically when the user signs in.",
        suspiciousStartups: "Suspicious startup entries. The report explains why these may survive reboot/login.",
        services: "Windows service inventory. The report explains services as background execution context.",
        suspiciousServices: "Services with risky binary paths, names, or behavior. The report explains persistence and privilege impact.",
        wmiConsumers: "WMI event consumers. The report explains stealthy persistence when present.",
        wmiFilters: "WMI filters. The report explains conditions that may trigger WMI-based persistence.",
        chromeExtensions: "Browser extension evidence. The report explains extension risk only when permissions/source look suspicious.",
        prefetchFiles: "Prefetch execution artifacts. The report uses them to support whether a program ran before.",
        hostsEntries: "Hosts file entries. The report explains local domain redirection or suspicious overrides.",
        securityEvents: "Windows Security event logs. The report uses them for timeline support and account/activity context.",
        powershellEvents: "PowerShell event logs. The report explains script or command execution evidence.",
        eventLogs: "Windows event logs. The report uses them to support the incident sequence and confidence.",
        localUsers: "Local user accounts. The report explains account context and avoids calling accounts suspicious without evidence.",
        adminUsers: "Administrator group members. The report explains privilege exposure and who could make system changes.",
        suspiciousUsers: "Accounts that need review. The report explains why the account is unusual or risky.",
        suspiciousDlls: "Suspicious DLL evidence. The report explains DLL hijacking or recently modified library risk when present.",
        defenderStatus: "Windows Defender status. The report explains protection state and whether antivirus was active.",
        defenderExclusions: "Defender exclusions. The report explains whether excluded paths may hide suspicious files from scanning.",
        antivirusStatus: "Antivirus status. The report explains what protection was detected.",
        quarantine: "Quarantine capability/output. The report explains that quarantine means isolation, not deletion.",
        quarantineResults: "Quarantine action results. The report explains what was isolated, what failed, and why.",
        quarantinedFiles: "Files already isolated. The report explains what evidence was preserved.",
        recovery: "Recovery module output. The report explains cleanup or restoration checks.",
        recoveryResults: "Recovery results. The report explains what was repaired, skipped, or still needs action.",
        postmortem: "Postmortem analysis. The report explains root cause, lessons learned, and final recommendations.",
        timeline: "Timeline evidence. The report explains the order of events and clearly marks inferred timing.",
        aiSummary: "AI summary returned from the backend. The report can reuse it, but must still stay grounded in the scanner fields.",
        incidentSummary: "Incident summary created from cyber evidence. The report explains it as a summary, not as extra proof by itself.",
        reportPath: "Generated report path. The report tells the user where exported evidence/report output was saved.",
        reportLocation: "Report output location. The report explains where files were written.",
        quarantineDirectory: "Quarantine folder path. The report explains where isolated files were placed.",
        baseline: "Baseline comparison. The report explains what looks new or different from known-normal behavior.",
        systemInfo: "Device and scan metadata. The report explains machine, OS, user, scan mode, and read-only status.",
        dataCollection: "Collection status. The report explains what the cyber agent successfully collected.",
        normalizedEvidence: "Normalized evidence. The report explains that raw scanner data was converted into consistent evidence records.",
        incidents: "Incident records. The report explains the correlated story and supporting evidence.",
        topIncidents: "Highest-priority incidents. The report uses these as the main investigation narrative.",
        correlatedIncidents: "Correlated incident groups. The report explains how multiple signals were connected.",
        simpleIncidents: "Simplified incident records. The report uses them for readable user-facing explanation.",
    };
    return explanations[key] || `${label} was returned by the dashboard. The report explains what this module means, what evidence it contains, and what the user should understand without overclaiming.`;
}

function buildDashboardEvidenceReportRows(scannerData: AnyRecord) {
    const extraItems: ScannerItem[] = [
        { key: "runningProcessesRaw", label: "Running Processes Raw", description: "Raw process collection before suspicious filtering." },
        { key: "baseline", label: "Baseline Comparison", description: "Known-normal comparison and new/unusual process context." },
    ];
    const seen = new Set<string>();
    const rows: Array<{ key: string; label: string; section: string; count: number; description: string; explanation: string; value: unknown }> = [];
    const pushItem = (item: ScannerItem, section: string) => {
        if (seen.has(item.key)) return;
        seen.add(item.key);
        const value = scannerData[item.key];
        const count = valueCount(value);
        if (count <= 0) return;
        rows.push({
            key: item.key,
            label: item.label,
            section,
            count,
            description: item.description,
            explanation: dashboardExplanationForKey(item.key, item.label),
            value,
        });
    };
    SCANNER_SECTIONS.forEach((section) => section.items.forEach((item) => pushItem(item, section.label)));
    extraItems.forEach((item) => pushItem(item, "Dashboard Added Cyber Evidence"));
    return rows.sort((a, b) => b.count - a.count || a.section.localeCompare(b.section));
}

function ReportDashboardEvidenceExplanation({ scannerData }: { scannerData: AnyRecord }) {
    const rows = buildDashboardEvidenceReportRows(scannerData);
    const total = rows.reduce((sum, row) => sum + row.count, 0);
    return (
        <Card className="rounded-[2rem] border border-[#00D1C1]/20 bg-[#071923]/82 p-6 shadow-2xl print:break-inside-avoid">
            <div className="flex flex-col gap-2 md:flex-row md:items-end md:justify-between">
                <div>
                    <p className="text-xs font-black uppercase tracking-[0.3em] text-[#B9FFFA]">Dashboard Evidence Explanation</p>
                    <h2 className="mt-2 text-3xl font-black text-white">Every dashboard output explained in the report</h2>
                    <p className="mt-2 max-w-4xl text-sm leading-7 text-[#B7D3D6]">
                        Any module that appears in the Dashboard tab is summarized here so the Report tab explains the same cyber evidence instead of only showing charts.
                    </p>
                </div>
                <span className="rounded-full border border-[#00D1C1]/20 bg-[#00D1C1]/10 px-4 py-2 text-sm font-black text-[#E6FFFF]">
                    {rows.length} modules / {total} records
                </span>
            </div>

            {rows.length === 0 ? (
                <div className="mt-5 rounded-2xl border border-emerald-300/20 bg-emerald-950/20 p-4 text-sm leading-7 text-emerald-100/80">
                    No dashboard modules returned data yet. Run or open a scan first, then this section will explain each visible dashboard output.
                </div>
            ) : (
                <div className="mt-5 grid gap-4 xl:grid-cols-2">
                    {rows.map((row) => (
                        <details key={row.key} className="rounded-3xl border border-[#00D1C1]/16 bg-[#0A1726]/78 p-4" open={rows.length <= 8}>
                            <summary className="cursor-pointer list-none">
                                <div className="flex flex-wrap items-start justify-between gap-3">
                                    <div>
                                        <p className="text-xs font-black uppercase tracking-[0.22em] text-[#7FA8AA]">{row.section}</p>
                                        <h3 className="mt-1 text-lg font-black text-white">{row.label}</h3>
                                        <p className="mt-1 text-xs leading-5 text-[#9BBFC0]">{row.description}</p>
                                    </div>
                                    <span className="rounded-full border border-[#00D1C1]/20 bg-[#00D1C1]/10 px-3 py-1 text-xs font-black text-[#E6FFFF]">
                                        {row.count} records
                                    </span>
                                </div>
                            </summary>
                            <div className="mt-4 rounded-2xl border border-[#00D1C1]/12 bg-black/22 p-4">
                                <p className="text-xs font-black uppercase tracking-[0.22em] text-[#B9FFFA]">Report explanation</p>
                                <p className="mt-2 text-sm leading-7 text-[#E6FFFF]">{row.explanation}</p>
                            </div>
                            <div className="mt-4">
                                <TablePreview value={row.value} />
                            </div>
                        </details>
                    ))}
                </div>
            )}
        </Card>
    );
}

function ReportCyberEvidenceFlow({ scannerData }: { scannerData: AnyRecord }) {
    const steps = [
        {
            title: "1. Raw collection",
            count: valueCount(scannerData.runningProcessesRaw) + valueCount(scannerData.dataCollection) + valueCount(scannerData.baseline),
            text: "The cyber agent first collects raw Windows evidence such as baseline and running process records before judging risk. Device metadata is already shown in the scan header, so it is not repeated here.",
        },
        {
            title: "2. Behavior scoring",
            count: valueCount(scannerData.processBehaviorAnalysis) + valueCount(scannerData.attackChains),
            text: "The tool then looks for suspicious behavior: unusual path, high resource usage, parent process, external connection, baseline change, and attack-chain clues.",
        },
        {
            title: "3. Suspicious result",
            count: valueCount(scannerData.suspiciousProcesses) + valueCount(scannerData.topSuspiciousProcesses) + valueCount(scannerData.incidents),
            text: "Only after collection and behavior analysis should the report say a process or incident needs review. High priority does not automatically mean confirmed malware.",
        },
        {
            title: "4. File proof",
            count: valueCount(scannerData.suspiciousFiles) + valueCount(scannerData.evidenceHashes) + valueCount(scannerData.hashThreatAnalysis) + valueCount(scannerData.signatureChecks),
            text: "Hashes and signature checks help identify the file and reduce false positives before recommending quarantine or manual review.",
        },
        {
            title: "5. Impact and persistence",
            count: getNetworkEvidenceTotal(scannerData) + sectionTotal(scannerData, "persistence"),
            text: "Network and persistence evidence explain whether the activity communicated outside the device or could return after restart.",
        },
        {
            title: "6. Response and confidence",
            count: valueCount(scannerData.quarantineResults) + valueCount(scannerData.recoveryResults) + valueCount(scannerData.timeline) + valueCount(scannerData.postmortem),
            text: "The report should finish with containment status, recovery evidence, timeline confidence, and what still needs verification.",
        },
    ];

    return (
        <Card className="rounded-[2rem] border border-[#00D1C1]/20 bg-gradient-to-br from-[#071923] via-[#06303B]/40 to-[#06111D] p-6 print:break-inside-avoid">
            <div className="flex flex-col gap-2 md:flex-row md:items-end md:justify-between">
                <div>
                    <p className="text-xs font-black uppercase tracking-[0.3em] text-[#B9FFFA]">Cyber Evidence Flow</p>
                    <h2 className="mt-2 text-3xl font-black text-white">How the AI should explain the cyber output</h2>
                    <p className="mt-2 max-w-4xl text-sm leading-7 text-[#B7D3D6]">
                        This keeps the Report tab connected to the Cyber Agent. The AI should explain the flow from raw evidence to behavior analysis to final recommendation, instead of jumping straight to a malware verdict.
                    </p>
                </div>
                <span className="rounded-full border border-[#00D1C1]/25 bg-[#00D1C1]/10 px-4 py-2 text-sm font-black text-[#E6FFFF]">No guessing</span>
            </div>
            <div className="mt-5 grid gap-4 md:grid-cols-2 xl:grid-cols-3">
                {steps.map((step) => (
                    <div key={step.title} className="rounded-3xl border border-[#00D1C1]/16 bg-[#0A1726]/78 p-4">
                        <p className="text-sm font-black text-white">{step.title}</p>
                        <p className="mt-2 text-4xl font-black text-[#B9FFFA]">{step.count}</p>
                        <p className="mt-2 text-xs leading-6 text-[#9BBFC0]">{step.text}</p>
                    </div>
                ))}
            </div>
        </Card>
    );
}

function ReportRiskClassificationExplanation({ scannerData, risk }: { scannerData: AnyRecord; risk: Record<RiskLevel, number> }) {
    const rows = buildRiskReasonRows(scannerData);
    const topRows = rows.slice(0, 5);
    return (
        <Card className="rounded-[2rem] border border-rose-300/20 bg-gradient-to-br from-[#071923] via-rose-950/14 to-[#06111D] p-6 print:break-inside-avoid">
            <div className="flex flex-col gap-2 md:flex-row md:items-end md:justify-between">
                <div>
                    <p className="text-xs font-black uppercase tracking-[0.3em] text-rose-100">Risk Classification Explanation</p>
                    <h2 className="mt-2 text-3xl font-black text-white">Why items are Critical, High, Medium, or Low</h2>
                    <p className="mt-2 max-w-4xl text-sm leading-7 text-[#B7D3D6]">
                        The report must explain risk as evidence-based investigation output, not as a confirmed antivirus verdict. A finding can be suspicious without being a confirmed virus.
                    </p>
                </div>
                <div className="rounded-2xl border border-rose-300/20 bg-rose-300/10 px-4 py-3 text-center">
                    <p className="text-2xl font-black text-white">{risk.CRITICAL + risk.HIGH + risk.MEDIUM}</p>
                    <p className="text-[10px] font-black uppercase tracking-[0.22em] text-rose-100/80">Review items</p>
                </div>
            </div>
            <div className="mt-5 grid gap-4 lg:grid-cols-[0.85fr_1.15fr]">
                <div className="rounded-3xl border border-[#00D1C1]/14 bg-[#0A1726]/78 p-4">
                    <p className="text-xs font-black uppercase tracking-[0.22em] text-[#B9FFFA]">Classification rule for the user</p>
                    <div className="mt-3 space-y-3 text-sm leading-7 text-[#E6FFFF]">
                        <p><span className="font-black">Critical:</span> immediate containment evidence or confirmed severe incident.</p>
                        <p><span className="font-black">High:</span> strong suspicious behavior such as dangerous process name/path, risky command line, persistence, or linked external communication.</p>
                        <p><span className="font-black">Medium:</span> suspicious but incomplete evidence that needs review.</p>
                        <p><span className="font-black">Low:</span> low-risk or mostly normal records that should be documented, not treated as malware.</p>
                    </div>
                </div>
                <div className="space-y-3">
                    {topRows.length === 0 ? (
                        <div className="rounded-3xl border border-emerald-300/20 bg-emerald-950/20 p-4 text-sm text-emerald-100/80">
                            No risk explanation rows were returned. The report should say no strong suspicious finding was available in the evidence board.
                        </div>
                    ) : topRows.map((row) => (
                        <div key={row.id} className="rounded-3xl border border-[#00D1C1]/14 bg-[#071923]/82 p-4">
                            <div className="flex flex-wrap items-center justify-between gap-3">
                                <div>
                                    <p className="text-xs font-black uppercase tracking-[0.2em] text-[#7FA8AA]">{row.type}</p>
                                    <h3 className="mt-1 text-lg font-black text-white">{row.title}</h3>
                                </div>
                                <span className="rounded-full border border-rose-300/20 bg-rose-300/10 px-3 py-1 text-xs font-black text-rose-100">{row.risk} / {row.confidence}</span>
                            </div>
                            <p className="mt-2 text-sm leading-6 text-[#B7D3D6]">{row.reasons.join(" • ")}</p>
                            <p className="mt-2 text-xs leading-6 text-[#B9FFFA]">Report wording: explain this as <span className="font-black">{row.type}</span>. Do not call it a confirmed virus unless hash, signature, sandbox, or threat intelligence confirms it.</p>
                        </div>
                    ))}
                </div>
            </div>
        </Card>
    );
}


function AdditiveCyberEvidencePanel({ scannerData }: { scannerData: AnyRecord }) {
    const rows = [
        {
            key: "runningProcessesRaw",
            label: "Running Processes Raw",
            section: "Dashboard / System Activity",
            value: scannerData.runningProcessesRaw || scannerData.processes,
            note: "All collected process records before suspicious filtering.",
        },
        {
            key: "processBehaviorAnalysis",
            label: "Process Behavior Analysis",
            section: "Dashboard / Needs Review",
            value: scannerData.processBehaviorAnalysis,
            note: "Behavior score and reasons: path, parent, CPU/RAM, network, baseline.",
        },
        {
            key: "attackChains",
            label: "Attack Chains",
            section: "Dashboard / Needs Review",
            value: scannerData.attackChains || scannerData.parentChildRelationships || scannerData.processRelationships,
            note: "Parent-child process story: who started who.",
        },
        {
            key: "evidenceHashes",
            label: "Evidence Hashes",
            section: "Dashboard / Incident & Response",
            value: scannerData.evidenceHashes || scannerData.hashThreatAnalysis,
            note: "File identity evidence such as sha256/md5/hash rows.",
        },
        {
            key: "signatureChecks",
            label: "Digital Signature Checks",
            section: "Dashboard / Incident & Response",
            value: scannerData.signatureChecks,
            note: "Publisher / Microsoft signed / verification evidence.",
        },
        {
            key: "baseline",
            label: "Baseline Comparison",
            section: "Dashboard / System Activity",
            value: scannerData.baseline,
            note: "Known-normal comparison to detect new or unusual processes.",
        },
    ];

    return (
        <Card className="rounded-[2rem] border border-fuchsia-300/25 bg-gradient-to-br from-[#120B24] via-[#071923] to-slate-950 p-6 shadow-2xl">
            <div className="flex flex-col gap-3 md:flex-row md:items-start md:justify-between">
                <div>
                    <p className="text-xs font-black uppercase tracking-[0.32em] text-fuchsia-200">Expanded Cyber Evidence</p>
                    <h2 className="mt-2 text-3xl font-black text-white">Additional cyber evidence from the scanner</h2>
                    <p className="mt-2 max-w-4xl text-sm leading-7 text-[#B7D3D6]">
                        This section keeps the same dashboard style and shows the extra cyber modules that were not visible before. Empty modules stay visible so you can confirm whether the scanner returned that data.
                    </p>
                </div>
                <span className="rounded-full border border-fuchsia-300/25 bg-fuchsia-300/10 px-4 py-2 text-sm font-black text-fuchsia-100">Cyber modules added</span>
            </div>

            <div className="mt-5 grid gap-4 xl:grid-cols-2">
                {rows.map((row) => {
                    const count = valueCount(row.value);
                    return (
                        <div key={row.key} className="rounded-3xl border border-[#00D1C1]/16 bg-[#071923]/82 p-4">
                            <div className="flex flex-wrap items-start justify-between gap-3">
                                <div>
                                    <p className="text-xs font-black uppercase tracking-[0.22em] text-[#7FA8AA]">{row.section}</p>
                                    <h3 className="mt-1 text-lg font-black text-white">{row.label}</h3>
                                    <p className="mt-1 text-xs leading-5 text-[#9BBFC0]">{row.note}</p>
                                </div>
                                <span className={`rounded-full border px-3 py-1 text-xs font-black ${count > 0 ? "border-emerald-300/25 bg-emerald-300/10 text-emerald-100" : "border-amber-300/25 bg-amber-300/10 text-amber-100"}`}>
                                    {count > 0 ? `${count} records` : "0 / not returned"}
                                </span>
                            </div>
                            <div className="mt-3">
                                {count > 0 ? <TablePreview value={row.value} /> : (
                                    <p className="rounded-2xl border border-amber-300/15 bg-amber-300/8 p-3 text-sm leading-6 text-amber-100">
                                        The UI part is added, but this scan did not return data for <span className="font-black">{row.label}</span>. If the cyber agent returns this key in another scan, it will appear here automatically.
                                    </p>
                                )}
                            </div>
                        </div>
                    );
                })}
            </div>
        </Card>
    );
}

function DashboardView({ scanResults }: { scanResults: ScanResults | null }) {
    const scannerData = useMemo(
        () => buildScannerData(scanResults),
        [scanResults],
    );
    const risk = useMemo(() => calcRisk(scannerData), [scannerData]);
    const sources = buildDataSources(scanResults);
    const importantTotal = getImportantTotal(scannerData);
    const status = readString(asRecord(scanResults), ["status", "phase"], "No active scan");
    const scanId = readString(asRecord(scanResults), ["scanId", "id"], "");
    const hasScan = Boolean(scanResults);

    const processes = valueCount(scannerData.processes) || readNumber(asRecord(scanResults), ["processesAnalyzed"]);
    const behaviorEvidence = valueCount(scannerData.processBehaviorAnalysis) + valueCount(scannerData.attackChains);
    const suspiciousProcesses = valueCount(scannerData.suspiciousProcesses) + valueCount(scannerData.topSuspiciousProcesses) + behaviorEvidence;
    const suspiciousFiles = valueCount(scannerData.suspiciousFiles) + valueCount(scannerData.topSuspiciousFiles) + valueCount(scannerData.hashThreatAnalysis) + valueCount(scannerData.evidenceHashes) + valueCount(scannerData.signatureChecks);
    const external = getExternalNetworkRecords(scannerData);
    const network = getNetworkEvidenceTotal(scannerData);
    const incidents = valueCount(scannerData.incidents) + valueCount(scannerData.topIncidents) + valueCount(scannerData.correlatedIncidents) + valueCount(scannerData.simpleIncidents);
    const persistence = valueCount(scannerData.suspiciousRegistry) + valueCount(scannerData.suspiciousTasks) + valueCount(scannerData.suspiciousServices) + valueCount(scannerData.suspiciousStartups) + valueCount(scannerData.registryAutoruns) + valueCount(scannerData.scheduledTasks) + valueCount(scannerData.wmiConsumers) + valueCount(scannerData.wmiFilters);
    const response = valueCount(scannerData.defenderStatus) + valueCount(scannerData.defenderExclusions) + valueCount(scannerData.quarantine) + valueCount(scannerData.quarantineResults) + valueCount(scannerData.quarantinedFiles) + valueCount(scannerData.recovery) + valueCount(scannerData.recoveryResults);
    const timelineEvidence = valueCount(scannerData.securityEvents) + valueCount(scannerData.powershellEvents) + valueCount(scannerData.eventLogs) + valueCount(scannerData.prefetchFiles) + valueCount(scannerData.postmortem) + valueCount(scannerData.timeline);

    const modelInputText = normalizeText(firstAvailable(sources, [
        "modelInputText",
        "aiModelInput",
        "ai_model_input",
        "investigationContext",
        "incidentSummary",
        "incident_summary",
    ]));

    const riskLabel =
        risk.CRITICAL > 0
            ? "Critical evidence"
            : risk.HIGH > 0
                ? "High priority evidence"
                : importantTotal > 0
                    ? "Needs AI review"
                    : hasScan
                        ? "No major evidence"
                        : "No scan loaded";

    const aiBrief = [
        {
            label: "Verdict",
            value: riskLabel,
            detail: "This is the first line the AI should explain to the user.",
        },
        {
            label: "First thing to inspect",
            value: behaviorEvidence > 0 ? "Process behavior evidence" : suspiciousProcesses > 0 ? "Suspicious process evidence" : incidents > 0 ? "Incident evidence" : external > 0 ? "External network evidence" : "No clear starting point",
            detail: behaviorEvidence > 0
                ? "Start from raw process collection, then explain behavior score, parent chain, path, network, hash, and reasons."
                : suspiciousProcesses > 0
                    ? "The AI should start with process name, PID, path, command line, parent process, user, hash, and reason."
                    : "The AI must not invent an entry point if the scan did not return one.",
        },
        {
            label: "Behavior scoring",
            value: behaviorEvidence,
            detail: behaviorEvidence > 0
                ? "Explain why the cyber engine raised suspicion: unusual path, CPU/RAM, parent process, external connection, baseline change, or threads."
                : "No separate behavior scoring evidence was returned; use process evidence only.",
        },
        {
            label: "Possible persistence",
            value: persistence,
            detail: persistence > 0
                ? "Explain tasks, registry autoruns, services, startup, or WMI as possible restart mechanisms."
                : "Do not claim malware survives reboot without persistence evidence.",
        },
        {
            label: "Network story",
            value: network,
            detail: external > 0
                ? "Link external connections to a process only if PID/name/path/timing matches."
                : "External communication is not confirmed from this dashboard.",
        },
        {
            label: "Response status",
            value: response,
            detail: response > 0
                ? "Explain Defender, quarantine, recovery, access denied, and what still needs manual verification."
                : "Do not tell the user the device is clean until recovery or a follow-up scan confirms it.",
        },
        {
            label: "Timeline confidence",
            value: timelineEvidence,
            detail: timelineEvidence > 0
                ? "The AI can use returned timestamps, event logs, prefetch, or postmortem evidence to build order."
                : "Timeline order is low confidence. The AI should say the sequence is inferred.",
        },
    ];

    const evidenceGroups = [
        {
            title: "1. AI Entry Point",
            subtitle: "What probably started the investigation.",
            count: suspiciousProcesses + incidents,
            tone: "border-rose-300/20 bg-rose-950/20",
            modules: [
                { label: "Raw Processes", value: scannerData.runningProcessesRaw || scannerData.processes },
                { label: "Behavior Analysis", value: scannerData.processBehaviorAnalysis },
                { label: "Suspicious Processes", value: scannerData.suspiciousProcesses || scannerData.topSuspiciousProcesses },
                { label: "Top Incidents", value: scannerData.topIncidents || scannerData.incidents || scannerData.simpleIncidents },
                { label: "Attack / Process Tree", value: scannerData.attackChains || scannerData.parentChildRelationships || scannerData.processRelationships },
            ],
            aiHint: "Start the report here. Explain the process/incident first, then say what is confirmed and what is missing.",
        },
        {
            title: "2. Files & Hashes",
            subtitle: "The actual file evidence behind the alert.",
            count: suspiciousFiles,
            tone: "border-orange-300/20 bg-orange-950/20",
            modules: [
                { label: "Suspicious Files", value: scannerData.suspiciousFiles || scannerData.topSuspiciousFiles },
                { label: "Evidence Hashes", value: scannerData.evidenceHashes },
                { label: "Hash Threat Analysis", value: scannerData.hashThreatAnalysis },
                { label: "Digital Signatures", value: scannerData.signatureChecks },
                { label: "Suspicious DLLs", value: scannerData.suspiciousDlls },
            ],
            aiHint: "Use file path, hash, signature, suspicious strings, and quarantine status. Do not call it malware without evidence.",
        },
        {
            title: "3. Network Impact",
            subtitle: "Whether the device talked outside or opened risky ports.",
            count: network,
            tone: "border-cyan-300/20 bg-cyan-950/20",
            modules: [
                { label: "External Connections", value: scannerData.externalConnections || scannerData.topExternalConnections },
                { label: "Network Connections", value: scannerData.networkConnections },
                { label: "DNS / Listening Ports", value: scannerData.dnsCache || scannerData.listeningPorts },
                { label: "Firewall", value: scannerData.firewallStatus || scannerData.firewallRules },
            ],
            aiHint: "Only say C2/exfiltration if network evidence links to the suspicious process by PID, path, name, or timing.",
        },
        {
            title: "4. Persistence Evidence",
            subtitle: "Anything that can make the activity come back after restart.",
            count: persistence,
            tone: "border-amber-300/20 bg-amber-950/20",
            modules: [
                { label: "Scheduled Tasks", value: scannerData.suspiciousTasks || scannerData.scheduledTasks },
                { label: "Registry Autoruns", value: scannerData.suspiciousRegistry || scannerData.registryAutoruns },
                { label: "Startup / Services", value: scannerData.suspiciousStartups || scannerData.suspiciousServices || scannerData.services },
                { label: "WMI", value: scannerData.wmiConsumers || scannerData.wmiFilters },
            ],
            aiHint: "Explain persistence as possible recurrence. If timestamp or command is missing, say persistence is not fully proven.",
        },
        {
            title: "5. Protection & Response",
            subtitle: "What Defender/quarantine/recovery did after detection.",
            count: response,
            tone: "border-emerald-300/20 bg-emerald-950/20",
            modules: [
                { label: "Defender Status", value: scannerData.defenderStatus || scannerData.antivirusStatus },
                { label: "Defender Exclusions", value: scannerData.defenderExclusions },
                { label: "Quarantine", value: scannerData.quarantineResults || scannerData.quarantine || scannerData.quarantinedFiles },
                { label: "Recovery", value: scannerData.recoveryResults || scannerData.recovery },
            ],
            aiHint: "Translate tool output to human language: succeeded, blocked, access denied, needs admin, or needs manual verification.",
        },
        {
            title: "6. Timeline & Confidence",
            subtitle: "Evidence that helps the AI avoid guessing the order of events.",
            count: timelineEvidence,
            tone: "border-violet-300/20 bg-violet-950/20",
            modules: [
                { label: "Security Events", value: scannerData.securityEvents },
                { label: "PowerShell Events", value: scannerData.powershellEvents },
                { label: "Prefetch", value: scannerData.suspiciousPrefetch || scannerData.prefetchFiles },
                { label: "Postmortem", value: scannerData.postmortem || scannerData.postmortemReport },
            ],
            aiHint: "This is only the quick timeline signal. The full incident timeline appears below with every checkpoint, missing fields, confidence, and AI interpretation.",
        },
    ];

    const activeGroups = evidenceGroups.filter((group) => group.count > 0);
    const modelInputPreview = modelInputText || [
        `Scan status: ${status}`,
        `Risk verdict: ${riskLabel}`,
        `Processes analyzed: ${processes}`,
        `Suspicious processes: ${suspiciousProcesses}`,
        `Network evidence records: ${network}`,
        `Persistence records: ${persistence}`,
        `Response records: ${response}`,
        `Incidents: ${incidents}`,
    ].join("\n");

    return (
        <div className="space-y-8">
            <section className="relative overflow-hidden rounded-[2rem] border border-cyan-400/20 bg-gradient-to-br from-slate-950 via-teal-950 to-slate-950 p-8 shadow-2xl">
                <div className="absolute right-0 top-0 h-52 w-52 rounded-full bg-cyan-400/20 blur-3xl" />
                <div className="absolute bottom-0 left-0 h-52 w-52 rounded-full bg-emerald-400/10 blur-3xl" />
                <div className="relative grid gap-6 xl:grid-cols-[1.05fr_0.95fr]">
                    <div>
                        <p className="text-sm font-bold uppercase tracking-[0.35em] text-[#B9FFFA]">AI-ready Cyber Dashboard</p>
                        <h1 className="mt-3 text-4xl font-black text-white md:text-6xl">{riskLabel}</h1>
                        <p className="mt-4 max-w-3xl text-lg leading-relaxed text-[#B7D3D6]">
                            This dashboard is now the raw cyber evidence layer for the AI. It hides normal noise and shows only the data that helps the AI explain the incident in the Report tab.
                        </p>
                        <div className="mt-6 flex flex-wrap gap-3 text-sm">
                            <span className="rounded-full border border-[#00D1C1]/30 bg-[#00D1C1]/10 px-4 py-2 text-[#E6FFFF]">Status: {status}</span>
                            <span className="rounded-full border border-[#00D1C1]/30 bg-[#00D1C1]/10 px-4 py-2 text-[#E6FFFF]">Scan ID: {shortId(scanId)}</span>
                            <span className="rounded-full border border-[#00D1C1]/30 bg-[#00D1C1]/10 px-4 py-2 text-[#E6FFFF]">Completed: {formatDate(scanResults?.completedAt || scanResults?.scanDate)}</span>
                        </div>
                        <DeviceScanDetailsPills scanResults={scanResults} scannerData={scannerData} sources={sources} />
                    </div>
                    <div className="space-y-4">
                        <div className="rounded-3xl border border-cyan-400/20 bg-black/20 p-5">
                            <p className="text-sm uppercase tracking-[0.25em] text-[#B9FFFA]/70">Risk Signal</p>
                            <div className="mt-5 grid grid-cols-2 gap-3">
                                <MetricCard title="Critical" value={risk.CRITICAL} hint="Immediate" tone="red" />
                                <MetricCard title="High" value={risk.HIGH} hint="Priority" tone="orange" />
                                <MetricCard title="Medium" value={risk.MEDIUM} hint="Review" tone="yellow" />
                                <MetricCard title="Low" value={risk.LOW} hint="Monitor" tone="green" />
                            </div>
                        </div>
                    </div>
                </div>
            </section>

            <div className="grid gap-4 md:grid-cols-4">
                <MetricCard title="Processes" value={processes} hint="All collected process records" />
                <MetricCard title="Suspicious" value={importantTotal} hint="Only evidence needing review" tone={importantTotal ? "red" : "green"} />
                <MetricCard title="Network" value={network} hint={`${external} external records tracked separately`} tone="purple" />
                <MetricCard title="Persistence" value={persistence} hint="Tasks, autoruns, services, WMI" tone={persistence ? "orange" : "green"} />
            </div>

            <CommandStatsShowcase scannerData={scannerData} risk={risk} importantTotal={importantTotal} />

            <AdditiveCyberEvidencePanel scannerData={scannerData} />

            <DashboardRiskExplanationPanel scannerData={scannerData} />

            <DashboardConfidencePanel scannerData={scannerData} risk={risk} />

            <Card className="rounded-[2rem] border border-[#00D1C1]/20 bg-[#071923]/82 p-6 shadow-2xl">
                <div className="flex flex-col gap-2 md:flex-row md:items-end md:justify-between">
                    <div>
                        <p className="text-xs font-black uppercase tracking-[0.3em] text-[#B9FFFA]">Dashboard Contract</p>
                        <h2 className="mt-2 text-3xl font-black text-white">What the AI should understand from this scan</h2>
                        <p className="mt-2 max-w-4xl text-sm leading-7 text-[#9BBFC0]">
                            The dashboard is not the final report. It is a clean evidence board. The Report tab should read these groups and explain them to the user as a story: entry point, file evidence, network impact, persistence, response, and confidence.
                        </p>
                    </div>
                    <span className="rounded-full border border-[#00D1C1]/20 bg-[#00D1C1]/10 px-4 py-2 text-sm font-black text-[#E6FFFF]">AI input ready</span>
                </div>
                <div className="mt-5 grid gap-3 md:grid-cols-2 xl:grid-cols-3">
                    {aiBrief.map((item) => (
                        <div key={item.label} className="rounded-2xl border border-[#00D1C1]/16 bg-[#0A1726]/78 p-4">
                            <p className="text-xs font-black uppercase tracking-[0.22em] text-[#7FA8AA]">{item.label}</p>
                            <p className="mt-2 break-words text-2xl font-black text-white">{item.value}</p>
                            <p className="mt-2 text-xs leading-6 text-[#9BBFC0]">{item.detail}</p>
                        </div>
                    ))}
                </div>
            </Card>

            {activeGroups.length === 0 ? (
                <Card className="rounded-[2rem] border border-emerald-300/20 bg-emerald-950/20 p-6 shadow-2xl">
                    <h2 className="text-2xl font-black text-white">No important dashboard evidence returned</h2>
                    <p className="mt-2 text-sm leading-7 text-emerald-100/80">
                        The scan did not return suspicious or explanatory evidence for the dashboard. The AI should say that no major evidence was returned, not that the device is guaranteed clean.
                    </p>
                </Card>
            ) : (
                <section className="space-y-5">
                    <div>
                        <h2 className="text-3xl font-black text-white">AI Evidence Board</h2>
                        <p className="mt-2 text-[#B7D3D6]">Only useful cyber evidence appears here. Empty modules and normal noise are hidden from the dashboard.</p>
                    </div>
                    {evidenceGroups.map((group) => {
                        const activeModules = group.modules.filter((module) => valueCount(module.value) > 0);
                        if (activeModules.length === 0) return null;
                        return (
                            <Card key={group.title} className={`rounded-[2rem] border p-6 shadow-2xl ${group.tone}`}>
                                <div className="flex flex-col gap-3 md:flex-row md:items-start md:justify-between">
                                    <div>
                                        <h3 className="text-2xl font-black text-white">{group.title}</h3>
                                        <p className="mt-1 text-sm text-[#B7D3D6]">{group.subtitle}</p>
                                        <p className="mt-3 rounded-2xl border border-[#00D1C1]/12 bg-black/20 p-3 text-sm leading-6 text-[#E6FFFF]">
                                            <span className="font-black text-[#B9FFFA]">AI hint: </span>{group.aiHint}
                                        </p>
                                    </div>
                                    <div className="rounded-2xl border border-[#00D1C1]/20 bg-[#00D1C1]/10 px-5 py-4 text-center">
                                        <p className="text-3xl font-black text-white">{group.count}</p>
                                        <p className="text-[10px] font-black uppercase tracking-[0.22em] text-[#B9FFFA]/75">records</p>
                                    </div>
                                </div>
                                <div className="mt-5 grid gap-4 xl:grid-cols-2">
                                    {activeModules.map((module) => (
                                        <div key={`${group.title}-${module.label}`} className="rounded-3xl border border-[#00D1C1]/16 bg-[#071923]/82 p-4">
                                            <div className="mb-3 flex items-center justify-between gap-3">
                                                <h4 className="font-black text-white">{module.label}</h4>
                                                <span className="rounded-full border border-[#00D1C1]/20 bg-[#00D1C1]/10 px-3 py-1 text-xs font-black text-[#E6FFFF]">{valueCount(module.value)}</span>
                                            </div>
                                            <TablePreview value={module.value} />
                                        </div>
                                    ))}
                                </div>
                            </Card>
                        );
                    })}
                </section>
            )}

            <AiUsefulTimelineCard scanResults={scanResults} scannerData={scannerData} />
        </div>
    );
}

function InvestigationFlow({
    scannerData,
    risk,
    importantTotal,
}: {
    scannerData: AnyRecord;
    risk: Record<RiskLevel, number>;
    importantTotal: number;
}) {
    const steps = [
        {
            title: "Collect",
            value: valueCount(scannerData.processes),
            hint: "Processes, files, users, logs",
            icon: "01",
        },
        {
            title: "Network",
            value: getNetworkEvidenceTotal(scannerData),
            hint: "Connections, DNS, ports, firewall",
            icon: "02",
        },
        {
            title: "Persistence",
            value:
                valueCount(scannerData.registryAutoruns) +
                valueCount(scannerData.scheduledTasks) +
                valueCount(scannerData.startupItems),
            hint: "Registry, tasks, startup, WMI",
            icon: "03",
        },
        {
            title: "Review",
            value: importantTotal,
            hint: "Suspicious evidence for investigator",
            icon: "04",
        },
        {
            title: "Risk",
            value: risk.CRITICAL + risk.HIGH + risk.MEDIUM + risk.LOW,
            hint: "Critical, High, Medium, Low only",
            icon: "05",
        },
    ];

    return (
        <Card className="forensic-motion-card rounded-[2rem] border border-slate-500/20 bg-slate-950/40 p-6 shadow-2xl">
            <div className="flex flex-col gap-2 md:flex-row md:items-end md:justify-between">
                <div>
                    <p className="text-xs font-bold uppercase tracking-[0.3em] text-teal-200/70">
                        Investigation Flow
                    </p>
                    <h2 className="mt-2 text-2xl font-black text-white">
                        From device scan to readable evidence
                    </h2>
                    <p className="mt-1 text-sm text-[#B7D3D6]">
                        A simple visual path that explains how the scan result is organized
                        for the user.
                    </p>
                </div>
                <span className="rounded-full border border-[#00D1C1]/20 bg-[#00D1C1]/10 px-4 py-2 text-sm text-[#E6FFFF]">
                    Real scan output only
                </span>
            </div>
            <div className="mt-6 grid gap-4 md:grid-cols-5">
                {steps.map((step, index) => (
                    <div
                        key={step.title}
                        className="group relative overflow-hidden rounded-3xl border border-slate-500/20 bg-slate-900/60 p-4 transition duration-300 hover:-translate-y-1 hover:border-teal-300/40 hover:bg-slate-900"
                    >
                        <div className="absolute -right-8 -top-8 h-24 w-24 rounded-full bg-[#00D1C1]/10 blur-2xl transition group-hover:bg-[#00D1C1]/20" />
                        <div className="relative flex items-center justify-between">
                            <span className="rounded-2xl border border-[#00D1C1]/20 bg-[#00D1C1]/10 px-3 py-2 text-xs font-black text-[#E6FFFF]">
                                {step.icon}
                            </span>
                            {index < steps.length - 1 && (
                                <span className="hidden text-slate-500 md:block">→</span>
                            )}
                        </div>
                        <p className="relative mt-4 text-lg font-black text-white">
                            {step.title}
                        </p>
                        <p className="relative mt-1 text-3xl font-black text-[#E6FFFF]">
                            {step.value}
                        </p>
                        <p className="relative mt-2 text-xs leading-relaxed text-[#7FA8AA]">
                            {step.hint}
                        </p>
                    </div>
                ))}
            </div>
        </Card>
    );
}

function EvidenceMap({ scannerData }: { scannerData: AnyRecord }) {
    const rows = [
        {
            label: "Needs Review",
            value: getImportantTotal(scannerData),
            tone: "bg-rose-300",
        },
        {
            label: "Network Evidence",
            value:
                valueCount(scannerData.networkConnections) +
                valueCount(scannerData.externalConnections) +
                valueCount(scannerData.listeningPorts),
            tone: "bg-sky-300",
        },
        {
            label: "Persistence Evidence",
            value:
                valueCount(scannerData.registryAutoruns) +
                valueCount(scannerData.scheduledTasks) +
                valueCount(scannerData.startupItems) +
                valueCount(scannerData.wmiConsumers),
            tone: "bg-amber-300",
        },
        {
            label: "Protection / Response",
            value:
                valueCount(scannerData.defenderStatus) +
                valueCount(scannerData.quarantine) +
                valueCount(scannerData.recovery) +
                valueCount(scannerData.postmortem),
            tone: "bg-emerald-300",
        },
    ];
    const max = Math.max(1, ...rows.map((row) => row.value));

    return (
        <Card className="forensic-motion-card rounded-[2rem] border border-slate-500/20 bg-slate-950/40 p-6 shadow-2xl">
            <h2 className="text-2xl font-black text-white">Evidence Map</h2>
            <p className="mt-1 text-sm text-[#B7D3D6]">
                A quick chart that shows where the scan found the most evidence.
            </p>
            <div className="mt-6 space-y-4">
                {rows.map((row) => (
                    <div
                        key={row.label}
                        className="rounded-2xl border border-slate-500/20 bg-slate-900/60 p-4"
                    >
                        <div className="mb-2 flex items-center justify-between gap-3">
                            <p className="font-bold text-white">{row.label}</p>
                            <p className="rounded-full border border-slate-500/20 px-3 py-1 text-sm font-black text-slate-100">
                                {row.value}
                            </p>
                        </div>
                        <div className="h-3 overflow-hidden rounded-full bg-slate-800">
                            <div
                                className={`h-3 rounded-full ${row.tone} transition-all duration-700`}
                                style={{ width: `${Math.max(5, (row.value / max) * 100)}%` }}
                            />
                        </div>
                    </div>
                ))}
            </div>
        </Card>
    );
}


function CyberCoverageStrip({ scannerData }: { scannerData: AnyRecord }) {
    const groups = SCANNER_SECTIONS.map((section) => ({
        id: section.id,
        label: section.label,
        description: section.description,
        total: section.items.reduce<number>((sum, item) => sum + valueCount(scannerData[item.key]), 0),
        color: section.color,
    }));

    return (
        <Card className="forensic-motion-card rounded-[2rem] border border-[#00D1C1]/20 bg-slate-950/50 p-6 shadow-2xl">
            <div className="flex flex-col gap-2 md:flex-row md:items-end md:justify-between">
                <div>
                    <p className="text-xs font-bold uppercase tracking-[0.3em] text-teal-200/70">Cyber Coverage Map</p>
                    <h2 className="mt-2 text-2xl font-black text-white">Everything from the cyber tool is visible</h2>
                    <p className="mt-1 text-sm text-[#B7D3D6]">This map helps the user understand where the scan found evidence.</p>
                </div>
                <span className="rounded-full border border-[#00D1C1]/20 bg-[#00D1C1]/10 px-4 py-2 text-sm text-[#E6FFFF]">{moduleCountList(scannerData).length} modules covered</span>
            </div>
            <div className="mt-6 grid gap-4 md:grid-cols-3 xl:grid-cols-6">
                {groups.map((group) => (
                    <div key={group.id} className="rounded-3xl border border-[#00D1C1]/16 bg-[#0A1726]/78 p-4 transition hover:-translate-y-1 hover:border-teal-300/30">
                        <div className={`mb-3 h-2 w-24 rounded-full bg-gradient-to-r ${group.color}`} />
                        <p className="text-sm font-black text-white">{group.label}</p>
                        <p className="mt-2 text-4xl font-black text-[#E6FFFF]">{group.total}</p>
                        <p className="mt-1 line-clamp-2 text-xs text-[#7FA8AA]">{group.description}</p>
                    </div>
                ))}
            </div>
        </Card>
    );
}


function collectEvidenceRecords(...values: unknown[]): AnyRecord[] {
    const rows: AnyRecord[] = [];

    for (const value of values) {
        if (!hasValue(value)) continue;
        const arrayValue = asArray(value);
        if (arrayValue.length > 0) {
            for (const item of arrayValue) {
                const record = asRecord(item);
                rows.push(Object.keys(record).length ? record : { value: item });
            }
            continue;
        }

        const record = asRecord(value);
        if (Object.keys(record).length) rows.push(record);
        else rows.push({ value });
    }

    return rows;
}

function uniqueStrings(values: string[]) {
    const seen = new Set<string>();
    const output: string[] = [];
    for (const value of values) {
        const clean = value.trim();
        if (!clean || seen.has(clean.toLowerCase())) continue;
        seen.add(clean.toLowerCase());
        output.push(clean);
    }
    return output;
}

function recordPath(record: AnyRecord) {
    return readString(record, [
        "original_path",
        "originalPath",
        "file_path",
        "filePath",
        "path",
        "exe",
        "executable",
        "quarantine_path",
        "quarantinePath",
        "destination",
    ], "");
}

function recordHash(record: AnyRecord) {
    return readString(record, ["hash", "file_hash", "fileHash", "sha256", "md5"], "");
}

function recordStatus(record: AnyRecord) {
    return readString(record, ["status", "result", "quarantine_status", "quarantineStatus", "action", "state"], "");
}

function buildFileIsolationProfile(scannerData: AnyRecord) {
    const quarantineRows = collectEvidenceRecords(
        scannerData.quarantineResults,
        scannerData.quarantine,
        scannerData.quarantinedFiles,
    );

    const suspiciousFileRows = collectEvidenceRecords(
        scannerData.topSuspiciousFiles,
        scannerData.suspiciousFiles,
        scannerData.hashThreatAnalysis,
        scannerData.suspiciousDlls,
    );

    const incidentRows = collectEvidenceRecords(
        scannerData.topIncidents,
        scannerData.incidents,
        scannerData.simpleIncidents,
        scannerData.correlatedIncidents,
    );

    const incidentPaths = incidentRows.flatMap((incident) => {
        const paths = asArray(incident.file_paths || incident.filePaths || incident.paths || incident.files);
        return paths.map((item) => normalizeText(item)).filter(Boolean);
    });

    const candidatePaths = uniqueStrings([
        ...suspiciousFileRows.map(recordPath),
        ...incidentPaths,
    ]);

    const successfulRows = quarantineRows.filter((row) => {
        const text = `${recordStatus(row)} ${normalizeText(row.message)} ${normalizeText(row.reason)}`.toLowerCase();
        return text.includes("success") || text.includes("quarantined") || text.includes("isolated") || text.includes("moved");
    });

    const blockedRows = quarantineRows.filter((row) => {
        const text = `${recordStatus(row)} ${normalizeText(row.message)} ${normalizeText(row.reason)}`.toLowerCase();
        return text.includes("blocked") || text.includes("system file") || text.includes("microsoft signed");
    });

    const failedRows = quarantineRows.filter((row) => {
        const text = `${recordStatus(row)} ${normalizeText(row.message)} ${normalizeText(row.reason)}`.toLowerCase();
        return text.includes("error") || text.includes("failed") || text.includes("denied") || text.includes("access is denied");
    });

    const requiresAdminRows = quarantineRows.filter((row) => {
        const text = `${normalizeText(row.message)} ${normalizeText(row.reason)} ${normalizeText(row.requiresAdmin)}`.toLowerCase();
        return row.requiresAdmin === true || text.includes("administrator") || text.includes("access is denied") || text.includes("winerror 5") || text.includes("denied");
    });

    const recoveryRows = collectEvidenceRecords(scannerData.recoveryResults, scannerData.recovery);
    const postmortemRows = collectEvidenceRecords(scannerData.postmortem, scannerData.postmortemReport);
    const defenderRows = collectEvidenceRecords(scannerData.defenderStatus, scannerData.defenderExclusions);

    const directory = normalizeText(scannerData.quarantineDirectory || scannerData.quarantine_directory);
    const actionTotal = quarantineRows.length;
    const candidateTotal = Math.max(candidatePaths.length, suspiciousFileRows.length);
    const isolatedTotal = successfulRows.length + valueCount(scannerData.quarantinedFiles);
    const blockedTotal = blockedRows.length;
    const failedTotal = failedRows.length;
    const requiresAdminTotal = requiresAdminRows.length;
    const recoveryTotal = recoveryRows.length;

    let verdict = "No direct file isolation required";
    let userMessage = "The scan did not return confirmed suspicious files that require quarantine. The report should still mention that isolation was not needed based on the returned evidence.";
    let tone = "border-emerald-300/20 bg-emerald-300/10 text-emerald-100";

    if (isolatedTotal > 0) {
        verdict = "Isolation confirmed";
        userMessage = "The cyber tool returned confirmed quarantine evidence. The report should explain which file was isolated, where it came from, and whether recovery checks passed.";
        tone = "border-emerald-300/25 bg-emerald-300/12 text-emerald-100";
    } else if (requiresAdminTotal > 0 || failedTotal > 0) {
        verdict = "Isolation needs administrator permission";
        userMessage = "The cyber tool tried to isolate evidence, but Windows denied the action or returned an error. The report should explain this as a permission/containment issue, not as proof that the file is safe.";
        tone = "border-amber-300/25 bg-amber-300/12 text-amber-100";
    } else if (blockedTotal > 0) {
        verdict = "Isolation blocked for safety";
        userMessage = "The tool blocked quarantine because the item looked like a system or protected file. The report should explain that this is a safety guard and that manual review is required.";
        tone = "border-sky-300/25 bg-sky-300/12 text-sky-100";
    } else if (candidateTotal > 0 && actionTotal === 0) {
        verdict = "Suspicious files need review, not confirmed isolation";
        userMessage = "Suspicious file evidence exists, but no confirmed quarantine action was returned. The report should recommend review, hash reputation, and sandbox/VirusTotal verification before deletion.";
        tone = "border-orange-300/25 bg-orange-300/12 text-orange-100";
    }

    return {
        quarantineRows,
        suspiciousFileRows,
        incidentRows,
        candidatePaths,
        successfulRows,
        blockedRows,
        failedRows,
        requiresAdminRows,
        recoveryRows,
        postmortemRows,
        defenderRows,
        directory,
        actionTotal,
        candidateTotal,
        isolatedTotal,
        blockedTotal,
        failedTotal,
        requiresAdminTotal,
        recoveryTotal,
        verdict,
        userMessage,
        tone,
    };
}

function QuarantineControlCenter({ scannerData, scanResults }: { scannerData: AnyRecord; scanResults?: ScanResults | null }) {
    const [quarantineBusy, setQuarantineBusy] = useState(false);
    const [quarantineMessage, setQuarantineMessage] = useState("");
    const [quarantineResponse, setQuarantineResponse] = useState<AnyRecord | null>(null);
    const scanId = readString(asRecord(scanResults), ["scanId", "id"], readString(asRecord(asRecord(scanResults).raw), ["scanId", "id"], ""));

    async function runQuarantineNow() {
        setQuarantineBusy(true);
        setQuarantineMessage("");
        setQuarantineResponse(null);
        try {
            const response = await fetch(`${DFIR_API_BASE}/quarantine/run`, {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({
                    scanId,
                    paths: isolation.candidatePaths,
                    confirm: true,
                    reason: "Dashboard requested quarantine after investigator review",
                }),
            });
            const data = await response.json();
            setQuarantineResponse(asRecord(data));
            if (!response.ok) throw new Error(normalizeText(data.detail || data.message || "Quarantine request failed"));
            if (data.status === "requires_admin") {
                setQuarantineMessage("Administrator permission required: restart the DFIR API as Administrator, then run isolation again.");
            } else if (data.status === "no_candidates") {
                setQuarantineMessage("No suspicious file paths were returned for isolation.");
            } else {
                setQuarantineMessage(`Quarantine completed. Actions returned: ${data.count ?? valueCount(data.items)}.`);
            }
        } catch (err) {
            setQuarantineMessage(err instanceof Error ? err.message : "Unable to run quarantine.");
        } finally {
            setQuarantineBusy(false);
        }
    }
    const isolation = buildFileIsolationProfile(scannerData);
    const workflow = [
        {
            step: "01",
            title: "Detect suspicious file evidence",
            value: isolation.candidateTotal,
            text: "Files, hashes, DLLs, or incident file paths that may need review.",
            active: isolation.candidateTotal > 0,
        },
        {
            step: "02",
            title: "Attempt safe isolation",
            value: isolation.actionTotal,
            text: "Quarantine actions returned by the cyber tool.",
            active: isolation.actionTotal > 0,
        },
        {
            step: "03",
            title: "Confirm containment result",
            value: isolation.isolatedTotal,
            text: "Files actually isolated or moved to quarantine.",
            active: isolation.isolatedTotal > 0,
        },
        {
            step: "04",
            title: "Verify recovery",
            value: isolation.recoveryTotal,
            text: "Cleanup, integrity, or post-action verification evidence.",
            active: isolation.recoveryTotal > 0,
        },
    ];

    const actionCards = [
        { label: "File candidates", value: isolation.candidateTotal, hint: "Suspicious paths/hashes", tone: "border-cyan-300/20 bg-cyan-300/10" },
        { label: "Isolated", value: isolation.isolatedTotal, hint: "Confirmed quarantine", tone: "border-emerald-300/20 bg-emerald-300/10" },
        { label: "Blocked", value: isolation.blockedTotal, hint: "Safety guard", tone: "border-sky-300/20 bg-sky-300/10" },
        { label: "Failed / denied", value: isolation.failedTotal + isolation.requiresAdminTotal, hint: "Needs admin/manual review", tone: "border-amber-300/20 bg-amber-300/10" },
        { label: "Recovery", value: isolation.recoveryTotal, hint: "Cleanup evidence", tone: "border-violet-300/20 bg-violet-300/10" },
    ];

    return (
        <Card className="forensic-motion-card overflow-hidden rounded-[2rem] border border-emerald-300/20 bg-gradient-to-br from-slate-950 via-emerald-950/25 to-slate-950 p-6 shadow-2xl">
            <div className="absolute pointer-events-none inset-x-0 top-0 h-1 bg-gradient-to-r from-transparent via-emerald-300/60 to-transparent" />
            <div className="flex flex-col gap-3 md:flex-row md:items-start md:justify-between">
                <div>
                    <p className="text-xs font-bold uppercase tracking-[0.34em] text-emerald-200/70">Malicious File Isolation</p>
                    <h2 className="mt-2 text-3xl font-black text-white">Quarantine & Recovery Decision Center</h2>
                    <p className="mt-2 max-w-4xl text-sm leading-7 text-[#B7D3D6]">
                        This is the dashboard section that tells the AI and the user whether suspicious files were only detected,
                        actually isolated, blocked for safety, or failed because Windows required administrator permission.
                    </p>
                </div>
                <div className="flex flex-col gap-3">
                    <div className={`rounded-3xl border px-5 py-4 text-left ${isolation.tone}`}>
                        <p className="text-[10px] font-black uppercase tracking-[0.26em] opacity-80">Isolation verdict</p>
                        <p className="mt-1 max-w-[280px] text-lg font-black">{isolation.verdict}</p>
                    </div>
                    <Button
                        onClick={runQuarantineNow}
                        disabled={quarantineBusy || isolation.candidateTotal === 0}
                        className="rounded-2xl border border-rose-300/30 bg-rose-400/15 px-5 py-4 text-sm font-black text-rose-50 hover:bg-rose-400/25 disabled:cursor-not-allowed disabled:opacity-50"
                    >
                        {quarantineBusy ? "Running isolation..." : "Run Real Quarantine"}
                    </Button>
                    <p className="max-w-[320px] text-xs leading-5 text-amber-100/80">
                        Requires the DFIR API to run as Administrator. Only returned suspicious file paths are sent.
                    </p>
                </div>
            </div>

            <div className="mt-6 grid gap-4 md:grid-cols-5">
                {actionCards.map((card) => (
                    <div key={card.label} className={`rounded-3xl border p-4 ${card.tone}`}>
                        <p className="text-xs font-black uppercase tracking-[0.22em] text-[#9BBFC0]">{card.label}</p>
                        <p className="mt-2 text-4xl font-black text-white">{card.value}</p>
                        <p className="mt-1 text-xs text-[#7FA8AA]">{card.hint}</p>
                    </div>
                ))}
            </div>

            <div className="mt-6 grid gap-5 xl:grid-cols-[1fr_0.9fr]">
                <div className="rounded-[1.8rem] border border-emerald-300/15 bg-[#071923]/82 p-5">
                    <div className="flex flex-col gap-2 md:flex-row md:items-end md:justify-between">
                        <div>
                            <h3 className="text-xl font-black text-white">Isolation workflow</h3>
                            <p className="mt-1 text-sm text-[#7FA8AA]">Only the useful containment states are shown here.</p>
                        </div>
                        <span className="rounded-full border border-emerald-300/20 bg-emerald-300/10 px-4 py-2 text-xs font-bold text-emerald-100">
                            Directory: {isolation.directory || "Not returned"}
                        </span>
                    </div>
                    <div className="mt-5 grid gap-3 md:grid-cols-2">
                        {workflow.map((item) => (
                            <div key={item.step} className={`rounded-3xl border p-4 ${item.active ? "border-emerald-300/25 bg-emerald-300/10" : "border-slate-600/25 bg-slate-900/55"}`}>
                                <div className="flex items-start justify-between gap-3">
                                    <div>
                                        <p className="text-[10px] font-black uppercase tracking-[0.25em] text-[#7FA8AA]">{item.step}</p>
                                        <p className="mt-1 font-black text-white">{item.title}</p>
                                    </div>
                                    <span className="rounded-2xl border border-white/10 bg-black/25 px-3 py-1 text-xl font-black text-white">{item.value}</span>
                                </div>
                                <p className="mt-2 text-xs leading-5 text-[#9BBFC0]">{item.text}</p>
                            </div>
                        ))}
                    </div>
                    <div className="mt-5 rounded-3xl border border-amber-300/20 bg-amber-300/10 p-4 text-sm leading-7 text-amber-50">
                        <span className="font-black">AI instruction:</span> {isolation.userMessage}
                    </div>
                </div>

                <div className="rounded-[1.8rem] border border-[#00D1C1]/15 bg-[#071923]/82 p-5">
                    <h3 className="text-xl font-black text-white">What the report must explain</h3>
                    <div className="mt-4 space-y-3 text-sm leading-6 text-[#B7D3D6]">
                        <p><span className="font-black text-white">Detected file evidence:</span> mention suspicious paths or hashes only when returned by the cyber tool.</p>
                        <p><span className="font-black text-white">Isolation result:</span> separate confirmed quarantine from blocked, failed, or access denied results.</p>
                        <p><span className="font-black text-white">User safety:</span> do not tell the user to delete system files. Recommend admin mode, sandbox/VirusTotal, or manual review when needed.</p>
                        <p><span className="font-black text-white">Recovery:</span> say whether cleanup and integrity checks were returned or missing.</p>
                    </div>
                    <div className="mt-4 grid gap-3 sm:grid-cols-2">
                        <div className="rounded-2xl border border-slate-600/25 bg-slate-950/50 p-3">
                            <p className="text-[10px] font-black uppercase tracking-[0.22em] text-[#7FA8AA]">Top file paths</p>
                            <p className="mt-2 line-clamp-5 whitespace-pre-wrap text-xs text-[#E6FFFF]">
                                {isolation.candidatePaths.slice(0, 5).join("\n") || "No file paths returned"}
                            </p>
                        </div>
                        <div className="rounded-2xl border border-slate-600/25 bg-slate-950/50 p-3">
                            <p className="text-[10px] font-black uppercase tracking-[0.22em] text-[#7FA8AA]">Admin / error signal</p>
                            <p className="mt-2 text-2xl font-black text-white">{isolation.failedTotal + isolation.requiresAdminTotal}</p>
                            <p className="mt-1 text-xs text-[#7FA8AA]">Access denied, failed, or requires admin</p>
                        </div>
                    </div>
                </div>
            </div>

            {(quarantineMessage || quarantineResponse) && (
                <div className="mt-5 rounded-3xl border border-[#00D1C1]/18 bg-[#00D1C1]/10 p-4">
                    <p className="text-sm font-black text-[#E6FFFF]">{quarantineMessage || "Quarantine response returned."}</p>
                    {quarantineResponse && (
                        <div className="mt-3"><TablePreview value={quarantineResponse.items || quarantineResponse} /></div>
                    )}
                </div>
            )}

            <div className="mt-5 grid gap-4 lg:grid-cols-3">
                <div className="rounded-3xl border border-cyan-300/15 bg-slate-950/50 p-4">
                    <h3 className="font-black text-white">Suspicious File Candidates</h3>
                    <div className="mt-3"><TablePreview value={isolation.suspiciousFileRows.length ? isolation.suspiciousFileRows : isolation.candidatePaths.map((path) => ({ path }))} /></div>
                </div>
                <div className="rounded-3xl border border-emerald-300/15 bg-slate-950/50 p-4">
                    <h3 className="font-black text-white">Quarantine Actions</h3>
                    <div className="mt-3"><TablePreview value={isolation.quarantineRows} /></div>
                </div>
                <div className="rounded-3xl border border-violet-300/15 bg-slate-950/50 p-4">
                    <h3 className="font-black text-white">Recovery Proof</h3>
                    <div className="mt-3"><TablePreview value={isolation.recoveryRows.length ? isolation.recoveryRows : scannerData.postmortem || scannerData.postmortemReport} /></div>
                </div>
            </div>
        </Card>
    );
}

function ReportFileIsolationExplanation({ scannerData }: { scannerData: AnyRecord }) {
    const isolation = buildFileIsolationProfile(scannerData);
    const paragraphs = [];

    if (isolation.isolatedTotal > 0) {
        paragraphs.push("The cyber tool returned confirmed quarantine evidence. This means at least one suspicious item was isolated or moved away from its original location. The report should name the original path, quarantine path, status, hash when available, and whether recovery checks passed.");
    } else if (isolation.failedTotal > 0 || isolation.requiresAdminTotal > 0) {
        paragraphs.push("The cyber tool returned a failed or access-denied isolation result. This usually means Windows blocked the action because the backend was not running with enough permissions or the file was protected/locked. This is not proof that the file is safe; it means containment was not confirmed.");
    } else if (isolation.blockedTotal > 0) {
        paragraphs.push("The cyber tool blocked isolation for safety. This can happen when the target appears to be a system or Microsoft-signed file. The user should not manually delete it without verification.");
    } else if (isolation.candidateTotal > 0) {
        paragraphs.push("Suspicious file evidence was returned, but there is no confirmed quarantine action. The safest explanation is that the files need review, hash reputation checking, and sandbox/VirusTotal verification before any removal decision.");
    } else {
        paragraphs.push("The scan did not return suspicious file candidates requiring isolation. The report should say that no direct malicious file isolation was confirmed or required based on the returned evidence.");
    }

    paragraphs.push("The AI must keep three ideas separate: detection means the tool saw something suspicious, isolation means a containment action succeeded, and recovery means the system was checked after containment. If one of these steps is missing, the report should say it is missing instead of guessing.");

    return (
        <Card className="rounded-[2rem] border border-emerald-300/20 bg-gradient-to-br from-[#071923] via-emerald-950/20 to-slate-950 p-6 shadow-2xl print:break-inside-avoid">
            <div className="flex flex-col gap-3 md:flex-row md:items-start md:justify-between">
                <div>
                    <p className="text-xs font-black uppercase tracking-[0.3em] text-emerald-200/80">File Isolation Explanation</p>
                    <h2 className="mt-2 text-3xl font-black text-white">What happened to suspicious files?</h2>
                    <p className="mt-2 max-w-4xl text-sm leading-7 text-[#B7D3D6]">
                        This section is written for the final AI report. It explains quarantine in human language instead of showing raw backend output only.
                    </p>
                </div>
                <div className={`rounded-3xl border px-5 py-4 ${isolation.tone}`}>
                    <p className="text-[10px] font-black uppercase tracking-[0.25em] opacity-80">Report verdict</p>
                    <p className="mt-1 max-w-[280px] text-lg font-black">{isolation.verdict}</p>
                </div>
            </div>

            <div className="mt-6 grid gap-4 md:grid-cols-5">
                {[
                    ["Candidates", isolation.candidateTotal, "Suspicious file evidence"],
                    ["Isolated", isolation.isolatedTotal, "Confirmed containment"],
                    ["Blocked", isolation.blockedTotal, "Safety protection"],
                    ["Failed/Admin", isolation.failedTotal + isolation.requiresAdminTotal, "Needs permission/review"],
                    ["Recovery", isolation.recoveryTotal, "Cleanup proof"],
                ].map(([label, value, hint]) => (
                    <div key={label} className="rounded-3xl border border-emerald-300/15 bg-slate-950/50 p-4">
                        <p className="text-xs font-black uppercase tracking-[0.2em] text-[#7FA8AA]">{label}</p>
                        <p className="mt-2 text-4xl font-black text-white">{value}</p>
                        <p className="mt-1 text-xs text-[#7FA8AA]">{hint}</p>
                    </div>
                ))}
            </div>

            <div className="mt-6 rounded-3xl border border-[#00D1C1]/16 bg-black/20 p-5">
                <h3 className="text-xl font-black text-white">Human explanation for the user</h3>
                <div className="mt-3 space-y-3 text-sm leading-7 text-[#D9F7F7]">
                    {paragraphs.map((paragraph, index) => <p key={index}>{paragraph}</p>)}
                </div>
            </div>

            <div className="mt-5 grid gap-4 lg:grid-cols-2">
                <div className="rounded-3xl border border-cyan-300/15 bg-slate-950/50 p-4">
                    <h3 className="font-black text-white">Evidence behind this explanation</h3>
                    <div className="mt-3"><TablePreview value={isolation.quarantineRows.length ? isolation.quarantineRows : isolation.suspiciousFileRows} /></div>
                </div>
                <div className="rounded-3xl border border-amber-300/15 bg-slate-950/50 p-4">
                    <h3 className="font-black text-white">Important safety note</h3>
                    <p className="mt-3 text-sm leading-7 text-amber-100">
                        Do not present a file as deleted or isolated unless quarantine evidence confirms it. If the result says Access Denied, explain that containment needs administrator permission or manual security-team review.
                    </p>
                </div>
            </div>
        </Card>
    );
}

function CaseCyberHighlights({ scannerData }: { scannerData: AnyRecord }) {
    const [openKey, setOpenKey] = useState<string>("");
    const visibleModules = moduleCountList(scannerData)
        .filter((item) => item.count > 0)
        .sort((a, b) => b.count - a.count)
        .slice(0, 12);

    if (visibleModules.length === 0) {
        return (
            <div className="rounded-3xl border border-emerald-300/20 bg-emerald-950/20 p-5">
                <h5 className="font-black text-white">What came out?</h5>
                <p className="mt-2 text-sm text-emerald-100">No important cyber evidence was returned for this case, or the backend only returned metadata.</p>
            </div>
        );
    }

    return (
        <div className="mt-5 rounded-3xl border border-[#00D1C1]/20 bg-[#071923]/82 p-5">
            <h5 className="text-lg font-black text-white">What came out?</h5>
            <p className="mt-1 text-sm text-[#7FA8AA]">Top modules with real evidence. Press More Info to see the actual rows.</p>
            <div className="mt-4 grid gap-3 md:grid-cols-2 xl:grid-cols-3">
                {visibleModules.map((item) => (
                    <div key={item.key} className="rounded-2xl border border-slate-600/30 bg-slate-900/70 p-4">
                        <div className={`mb-3 h-1.5 w-20 rounded-full bg-gradient-to-r ${item.color}`} />
                        <div className="flex items-start justify-between gap-3">
                            <div>
                                <p className="font-black text-white">{item.label}</p>
                                <p className="text-xs text-[#7FA8AA]">{item.sectionLabel}</p>
                            </div>
                            <span className="rounded-full border border-[#00D1C1]/20 bg-[#00D1C1]/10 px-3 py-1 text-sm font-black text-[#E6FFFF]">{item.count}</span>
                        </div>
                        <p className="mt-2 text-xs leading-relaxed text-[#7FA8AA]">{item.description}</p>
                        <button
                            type="button"
                            onClick={() => setOpenKey(openKey === item.key ? "" : item.key)}
                            className="mt-3 rounded-xl border border-[#00D1C1]/20 bg-[#00D1C1]/10 px-4 py-2 text-xs font-black text-[#E6FFFF] hover:bg-[#00D1C1]/20"
                        >
                            {openKey === item.key ? "Hide info" : "More info"}
                        </button>
                        {openKey === item.key && <div className="mt-3"><TablePreview value={item.value} /></div>}
                    </div>
                ))}
            </div>
        </div>
    );
}


function reportPercent(value: number, max = 100) {
    if (!Number.isFinite(value)) return 0;
    return Math.max(0, Math.min(max, Math.round(value)));
}

function compactValueLabel(value: unknown) {
    const text = normalizeText(value);
    if (!text) return "Not returned";
    return text.length > 180 ? `${text.slice(0, 180)}...` : text;
}

function buildReportProfile(scanResults: ScanResults | null, scannerData: AnyRecord, risk: Record<RiskLevel, number>) {
    const importantTotal = getImportantTotal(scannerData);
    const processEvidence = valueCount(scannerData.suspiciousProcesses) + valueCount(scannerData.topSuspiciousProcesses);
    const fileEvidence = valueCount(scannerData.suspiciousFiles) + valueCount(scannerData.topSuspiciousFiles) + valueCount(scannerData.hashThreatAnalysis) + valueCount(scannerData.suspiciousDlls);
    const networkEvidence = valueCount(scannerData.externalConnections) + valueCount(scannerData.topExternalConnections) + valueCount(scannerData.suspiciousConnections);
    const persistenceEvidence = valueCount(scannerData.suspiciousTasks) + valueCount(scannerData.suspiciousStartups) + valueCount(scannerData.suspiciousRegistry) + valueCount(scannerData.suspiciousServices) + valueCount(scannerData.wmiConsumers) + valueCount(scannerData.wmiFilters);
    const responseEvidence = valueCount(scannerData.quarantine) + valueCount(scannerData.quarantineResults) + valueCount(scannerData.quarantinedFiles) + valueCount(scannerData.recovery) + valueCount(scannerData.recoveryResults) + valueCount(scannerData.defenderStatus);
    const incidentEvidence = valueCount(scannerData.incidents) + valueCount(scannerData.topIncidents) + valueCount(scannerData.simpleIncidents) + valueCount(scannerData.correlatedIncidents);
    const eventLogEvidence = valueCount(scannerData.eventLogs) + valueCount(scannerData.securityEvents) + valueCount(scannerData.powershellEvents);
    const timelineEvidence = valueCount(scannerData.timeline) + valueCount(scannerData.postmortem) + valueCount(scannerData.postmortemReport) + eventLogEvidence;
    const hasAiText = hasValue(scanResults?.reportText) || hasValue(scanResults?.analysis) || hasValue(scanResults?.analyzeResponse) || hasValue(scannerData.aiSummary) || hasValue(scannerData.incidentSummary);
    const verdict = getCaseVerdict(scannerData, risk);
    const aiReadiness = reportPercent(
        (processEvidence > 0 ? 18 : 0) +
        (fileEvidence > 0 ? 14 : 0) +
        (networkEvidence > 0 ? 14 : 0) +
        (persistenceEvidence > 0 ? 14 : 0) +
        (responseEvidence > 0 ? 14 : 0) +
        (incidentEvidence > 0 ? 16 : 0) +
        (timelineEvidence > 0 ? 10 : 0)
    );
    const confidence = reportPercent(
        42 +
        (eventLogEvidence > 0 ? 16 : 0) +
        (incidentEvidence > 0 ? 14 : 0) +
        (responseEvidence > 0 ? 10 : 0) +
        (hasAiText ? 12 : 0) -
        (importantTotal > 0 && eventLogEvidence === 0 ? 12 : 0)
    );
    const severityScore = reportPercent(
        risk.CRITICAL * 35 + risk.HIGH * 22 + risk.MEDIUM * 10 + Math.min(importantTotal, 20) * 2
    );

    return {
        importantTotal,
        processEvidence,
        fileEvidence,
        networkEvidence,
        persistenceEvidence,
        responseEvidence,
        incidentEvidence,
        eventLogEvidence,
        timelineEvidence,
        hasAiText,
        verdict,
        aiReadiness,
        confidence,
        severityScore,
    };
}

function ReportHero({
    scanResults,
    scannerData,
    risk,
    onPrint,
    onSave,
    saving,
    saved,
}: {
    scanResults: ScanResults | null;
    scannerData: AnyRecord;
    risk: Record<RiskLevel, number>;
    onPrint: () => void;
    onSave: () => void;
    saving: boolean;
    saved: string;
}) {
    const profile = buildReportProfile(scanResults, scannerData, risk);
    const scanId = readString(asRecord(scanResults), ["scanId"], "Not provided");
    const status = readString(asRecord(scanResults), ["status", "phase"], "Not provided");

    const gauges = [
        { label: "Risk", value: profile.severityScore, hint: "How urgent the report should feel", tone: "from-rose-400 via-orange-300 to-cyan-300" },
        { label: "AI Ready", value: profile.aiReadiness, hint: "Evidence context available", tone: "from-cyan-300 to-emerald-300" },
        { label: "Confidence", value: profile.confidence, hint: "Based on timeline + response", tone: "from-violet-300 to-cyan-300" },
    ];

    return (
        <section className="relative overflow-hidden rounded-[2.4rem] border border-[#00D1C1]/25 bg-gradient-to-br from-slate-950 via-[#071923] to-[#031B1F] p-8 shadow-[0_30px_120px_rgba(0,209,193,0.16)] print:break-inside-avoid">
            <div className="absolute -right-24 -top-24 h-72 w-72 rounded-full bg-[#00D1C1]/18 blur-3xl" />
            <div className="absolute -bottom-24 left-10 h-72 w-72 rounded-full bg-violet-500/12 blur-3xl" />
            <div className="relative grid gap-8 xl:grid-cols-[1.1fr_0.9fr] xl:items-center">
                <div>
                    <p className="text-xs font-black uppercase tracking-[0.42em] text-[#B9FFFA]">ForensicNexus AI Report</p>
                    <h1 className="mt-3 text-4xl font-black leading-tight text-white md:text-6xl">
                        Human-readable investigation report
                    </h1>
                    <p className="mt-4 max-w-4xl text-base leading-8 text-[#B7D3D6]">
                        This tab turns cyber evidence into a clean report for the user and for presentation. It explains what was confirmed,
                        what is only suspicious, what is missing, and what safe action should happen next.
                    </p>
                    <div className="mt-6 flex flex-wrap gap-3">
                        {[
                            ["Verdict", profile.verdict],
                            ["Scan", shortId(scanId)],
                            ["Status", status],
                            ["Completed", formatDate(scanResults?.completedAt)],
                        ].map(([label, value]) => (
                            <div key={label} className="rounded-2xl border border-[#00D1C1]/18 bg-[#00D1C1]/8 px-4 py-3">
                                <p className="text-[10px] font-black uppercase tracking-[0.25em] text-[#7FA8AA]">{label}</p>
                                <p className="mt-1 break-words text-sm font-black text-[#E6FFFF]">{value}</p>
                            </div>
                        ))}
                    </div>
                    <div className="mt-6 flex flex-col gap-3 sm:flex-row no-print">
                        <Button onClick={onPrint} className="rounded-2xl border border-[#00D1C1]/25 bg-[#00D1C1]/12 px-8 py-6 text-lg font-black text-[#E6FFFF] hover:bg-[#00D1C1]/22">
                            Print / PDF
                        </Button>
                        <Button onClick={onSave} disabled={saving} className="rounded-2xl border border-emerald-300/25 bg-emerald-300/10 px-8 py-6 text-lg font-black text-emerald-50 hover:bg-emerald-300/20">
                            {saving ? "Saving..." : "Save Report"}
                        </Button>
                    </div>
                    {saved && <p className="mt-4 rounded-2xl border border-[#00D1C1]/20 bg-[#00D1C1]/10 p-3 text-sm text-[#E6FFFF]">{saved}</p>}
                </div>

                <div className="rounded-[2rem] border border-[#00D1C1]/18 bg-black/25 p-5 shadow-2xl">
                    <p className="text-xs font-black uppercase tracking-[0.3em] text-[#B9FFFA]">Report control metrics</p>
                    <div className="mt-5 grid gap-4 sm:grid-cols-3 xl:grid-cols-1">
                        {gauges.map((gauge) => (
                            <div key={gauge.label} className="rounded-3xl border border-[#00D1C1]/14 bg-[#081A24]/85 p-5">
                                <div className="flex items-end justify-between gap-3">
                                    <div>
                                        <p className="text-xs font-black uppercase tracking-[0.25em] text-[#7FA8AA]">{gauge.label}</p>
                                        <p className="mt-1 text-sm text-[#B7D3D6]">{gauge.hint}</p>
                                    </div>
                                    <p className="text-4xl font-black text-white">{gauge.value}%</p>
                                </div>
                                <div className="mt-4 h-3 overflow-hidden rounded-full bg-slate-800">
                                    <div className={`h-full rounded-full bg-gradient-to-r ${gauge.tone}`} style={{ width: `${gauge.value}%` }} />
                                </div>
                            </div>
                        ))}
                    </div>
                </div>
            </div>
        </section>
    );
}

function ReportStatisticsPanel({ scannerData, risk }: { scannerData: AnyRecord; risk: Record<RiskLevel, number> }) {
    const profile = buildReportProfile(null, scannerData, risk);
    const bars = [
        { label: "Processes", value: profile.processEvidence, hint: "Entry point candidates" },
        { label: "Files / Hashes", value: profile.fileEvidence, hint: "Artifacts to explain" },
        { label: "Network", value: profile.networkEvidence, hint: "Internet impact" },
        { label: "Persistence", value: profile.persistenceEvidence, hint: "May return after reboot" },
        { label: "Response", value: profile.responseEvidence, hint: "Defender / quarantine / recovery" },
        { label: "Incidents", value: profile.incidentEvidence, hint: "Correlated stories" },
    ];
    const max = Math.max(1, ...bars.map((bar) => bar.value));
    const riskItems: Array<{ label: RiskLevel; value: number; tone: string }> = [
        { label: "CRITICAL", value: risk.CRITICAL, tone: "bg-rose-400" },
        { label: "HIGH", value: risk.HIGH, tone: "bg-orange-400" },
        { label: "MEDIUM", value: risk.MEDIUM, tone: "bg-amber-300" },
        { label: "LOW", value: risk.LOW, tone: "bg-emerald-300" },
    ];
    const totalRisk = Math.max(1, riskItems.reduce((sum, item) => sum + item.value, 0));

    return (
        <Card className="rounded-[2rem] border border-[#00D1C1]/20 bg-[#071923]/82 p-6 shadow-2xl print:break-inside-avoid">
            <div className="flex flex-col gap-2 md:flex-row md:items-end md:justify-between">
                <div>
                    <p className="text-xs font-black uppercase tracking-[0.3em] text-[#B9FFFA]">Visual Evidence Statistics</p>
                    <h2 className="mt-2 text-3xl font-black text-white">What the AI report is based on</h2>
                    <p className="mt-1 max-w-3xl text-sm leading-6 text-[#B7D3D6]">
                        These charts make the report presentable: they show where the evidence is concentrated and which risk levels matter most.
                    </p>
                </div>
                <div className="rounded-3xl border border-[#00D1C1]/20 bg-[#00D1C1]/10 px-6 py-4 text-center">
                    <p className="text-4xl font-black text-white">{profile.importantTotal}</p>
                    <p className="text-[10px] font-black uppercase tracking-[0.25em] text-[#B9FFFA]">AI review items</p>
                </div>
            </div>

            <div className="mt-6 grid gap-5 xl:grid-cols-[0.9fr_1.1fr]">
                <div className="rounded-[2rem] border border-[#00D1C1]/14 bg-black/20 p-5">
                    <p className="text-xs font-black uppercase tracking-[0.25em] text-[#7FA8AA]">Risk Distribution</p>
                    <div className="mt-5 flex h-7 overflow-hidden rounded-full bg-slate-800">
                        {riskItems.map((item) => (
                            <div key={item.label} className={`${item.tone}`} style={{ width: `${Math.max(4, (item.value / totalRisk) * 100)}%` }} />
                        ))}
                    </div>
                    <div className="mt-5 grid gap-3 sm:grid-cols-2">
                        {riskItems.map((item) => (
                            <div key={item.label} className="rounded-2xl border border-[#00D1C1]/12 bg-[#081A24]/85 p-3">
                                <div className="flex items-center gap-2">
                                    <span className={`h-3 w-3 rounded-full ${item.tone}`} />
                                    <p className="text-xs font-black uppercase tracking-[0.18em] text-[#9BBFC0]">{item.label}</p>
                                </div>
                                <p className="mt-2 text-3xl font-black text-white">{item.value}</p>
                            </div>
                        ))}
                    </div>
                </div>

                <div className="rounded-[2rem] border border-[#00D1C1]/14 bg-black/20 p-5">
                    <p className="text-xs font-black uppercase tracking-[0.25em] text-[#7FA8AA]">Evidence Groups</p>
                    <div className="mt-5 space-y-4">
                        {bars.map((bar) => (
                            <div key={bar.label}>
                                <div className="flex items-end justify-between gap-3">
                                    <div>
                                        <p className="font-black text-white">{bar.label}</p>
                                        <p className="text-xs text-[#7FA8AA]">{bar.hint}</p>
                                    </div>
                                    <p className="text-2xl font-black text-[#E6FFFF]">{bar.value}</p>
                                </div>
                                <div className="mt-2 h-3 overflow-hidden rounded-full bg-slate-800">
                                    <div className="h-full rounded-full bg-gradient-to-r from-[#00D1C1] to-cyan-300" style={{ width: `${Math.max(5, (bar.value / max) * 100)}%` }} />
                                </div>
                            </div>
                        ))}
                    </div>
                </div>
            </div>
        </Card>
    );
}

function AiWrittenReport({ scanResults, scannerData, risk }: { scanResults: ScanResults | null; scannerData: AnyRecord; risk: Record<RiskLevel, number> }) {
    const profile = buildReportProfile(scanResults, scannerData, risk);
    const readable = pickReadableAnalysis(scanResults, scannerData);
    const incident = firstRecord(scannerData.topIncidents) || firstRecord(scannerData.incidents) || firstRecord(scannerData.simpleIncidents);
    const process = firstRecord(scannerData.topSuspiciousProcesses) || firstRecord(scannerData.suspiciousProcesses);
    const file = firstRecord(scannerData.topSuspiciousFiles) || firstRecord(scannerData.suspiciousFiles) || firstRecord(scannerData.hashThreatAnalysis);
    const network = firstRecord(scannerData.topExternalConnections) || firstRecord(scannerData.externalConnections) || firstRecord(scannerData.suspiciousConnections);

    const story = [
        {
            title: "Executive summary",
            text: profile.importantTotal > 0
                ? `The scan found ${profile.importantTotal} item(s) that need review. Current verdict: ${profile.verdict}. The AI report should explain the strongest evidence first, then explain what is missing before giving next actions.`
                : "The scan did not return major suspicious evidence. The AI should still mention which modules were checked and recommend normal monitoring.",
        },
        {
            title: "What happened?",
            text: profile.processEvidence > 0
                ? `Start from the suspicious process evidence: ${compactValueLabel(pickRecordName(process, "Suspicious process"))}. Explain path, PID, parent, command line, user, hash, and why it matters if those fields exist.`
                : "The first execution point was not clearly returned. The AI must not invent a starting process or a start time.",
        },
        {
            title: "Files and network impact",
            text: `${profile.fileEvidence > 0 ? `File/hash evidence exists: ${compactValueLabel(pickRecordName(file, "File evidence"))}.` : "No strong file/hash evidence was returned."} ${profile.networkEvidence > 0 ? `Network evidence exists: ${compactValueLabel(pickRecordName(network, "Network evidence"))}. Link it to a process only when PID, name, path, or timing matches.` : "External communication was not confirmed by returned evidence."}`,
        },
        {
            title: "Persistence and response",
            text: `${profile.persistenceEvidence > 0 ? "Persistence-related evidence exists, so the report should explain whether the activity may come back after reboot." : "No confirmed persistence checkpoint was returned."} ${profile.responseEvidence > 0 ? "Response evidence exists, so the report should explain Defender, quarantine, cleanup, and remaining risk." : "No confirmed containment/recovery result was returned."}`,
        },
        {
            title: "Confidence statement",
            text: `Report confidence is ${profile.confidence}%. ${profile.eventLogEvidence > 0 ? "Event/timeline evidence exists, so ordering may be more reliable where timestamps are present." : "Event log evidence is missing or limited, so the report must say that exact order may be inferred, not confirmed."}`,
        },
    ];

    return (
        <Card className="rounded-[2rem] border border-[#00D1C1]/20 bg-gradient-to-br from-[#071923] via-[#081A24] to-slate-950 p-6 shadow-2xl print:break-inside-avoid">
            <p className="text-xs font-black uppercase tracking-[0.3em] text-[#B9FFFA]">AI Report Writer</p>
            <h2 className="mt-2 text-3xl font-black text-white">Human explanation generated from cyber evidence</h2>
            <p className="mt-2 max-w-4xl text-sm leading-6 text-[#B7D3D6]">
                This is the part the user should read first. It keeps technical evidence behind the story, and it tells the user what is confirmed versus what is uncertain.
            </p>

            <div className="mt-5 grid gap-4 lg:grid-cols-2">
                {story.map((block, index) => (
                    <div key={block.title} className="rounded-3xl border border-[#00D1C1]/16 bg-black/22 p-5">
                        <p className="text-xs font-black uppercase tracking-[0.25em] text-[#7FA8AA]">Section {index + 1}</p>
                        <h3 className="mt-2 text-xl font-black text-white">{block.title}</h3>
                        <p className="mt-2 text-sm leading-7 text-[#E6FFFF]">{block.text}</p>
                    </div>
                ))}
            </div>

            <div className="mt-5 rounded-[2rem] border border-[#00D1C1]/16 bg-[#071923]/85 p-5">
                <p className="text-xs font-black uppercase tracking-[0.25em] text-[#B9FFFA]">Original AI / backend text</p>
                <p className="mt-3 whitespace-pre-wrap text-sm leading-7 text-slate-200">{readable}</p>
            </div>
        </Card>
    );
}

function ReportTimelineSummary({ scanResults, scannerData }: { scanResults: ScanResults | null; scannerData: AnyRecord }) {
    const rows = buildIncidentTimelineRows(scanResults, scannerData);
    const importantRows = rows.filter((row) => row.status !== "MISSING" || ["Analyze processes", "Analyze network", "Quarantine suspicious files", "Recovery / cleanup", "Postmortem", "AI incident summary"].includes(row.title)).slice(0, 8);
    const missingRows = rows.filter((row) => row.status === "MISSING").slice(0, 5);
    const timestampRows = rows.filter((row) => row.timestamp_status === "FOUND_WITH_TIMESTAMP");

    return (
        <Card className="rounded-[2rem] border border-[#00D1C1]/20 bg-[#071923]/82 p-6 shadow-2xl print:break-inside-avoid">
            <div className="flex flex-col gap-2 md:flex-row md:items-end md:justify-between">
                <div>
                    <p className="text-xs font-black uppercase tracking-[0.3em] text-[#B9FFFA]">Report Timeline</p>
                    <h2 className="mt-2 text-3xl font-black text-white">Short timeline for the final report</h2>
                    <p className="mt-1 max-w-3xl text-sm leading-6 text-[#B7D3D6]">
                        This is intentionally shorter than the dashboard timeline. It only shows what the AI needs to explain the story safely.
                    </p>
                </div>
                <div className="flex flex-wrap gap-2">
                    <span className="rounded-full border border-emerald-300/20 bg-emerald-300/10 px-4 py-2 text-sm font-black text-emerald-100">{timestampRows.length} timestamped</span>
                    <span className="rounded-full border border-amber-300/20 bg-amber-300/10 px-4 py-2 text-sm font-black text-amber-100">{missingRows.length} missing</span>
                </div>
            </div>

            <div className="mt-6 space-y-3">
                {importantRows.map((row, index) => (
                    <div key={`${row.event_id}-${index}`} className="relative rounded-3xl border border-[#00D1C1]/16 bg-[#081A24]/85 p-5 pl-14">
                        <div className="absolute left-4 top-5 flex h-8 w-8 items-center justify-center rounded-full border border-[#00D1C1]/30 bg-[#00D1C1]/10 text-sm font-black text-[#B9FFFA]">{index + 1}</div>
                        <div className="flex flex-col gap-3 md:flex-row md:items-start md:justify-between">
                            <div>
                                <div className="flex flex-wrap gap-2">
                                    <span className={`rounded-full border px-2 py-0.5 text-[10px] font-black uppercase tracking-[0.16em] ${timelineStatusTone(row.status)}`}>{row.status}</span>
                                    <span className={`rounded-full border px-2 py-0.5 text-[10px] font-black uppercase tracking-[0.16em] ${timelineSeverityTone(row.severity)}`}>{row.severity}</span>
                                </div>
                                <h3 className="mt-2 text-lg font-black text-white">{row.title}</h3>
                                <p className="mt-1 text-sm leading-6 text-[#B7D3D6]">{row.reason}</p>
                            </div>
                            <div className="min-w-[210px] rounded-2xl border border-[#00D1C1]/12 bg-black/20 p-3">
                                <p className="text-[10px] font-black uppercase tracking-[0.2em] text-[#7FA8AA]">Time / Confidence</p>
                                <p className="mt-1 text-sm font-bold text-[#E6FFFF]">{row.timestamp_status === "FOUND_WITH_TIMESTAMP" ? row.timestamp : row.timestamp_status}</p>
                                <p className="mt-1 text-xs text-[#7FA8AA]">Confidence: {row.confidence}</p>
                            </div>
                        </div>
                    </div>
                ))}
            </div>

            {missingRows.length > 0 && (
                <div className="mt-5 rounded-3xl border border-amber-300/20 bg-amber-300/10 p-5 text-amber-100">
                    <p className="font-black">Missing evidence the AI must mention</p>
                    <p className="mt-2 text-sm leading-6">{missingRows.map((row) => row.title).join(", ")}</p>
                </div>
            )}
        </Card>
    );
}

function ReportActionPlan({ scannerData, risk }: { scannerData: AnyRecord; risk: Record<RiskLevel, number> }) {
    const profile = buildReportProfile(null, scannerData, risk);
    const actions = [
        {
            title: "Review high-risk evidence first",
            value: risk.CRITICAL + risk.HIGH,
            text: "Start with critical/high process, file, network, or incident evidence. Do not remove anything until the evidence is reviewed.",
        },
        {
            title: "Verify persistence",
            value: profile.persistenceEvidence,
            text: "Check scheduled tasks, startup, registry, services, WMI, and browser extensions. If present, recommend a post-reboot scan.",
        },
        {
            title: "Confirm containment",
            value: profile.responseEvidence,
            text: "Document Defender status, quarantine result, recovery checks, and any permission problems such as Access Denied.",
        },
        {
            title: "Ask AI follow-up questions",
            value: profile.confidence,
            text: "If confidence is not high, the report should ask for missing fields: timestamps, parent process, hashes, event logs, and post-reboot verification.",
        },
    ];

    return (
        <Card className="rounded-[2rem] border border-[#00D1C1]/20 bg-[#071923]/82 p-6 print:break-inside-avoid">
            <p className="text-xs font-black uppercase tracking-[0.3em] text-[#B9FFFA]">Recommended Actions</p>
            <h2 className="mt-2 text-3xl font-black text-white">Safe action plan for the user</h2>
            <p className="mt-1 text-sm text-[#B7D3D6]">This section keeps the report practical without making dangerous assumptions.</p>
            <div className="mt-5 grid gap-4 md:grid-cols-2 xl:grid-cols-4">
                {actions.map((action) => (
                    <div key={action.title} className="rounded-3xl border border-[#00D1C1]/16 bg-[#0A1726]/78 p-4">
                        <p className="text-sm font-black text-slate-100">{action.title}</p>
                        <p className="mt-2 text-4xl font-black text-white">{action.value}</p>
                        <p className="mt-2 text-xs leading-relaxed text-[#7FA8AA]">{action.text}</p>
                    </div>
                ))}
            </div>
        </Card>
    );
}

function ReportChapter({
    title,
    description,
    items,
    scannerData,
}: {
    title: string;
    description: string;
    items: ScannerItem[];
    scannerData: AnyRecord;
}) {
    const activeItems = items.filter((item) => valueCount(scannerData[item.key]) > 0);

    return (
        <Card className="rounded-[2rem] border border-slate-600/30 bg-white/[0.025] p-6 print:break-inside-avoid">
            <div className="flex flex-col gap-2 md:flex-row md:items-end md:justify-between">
                <div>
                    <p className="text-xs font-bold uppercase tracking-[0.25em] text-[#7FA8AA]">Technical Appendix</p>
                    <h2 className="mt-2 text-2xl font-black text-white">{title}</h2>
                    <p className="mt-1 text-sm text-[#B7D3D6]">{description}</p>
                </div>
                <span className="rounded-full border border-slate-500/30 bg-slate-900/70 px-4 py-2 text-sm text-slate-200">
                    {activeItems.length} active modules
                </span>
            </div>

            {activeItems.length === 0 ? (
                <div className="mt-5 rounded-2xl border border-emerald-300/20 bg-emerald-950/20 p-4">
                    <p className="font-black text-emerald-100">No evidence returned in this appendix section.</p>
                    <p className="mt-1 text-sm text-emerald-100/70">The scanner did not return findings for these modules in this scan.</p>
                </div>
            ) : (
                <div className="mt-5 space-y-4">
                    {activeItems.map((item) => (
                        <details key={item.key} className="rounded-3xl border border-[#00D1C1]/20 bg-[#071923]/82 p-4" open={activeItems.length <= 2}>
                            <summary className="cursor-pointer list-none">
                                <div className="flex flex-col gap-2 md:flex-row md:items-start md:justify-between">
                                    <div>
                                        <h3 className="text-lg font-black text-white">{item.label}</h3>
                                        <p className="text-sm text-[#7FA8AA]">{item.description}</p>
                                    </div>
                                    <span className="rounded-full border border-[#00D1C1]/20 bg-[#00D1C1]/10 px-3 py-1 text-sm font-black text-[#E6FFFF]">
                                        {valueCount(scannerData[item.key])} records
                                    </span>
                                </div>
                            </summary>
                            <div className="mt-4">
                                <TablePreview value={scannerData[item.key]} />
                            </div>
                        </details>
                    ))}
                </div>
            )}
        </Card>
    );
}

function ReportView({ scanResults }: { scanResults: ScanResults | null }) {
    const [saved, setSaved] = useState<string>("");
    const [saving, setSaving] = useState(false);
    const scannerData = useMemo(
        () => buildScannerData(scanResults),
        [scanResults],
    );
    const risk = useMemo(() => calcRisk(scannerData), [scannerData]);
    const profile = buildReportProfile(scanResults, scannerData, risk);
    const reportText = normalizeText(
        scanResults?.reportText ||
        scanResults?.analysis ||
        scanResults?.analyzeResponse ||
        scannerData.aiSummary ||
        scannerData.incidentSummary,
    );

    async function handleSaveReport() {
        if (!scanResults?.scanId) {
            setSaved("No Scan ID found. Run or open a scan first.");
            return;
        }
        setSaving(true);
        setSaved("");
        try {
            await saveScanReport(scanResults.scanId, {
                scanId: scanResults.scanId,
                generatedAt: new Date().toISOString(),
                risk,
                profile,
                summary: scanResults.summary,
                reportText,
                scannerData,
            });
            setSaved("Report saved to backend successfully.");
        } catch (error) {
            setSaved(
                error instanceof Error ? error.message : "Failed to save report.",
            );
        } finally {
            setSaving(false);
        }
    }

    function handlePrintReport() {
        if (typeof window === "undefined") return;
        window.setTimeout(() => window.print(), 50);
    }

    return (
        <div className="space-y-8 print-report">
            <ReportHero
                scanResults={scanResults}
                scannerData={scannerData}
                risk={risk}
                onPrint={handlePrintReport}
                onSave={handleSaveReport}
                saving={saving}
                saved={saved}
            />

            <ReportStatisticsPanel scannerData={scannerData} risk={risk} />

            <ReportDashboardEvidenceExplanation scannerData={scannerData} />

            <ReportCyberEvidenceFlow scannerData={scannerData} />

            <AiWrittenReport scanResults={scanResults} scannerData={scannerData} risk={risk} />

            <ReportRiskClassificationExplanation scannerData={scannerData} risk={risk} />

            <ReportFileIsolationExplanation scannerData={scannerData} />

            <ReportTimelineSummary scanResults={scanResults} scannerData={scannerData} />

            <ReportActionPlan scannerData={scannerData} risk={risk} />

            <ReportChapter
                title="Priority Findings"
                description="Suspicious or important evidence the investigator should review first. This is the evidence behind the AI explanation."
                items={SCANNER_SECTIONS.find((section) => section.id === "needsReview")?.items ?? []}
                scannerData={scannerData}
            />
            <ReportChapter
                title="Incident, Quarantine, Recovery"
                description="Incidents, hash analysis, containment, recovery, and postmortem output from the cyber tool."
                items={SCANNER_SECTIONS.find((section) => section.id === "incidentResponse")?.items ?? []}
                scannerData={scannerData}
            />
            <ReportChapter
                title="Network Evidence"
                description="Connections, external IPs, listening ports, DNS, and firewall evidence used to explain possible communication impact."
                items={SCANNER_SECTIONS.find((section) => section.id === "network")?.items ?? []}
                scannerData={scannerData}
            />
            <ReportChapter
                title="System and Persistence Evidence"
                description="Process, user, event log, registry, task, WMI, startup, browser, prefetch, and hosts evidence."
                items={[
                    ...(SCANNER_SECTIONS.find((section) => section.id === "system")?.items ?? []),
                    ...(SCANNER_SECTIONS.find((section) => section.id === "persistence")?.items ?? []),
                ]}
                scannerData={scannerData}
            />
            <ReportChapter
                title="Protection and Report Outputs"
                description="Defender, antivirus, AI summary, report path, and output locations."
                items={SCANNER_SECTIONS.find((section) => section.id === "protection")?.items ?? []}
                scannerData={scannerData}
            />
        </div>
    );
}

function CasesView({
    onOpenScan,
}: {
    onOpenScan: (scan: ScanResults, tab?: TabId) => void;
}) {
    const [history, setHistory] = useState<ScanHistoryItem[]>([]);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState("");
    const [query, setQuery] = useState("");
    const [expandedScanId, setExpandedScanId] = useState<string>("");
    const [detailById, setDetailById] = useState<Record<string, ScanResults>>({});
    const [detailLoadingId, setDetailLoadingId] = useState<string>("");

    async function loadHistory() {
        setLoading(true);
        setError("");
        try {
            const response = await getScanHistory();
            const items = asArray(response).map(
                (item) => asRecord(item) as ScanHistoryItem,
            );
            setHistory(items);
        } catch (err) {
            setError(
                err instanceof Error ? err.message : "Unable to load case history.",
            );
        } finally {
            setLoading(false);
        }
    }

    useEffect(() => {
        loadHistory();
    }, []);

    const filtered = useMemo(() => {
        const needle = query.trim().toLowerCase();
        if (!needle) return history;
        return history.filter((item) =>
            normalizeText(item).toLowerCase().includes(needle),
        );
    }, [history, query]);

    async function loadScanDetail(scanId?: string) {
        if (!scanId) return null;
        if (detailById[scanId]) return detailById[scanId];
        setDetailLoadingId(scanId);
        try {
            const detail = asRecord(
                await getScanHistoryDetail(scanId),
            ) as ScanResults;
            setDetailById((current) => ({ ...current, [scanId]: detail }));
            return detail;
        } catch (err) {
            setError(
                err instanceof Error ? err.message : "Unable to open scan details.",
            );
            return null;
        } finally {
            setDetailLoadingId("");
        }
    }

    async function explainScan(scanId?: string) {
        if (!scanId) return;
        if (expandedScanId === scanId) {
            setExpandedScanId("");
            return;
        }
        const detail = await loadScanDetail(scanId);
        if (detail) setExpandedScanId(scanId);
    }

    async function openReport(scanId?: string) {
        const detail = await loadScanDetail(scanId);
        if (detail) onOpenScan(detail, "report");
    }

    return (
        <div className="space-y-8">
            <section className="rounded-[2rem] border border-cyan-400/20 bg-gradient-to-br from-slate-950 via-teal-950/50 to-slate-950 p-8 shadow-2xl">
                <div className="flex flex-col gap-4 md:flex-row md:items-center md:justify-between">
                    <div>
                        <p className="text-sm font-bold uppercase tracking-[0.35em] text-[#B9FFFA]">
                            Case Management
                        </p>
                        <h1 className="mt-3 text-4xl font-black text-white">
                            Real Scan History
                        </h1>
                        <p className="mt-3 text-[#B7D3D6]">
                            Same style as the separate Case Management page: open any saved scan, view its evidence, inspect details, then open a report.
                        </p>
                    </div>
                    <Button
                        onClick={loadHistory}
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
                            Use More Info buttons beside each finding to inspect real rows.
                        </p>
                    </div>
                    <div className="rounded-2xl border border-slate-500/20 bg-slate-900/50 p-4">
                        <p className="text-sm text-[#7FA8AA]">Step 3</p>
                        <p className="font-black text-white">Report / Print</p>
                        <p className="text-xs text-[#7FA8AA]">
                            Open the report, then print it from the report tab.
                        </p>
                    </div>
                </div>
            </section>

            {loading && (
                <Card className="rounded-3xl border border-[#00D1C1]/20 bg-[#071923]/78 p-6 text-[#E6FFFF]">
                    Loading real cases from backend...
                </Card>
            )}
            {error && (
                <Card className="rounded-3xl border border-rose-400/30 bg-rose-400/10 p-6 text-rose-100">
                    {error}
                </Card>
            )}

            <div className="grid gap-5">
                {filtered.map((item, index) => {
                    const scanId = readString(asRecord(item), ["scanId", "id"], "");
                    const status = readString(
                        asRecord(item),
                        ["status", "phase"],
                        "unknown",
                    );
                    return (
                        <Card
                            key={scanId || index}
                            className="rounded-[2rem] border border-[#00D1C1]/20 bg-[#071923]/78 p-6 shadow-xl transition hover:-translate-y-1 hover:border-cyan-300/40"
                        >
                            <div className="grid gap-5 lg:grid-cols-[1fr_auto] lg:items-center">
                                <div>
                                    <div className="flex flex-wrap items-center gap-3">
                                        <h3 className="text-2xl font-black text-white">
                                            Forensic Scan {shortId(scanId)}
                                        </h3>
                                        <span className="rounded-full border border-emerald-400/30 bg-emerald-400/10 px-3 py-1 text-sm font-bold text-emerald-200">
                                            {status}
                                        </span>
                                        <span className="rounded-full border border-[#00D1C1]/20 bg-[#00D1C1]/10 px-3 py-1 text-xs font-bold text-[#E6FFFF]">
                                            Press View Scan Evidence to load full cyber result
                                        </span>
                                    </div>
                                    <div className="mt-5 grid gap-3 md:grid-cols-4">
                                        <div className="rounded-2xl border border-cyan-400/10 bg-black/20 p-4">
                                            <p className="text-xs text-[#B9FFFA]/70">Scan ID</p>
                                            <p className="break-all font-bold text-white">
                                                {scanId || "-"}
                                            </p>
                                        </div>
                                        <div className="rounded-2xl border border-cyan-400/10 bg-black/20 p-4">
                                            <p className="text-xs text-[#B9FFFA]/70">Started</p>
                                            <p className="font-bold text-white">
                                                {formatDate(item.startedAt)}
                                            </p>
                                        </div>
                                        <div className="rounded-2xl border border-cyan-400/10 bg-black/20 p-4">
                                            <p className="text-xs text-[#B9FFFA]/70">Completed</p>
                                            <p className="font-bold text-white">
                                                {formatDate(item.completedAt)}
                                            </p>
                                        </div>
                                        <div className="rounded-2xl border border-cyan-400/10 bg-black/20 p-4">
                                            <p className="text-xs text-[#B9FFFA]/70">Progress</p>
                                            <p className="font-bold text-white">
                                                {readNumber(asRecord(item), ["progress"])}%
                                            </p>
                                        </div>
                                    </div>
                                </div>
                                <div className="flex flex-col gap-3">
                                    <Button
                                        onClick={() => explainScan(scanId)}
                                        className="rounded-2xl border border-[#00D1C1]/20 bg-[#00D1C1]/10 px-8 py-6 font-black text-[#E6FFFF] hover:bg-[#00D1C1]/20"
                                    >
                                        {detailLoadingId === scanId
                                            ? "Loading..."
                                            : expandedScanId === scanId
                                                ? "Hide Scan Evidence"
                                                : "View Scan Evidence"}
                                    </Button>
                                    <Button
                                        onClick={() => openReport(scanId)}
                                        className="rounded-2xl border border-[#00D1C1]/20 bg-[#00D1C1]/10 px-8 py-6 font-black text-[#E6FFFF] hover:bg-[#00D1C1]/20"
                                    >
                                        Scan Report
                                    </Button>
                                </div>
                            </div>
                            {expandedScanId === scanId && (
                                <CaseExplanation scan={detailById[scanId] ?? item} />
                            )}
                        </Card>
                    );
                })}
            </div>

            {!loading && filtered.length === 0 && !error && (
                <Card className="rounded-3xl border border-[#00D1C1]/20 bg-[#071923]/78 p-8 text-center text-[#B7D3D6]">
                    No real scan cases returned from backend.
                </Card>
            )}
        </div>
    );
}

export default function ForensicDashboardPage({
    scanResults: incomingScanResults,
    onNavigate,
}: {
    scanResults: ScanResults | null;
    onNavigate: (page: string, data?: any) => void;
}) {
    const [activeTab, setActiveTab] = useState<TabId>("dashboard");
    const [tabHistory, setTabHistory] = useState<TabId[]>([]);
    const [cachedScanResults, setCachedScanResults] =
        useState<ScanResults | null>(() => {
            if (typeof window === "undefined") return incomingScanResults;
            try {
                const saved = window.localStorage.getItem("forensic:lastScanResults");
                return saved ? (JSON.parse(saved) as ScanResults) : incomingScanResults;
            } catch {
                return incomingScanResults;
            }
        });

    useEffect(() => {
        if (!incomingScanResults) return;
        setCachedScanResults(incomingScanResults);
        try {
            window.localStorage.setItem(
                "forensic:lastScanResults",
                JSON.stringify(incomingScanResults),
            );
        } catch {
            // Keep UI alive even if storage is unavailable.
        }
    }, [incomingScanResults]);

    const scanResults = incomingScanResults ?? cachedScanResults;

    function goToTab(tab: TabId) {
        if (tab === activeTab) return;
        setTabHistory((history) => [...history, activeTab]);
        setActiveTab(tab);
    }

    function goBackOneStep() {
        if (activeTab === "cases") {
            setActiveTab("report");
            setTabHistory([]);
            return;
        }

        if (activeTab === "report") {
            setActiveTab("dashboard");
            setTabHistory([]);
            return;
        }

        onNavigate("ai-investigator");
    }

    function openScanFromCases(scan: ScanResults, tab: TabId = "dashboard") {
        setCachedScanResults(scan);
        try {
            window.localStorage.setItem(
                "forensic:lastScanResults",
                JSON.stringify(scan),
            );
        } catch {
            // Ignore storage errors.
        }
        setActiveTab(tab);
    }

    const navItems: Array<{ id: TabId; label: string; description: string }> = [
        { id: "dashboard", label: "Dashboard", description: "Cyber evidence" },
        { id: "report", label: "Generate Report", description: "Executive report" },
        { id: "cases", label: "Case Management", description: "Scan history" },
    ];

    return (
        <div className="min-h-screen bg-[#0b1118] text-white relative overflow-hidden">
            <style jsx global>{`
        @keyframes forensicRise {
          from {
            opacity: 0;
            transform: translateY(14px);
          }
          to {
            opacity: 1;
            transform: translateY(0);
          }
        }
        @keyframes softGlow {
          0%,
          100% {
            box-shadow: 0 0 0 rgba(45, 212, 191, 0);
          }
          50% {
            box-shadow: 0 0 28px rgba(45, 212, 191, 0.08);
          }
        }
        .forensic-motion-card {
          animation:
            forensicRise 0.45s ease-out both,
            softGlow 5s ease-in-out infinite;
        }
        .line-clamp-2 {
          display: -webkit-box;
          -webkit-line-clamp: 2;
          -webkit-box-orient: vertical;
          overflow: hidden;
        }
        @media print {
          body {
            background: white !important;
          }
          body * {
            visibility: hidden !important;
          }
          .print-report,
          .print-report * {
            visibility: visible !important;
          }
          .print-report {
            position: absolute !important;
            left: 0 !important;
            top: 0 !important;
            width: 100% !important;
            color: black !important;
            background: white !important;
          }
          .print-report .no-print,
          .no-print,
          .sticky {
            display: none !important;
          }
          .print-report section,
          .print-report div,
          .print-report .rounded-\[2rem\],
          .print-report .rounded-3xl,
          .print-report .rounded-2xl {
            box-shadow: none !important;
          }
        }
      `}</style>
            <div className="pointer-events-none fixed inset-0 z-0">
                <div className="absolute inset-0 bg-[radial-gradient(circle_at_top_left,rgba(0,209,193,0.16),transparent_28%),radial-gradient(circle_at_bottom_right,rgba(0,209,193,0.12),transparent_32%),linear-gradient(180deg,#0b1118_0%,#071923_50%,#0b1118_100%)]" />
                <div className="absolute inset-0 opacity-[0.06] [background-image:linear-gradient(rgba(0,209,193,0.25)_1px,transparent_1px),linear-gradient(90deg,rgba(0,209,193,0.25)_1px,transparent_1px)] [background-size:72px_72px]" />
                <div className="absolute -left-24 top-20 h-96 w-96 rounded-full bg-[#00D1C1]/14 blur-3xl" />
                <div className="absolute -right-24 bottom-20 h-96 w-96 rounded-full bg-[#00D1C1]/12 blur-3xl" />
            </div>
            <div className="sticky top-0 z-30 border-b border-[#00D1C1]/20 bg-[#0b1118]/92 px-6 py-4 backdrop-blur-xl no-print">
                <div className="mx-auto flex max-w-7xl flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
                    <div>
                        <h1 className="text-2xl font-black text-white">ForensicNexus</h1>
                        <p className="text-sm text-[#E6FFFF]/70">
                            Dashboard + Executive Report + Case Management
                        </p>
                    </div>
                    <div className="flex flex-wrap gap-3">
                        {navItems.map((item) => (
                            <button
                                key={item.id}
                                onClick={() => goToTab(item.id)}
                                type="button"
                                className={`rounded-2xl border px-5 py-3 text-left transition duration-300 hover:-translate-y-0.5 ${activeTab === item.id
                                    ? "border-teal-300 bg-teal-300/15 text-[#E6FFFF] shadow-lg shadow-teal-500/10"
                                    : "border-[#00D1C1]/20 bg-[#00D1C1]/10 text-[#E6FFFF] hover:bg-[#00D1C1]/20"
                                    }`}
                            >
                                <p className="font-black">{item.label}</p>
                                <p className="text-xs opacity-80">{item.description}</p>
                            </button>
                        ))}
                        <Button
                            onClick={goBackOneStep}
                            className="rounded-2xl border border-[#00D1C1]/25 bg-[#00D1C1]/10 px-5 py-6 font-black text-[#E6FFFF] hover:bg-[#00D1C1]/20"
                        >
                            Back
                        </Button>
                        <Button
                            onClick={() => onNavigate("login")}
                            className="rounded-2xl border border-rose-300/20 bg-rose-300/10 px-5 py-6 font-black text-rose-100 hover:bg-rose-300/20"
                        >
                            Log Out
                        </Button>
                    </div>
                </div>
            </div>

            <main className="relative z-10 mx-auto max-w-7xl px-6 py-8">
                {activeTab === "dashboard" && (
                    <DashboardView scanResults={scanResults} />
                )}
                {activeTab === "report" && <ReportView scanResults={scanResults} />}
                {activeTab === "cases" && <CasesView onOpenScan={openScanFromCases} />}
            </main>
        </div>
    );
}
