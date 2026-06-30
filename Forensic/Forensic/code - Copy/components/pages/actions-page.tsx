"use client"

import { useMemo, useState } from "react"
import { Button } from "@/components/ui/button"
import { Card } from "@/components/ui/card"
import {
  Activity,
  Ban,
  CheckCircle2,
  FileText,
  LockKeyhole,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Trash2,
  WifiOff,
  Zap,
} from "lucide-react"

type PageType = "login" | "dashboard" | "scanning" | "threats" | "actions" | "report" | "createCase"

interface ActionLog {
  id: number
  action: string
  status: "Success" | "Pending" | "Ready"
  time: string
}

const RESPONSE_ACTIONS = [
  {
    title: "Quarantine File",
    description: "Move suspicious files into isolated forensic quarantine.",
    icon: LockKeyhole,
    risk: "High Impact",
    status: "Ready",
  },
  {
    title: "Block IP",
    description: "Stop suspicious external communication from the device.",
    icon: Ban,
    risk: "Network Defense",
    status: "Ready",
  },
  {
    title: "Kill Process",
    description: "Terminate a suspicious running process after review.",
    icon: Zap,
    risk: "Fast Response",
    status: "Ready",
  },
  {
    title: "Remove Startup",
    description: "Disable suspicious persistence from startup locations.",
    icon: Trash2,
    risk: "Persistence Cleanup",
    status: "Ready",
  },
  {
    title: "Recovery Check",
    description: "Verify cleanup state and confirm system recovery actions.",
    icon: RotateCcw,
    risk: "Post-Incident",
    status: "Ready",
  },
  {
    title: "Generate Report",
    description: "Send response evidence into the final investigation report.",
    icon: FileText,
    risk: "Documentation",
    status: "Ready",
  },
]

export default function ActionsPage({ onNavigate }: { onNavigate: (page: PageType) => void }) {
  const [logs, setLogs] = useState<ActionLog[]>([
    { id: 1, action: "Quarantine File", status: "Success", time: "2 min ago" },
    { id: 2, action: "Block IP", status: "Success", time: "5 min ago" },
  ])

  const pendingCount = useMemo(() => logs.filter((log) => log.status === "Pending").length, [logs])
  const successCount = useMemo(() => logs.filter((log) => log.status === "Success").length, [logs])

  const handleActionApply = (action: string) => {
    setLogs([{ id: Date.now(), action, status: "Pending", time: "now" }, ...logs])
  }

  return (
    <div className="relative min-h-screen overflow-hidden bg-[#0b1118] text-white">
      <style jsx global>{`
        @keyframes actionRise {
          from {
            opacity: 0;
            transform: translateY(16px);
          }
          to {
            opacity: 1;
            transform: translateY(0);
          }
        }

        @keyframes actionPulse {
          0%,
          100% {
            opacity: 0.45;
            transform: scale(1);
          }
          50% {
            opacity: 1;
            transform: scale(1.06);
          }
        }

        .response-motion {
          animation: actionRise 0.5s ease-out both;
        }
      `}</style>

      {/* Background */}
      <div className="pointer-events-none absolute inset-0 z-0">
        <div className="absolute inset-0 bg-[radial-gradient(circle_at_top_left,rgba(0,209,193,0.18),transparent_30%),radial-gradient(circle_at_bottom_right,rgba(0,209,193,0.13),transparent_35%),linear-gradient(180deg,#0b1118_0%,#071923_50%,#0b1118_100%)]" />
        <div className="absolute inset-0 opacity-[0.06] [background-image:linear-gradient(rgba(0,209,193,0.25)_1px,transparent_1px),linear-gradient(90deg,rgba(0,209,193,0.25)_1px,transparent_1px)] [background-size:72px_72px]" />
        <div className="absolute -left-24 top-20 h-96 w-96 rounded-full bg-[#00D1C1]/14 blur-3xl" />
        <div className="absolute -right-24 bottom-20 h-96 w-96 rounded-full bg-[#00D1C1]/12 blur-3xl" />
      </div>

      {/* Header */}
      <header className="relative z-20 border-b border-[#00D1C1]/20 bg-[#0b1118]/92 px-6 py-4 backdrop-blur-xl">
        <div className="mx-auto flex max-w-7xl flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
          <div>
            <p className="text-xs font-black uppercase tracking-[0.45em] text-[#B9FFFA]">ForensicNexus Response</p>
            <h1 className="mt-2 text-3xl font-black text-white">Response Center</h1>
            <p className="text-sm text-[#9BBFC0]">Containment actions, response log, and report handoff</p>
          </div>

          <div className="flex flex-wrap gap-3">
            <Button
              onClick={() => onNavigate("dashboard")}
              className="rounded-2xl border border-[#00D1C1]/25 bg-[#00D1C1]/10 px-5 py-5 font-black text-[#E6FFFF] hover:bg-[#00D1C1]/18"
            >
              Dashboard
            </Button>
            <Button
              onClick={() => onNavigate("report")}
              className="rounded-2xl bg-[#00D1C1] px-5 py-5 font-black text-[#06111D] hover:bg-[#20EFE0]"
            >
              Generate Report
            </Button>
          </div>
        </div>
      </header>

      <main className="relative z-10 mx-auto max-w-7xl px-6 py-8">
        {/* Hero */}
        <section className="response-motion overflow-hidden rounded-[2rem] border border-[#00D1C1]/20 bg-[#071923]/82 p-8 shadow-[0_30px_90px_rgba(0,209,193,0.08)]">
          <div className="grid gap-8 lg:grid-cols-[1.2fr_0.8fr] lg:items-center">
            <div>
              <p className="text-sm font-black uppercase tracking-[0.4em] text-[#B9FFFA]">Incident Response Workspace</p>
              <h2 className="mt-4 max-w-4xl text-5xl font-black leading-tight text-white">
                Take action after the forensic scan
              </h2>
              <p className="mt-4 max-w-3xl text-base leading-7 text-[#9BBFC0]">
                This page is the response layer: quarantine, block, terminate, cleanup, verify recovery, and document
                everything in the execution log. The current buttons are safe UI actions unless connected to backend
                response APIs.
              </p>

              <div className="mt-6 flex flex-wrap gap-3">
                <span className="rounded-full border border-[#00D1C1]/25 bg-[#00D1C1]/10 px-4 py-2 text-sm font-bold text-[#E6FFFF]">
                  Read-before-action workflow
                </span>
                <span className="rounded-full border border-[#00D1C1]/25 bg-[#00D1C1]/10 px-4 py-2 text-sm font-bold text-[#E6FFFF]">
                  Execution log enabled
                </span>
                <span className="rounded-full border border-[#00D1C1]/25 bg-[#00D1C1]/10 px-4 py-2 text-sm font-bold text-[#E6FFFF]">
                  Report handoff ready
                </span>
              </div>
            </div>

            <div className="grid grid-cols-2 gap-4">
              {[
                { label: "Actions", value: RESPONSE_ACTIONS.length, icon: ShieldAlert },
                { label: "Success", value: successCount, icon: CheckCircle2 },
                { label: "Pending", value: pendingCount, icon: Activity },
                { label: "Mode", value: "Safe", icon: ShieldCheck },
              ].map((item) => {
                const Icon = item.icon
                return (
                  <div
                    key={item.label}
                    className="rounded-3xl border border-[#00D1C1]/20 bg-[#0A1726]/85 p-5 text-center shadow-[0_20px_60px_rgba(0,0,0,0.25)]"
                  >
                    <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-2xl border border-[#00D1C1]/25 bg-[#00D1C1]/10 text-[#00D1C1]">
                      <Icon className="h-5 w-5" />
                    </div>
                    <p className="mt-3 text-3xl font-black text-[#B9FFFA]">{item.value}</p>
                    <p className="mt-1 text-[10px] font-black uppercase tracking-[0.3em] text-[#9BBFC0]">{item.label}</p>
                  </div>
                )
              })}
            </div>
          </div>
        </section>

        {/* Actions Grid */}
        <section className="mt-8 grid gap-6 lg:grid-cols-[1.1fr_0.9fr]">
          <Card className="response-motion rounded-[2rem] border border-[#00D1C1]/20 bg-[#071923]/82 p-6 shadow-[0_25px_80px_rgba(0,209,193,0.06)]">
            <div className="flex flex-col gap-2 md:flex-row md:items-end md:justify-between">
              <div>
                <p className="text-xs font-black uppercase tracking-[0.35em] text-[#B9FFFA]">Response Actions</p>
                <h2 className="mt-2 text-3xl font-black text-white">Choose containment action</h2>
                <p className="mt-1 text-sm text-[#9BBFC0]">
                  Press Apply to register the action in the response log.
                </p>
              </div>
              <span className="rounded-full border border-[#00D1C1]/25 bg-[#00D1C1]/10 px-4 py-2 text-sm font-bold text-[#E6FFFF]">
                {RESPONSE_ACTIONS.length} actions
              </span>
            </div>

            <div className="mt-6 grid gap-4 md:grid-cols-2">
              {RESPONSE_ACTIONS.map((action) => {
                const Icon = action.icon
                return (
                  <div
                    key={action.title}
                    className="group rounded-3xl border border-[#00D1C1]/16 bg-[#0A1726]/78 p-5 transition duration-300 hover:-translate-y-1 hover:border-[#00D1C1]/40 hover:bg-[#0D2030]"
                  >
                    <div className="flex items-start justify-between gap-4">
                      <div className="flex h-12 w-12 items-center justify-center rounded-2xl border border-[#00D1C1]/25 bg-[#00D1C1]/10 text-[#00D1C1]">
                        <Icon className="h-5 w-5" />
                      </div>
                      <span className="rounded-full border border-[#00D1C1]/20 bg-[#00D1C1]/10 px-3 py-1 text-[10px] font-black uppercase tracking-[0.18em] text-[#B9FFFA]">
                        {action.risk}
                      </span>
                    </div>

                    <h3 className="mt-4 text-xl font-black text-white">{action.title}</h3>
                    <p className="mt-2 min-h-[48px] text-sm leading-6 text-[#9BBFC0]">{action.description}</p>

                    <Button
                      onClick={() => handleActionApply(action.title)}
                      className="mt-4 w-full rounded-2xl border border-[#00D1C1]/25 bg-[#00D1C1]/10 py-5 font-black text-[#E6FFFF] hover:bg-[#00D1C1]/20"
                    >
                      Apply Action
                    </Button>
                  </div>
                )
              })}
            </div>
          </Card>

          {/* Execution Log */}
          <Card className="response-motion rounded-[2rem] border border-[#00D1C1]/20 bg-[#071923]/82 p-6 shadow-[0_25px_80px_rgba(0,209,193,0.06)]">
            <div className="flex items-start justify-between gap-4">
              <div>
                <p className="text-xs font-black uppercase tracking-[0.35em] text-[#B9FFFA]">Execution Log</p>
                <h2 className="mt-2 text-3xl font-black text-white">Live response timeline</h2>
                <p className="mt-1 text-sm text-[#9BBFC0]">
                  Every action applied from this page appears here.
                </p>
              </div>
              <div className="flex h-14 w-14 items-center justify-center rounded-2xl border border-[#00D1C1]/25 bg-[#00D1C1]/10 text-[#00D1C1]">
                <Terminal className="h-6 w-6" />
              </div>
            </div>

            <div className="mt-6 space-y-3">
              {logs.map((log) => (
                <div
                  key={log.id}
                  className="rounded-2xl border border-[#00D1C1]/16 bg-[#0A1726]/78 p-4"
                >
                  <div className="flex items-start justify-between gap-3">
                    <div>
                      <p className="font-black text-white">{log.action}</p>
                      <p className="mt-1 text-xs text-[#9BBFC0]">{log.time}</p>
                    </div>
                    <span
                      className={`rounded-full border px-3 py-1 text-xs font-black ${log.status === "Success"
                          ? "border-emerald-300/25 bg-emerald-300/10 text-emerald-100"
                          : "border-amber-300/25 bg-amber-300/10 text-amber-100"
                        }`}
                    >
                      {log.status}
                    </span>
                  </div>
                </div>
              ))}
            </div>

            <div className="mt-6 rounded-3xl border border-[#00D1C1]/16 bg-[#0A1726]/78 p-5">
              <div className="flex items-center gap-3">
                <WifiOff className="h-5 w-5 text-[#00D1C1]" />
                <p className="font-black text-white">Safety note</p>
              </div>
              <p className="mt-2 text-sm leading-6 text-[#9BBFC0]">
                If you want real quarantine/block/kill actions, connect these buttons to backend DFIR endpoints.
                Currently this page is presentation-safe and records actions in the UI log.
              </p>
            </div>
          </Card>
        </section>

        <div className="mt-8 flex flex-wrap gap-3">
          <Button
            onClick={() => onNavigate("threats")}
            variant="outline"
            className="rounded-2xl border border-[#00D1C1]/25 bg-transparent px-6 py-5 font-black text-[#E6FFFF] hover:bg-[#00D1C1]/10 hover:text-[#E6FFFF]"
          >
            Back to Threats
          </Button>

          <Button
            onClick={() => onNavigate("report")}
            className="rounded-2xl bg-[#00D1C1] px-6 py-5 font-black text-[#06111D] hover:bg-[#20EFE0]"
          >
            Generate Report
          </Button>
        </div>
      </main>
    </div>
  )
}
