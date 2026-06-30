"use client"

import type React from "react"
import { useState, useRef, useEffect, useMemo } from "react"
import Image from "next/image"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { CheckCircle2, Mic, MicOff, Plus, X } from "lucide-react"
import type { UserData } from "@/app/page"

interface Message {
  id: string
  role: "user" | "assistant"
  content: string
  timestamp: Date
  suggestions?: string[]
}

interface ChatSummary {
  id: string
  title?: string
  createdAt?: string
  updatedAt?: string
}

interface InvestigationContext {
  description?: string
  originalIssue?: string
  latestUserAnswers?: string[]
  assistantTriageSummary?: string
  suspectedApps?: string[]
  startDate?: string
  networkConcerns?: string[]
  isSlow?: boolean
  highNetwork?: boolean
  systemSlow?: boolean
  suspiciousApps?: string[]
  unauthorizedAccess?: boolean
  malwareConcern?: boolean
  evidence: string[]
  contextScore: number
  userMessages?: string[]
  allUserMessages?: string[]
  allAssistantMessages?: string[]
  assistantTriageMessages?: string[]
  detectedFlags?: {
    systemSlow: boolean
    highNetwork: boolean
    suspiciousApps: string[]
    unauthorizedAccess: boolean
    malwareConcern: boolean
  }
}

const SIMULATED_DATA = {
  processes: [
    {
      name: "chrome.exe",
      pid: 2456,
      cpu: 12.5,
      mem: 856.2,
      path: "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
      hash: "3F5A8E2D1B7C94A6F3E8D1A5C9B2E7F",
    },
    {
      name: "svchost_malware.exe",
      pid: 3142,
      cpu: 45.8,
      mem: 234.5,
      path: "C:\\Users\\AppData\\Local\\Temp\\svchost_malware.exe",
      hash: "SUSPICIOUS_HASH_001",
    },
    {
      name: "explorer.exe",
      pid: 1024,
      cpu: 5.2,
      mem: 123.4,
      path: "C:\\Windows\\explorer.exe",
      hash: "8A2F1E3D5C7B9A4F6E1C3B8D2A5F7E9C",
    },
  ],
  startupPrograms: [
    { name: "BitTorrent App", path: "C:\\ProgramData\\BitTorrent\\app.exe", autoStart: true },
    { name: "CCleaner", path: "C:\\Program Files\\CCleaner\\CCleaner.exe", autoStart: true },
  ],
  networkUsage7Days: [
    {
      day: "Mon",
      mb: 245,
      apps: [
        { name: "Chrome", mb: 150 },
        { name: "Teams", mb: 65 },
        { name: "Unknown", mb: 30 },
      ],
    },
    {
      day: "Tue",
      mb: 312,
      apps: [
        { name: "Chrome", mb: 180 },
        { name: "Teams", mb: 95 },
        { name: "BitTorrent", mb: 37 },
      ],
    },
    {
      day: "Wed",
      mb: 287,
      apps: [
        { name: "Chrome", mb: 165 },
        { name: "Teams", mb: 88 },
        { name: "Unknown", mb: 34 },
      ],
    },
    {
      day: "Thu",
      mb: 401,
      apps: [
        { name: "Chrome", mb: 220 },
        { name: "Teams", mb: 110 },
        { name: "BitTorrent", mb: 71 },
      ],
    },
    {
      day: "Fri",
      mb: 556,
      apps: [
        { name: "Chrome", mb: 280 },
        { name: "Teams", mb: 145 },
        { name: "BitTorrent", mb: 131 },
      ],
    },
    {
      day: "Sat",
      mb: 892,
      apps: [
        { name: "BitTorrent", mb: 650 },
        { name: "Chrome", mb: 180 },
        { name: "Unknown", mb: 62 },
      ],
    },
    {
      day: "Sun",
      mb: 723,
      apps: [
        { name: "BitTorrent", mb: 520 },
        { name: "Chrome", mb: 150 },
        { name: "Teams", mb: 53 },
      ],
    },
  ],
  suspiciousFiles: [
    { name: "ransomware.exe", reason: "unsigned", path: "C:\\Windows\\Temp\\ransomware.exe", riskLevel: "critical" },
    {
      name: "config_remote.dll",
      reason: "rare_ip_contact",
      path: "C:\\Users\\AppData\\Local\\config_remote.dll",
      riskLevel: "high",
    },
    { name: "installer.msi", reason: "removable_media", path: "D:\\installer.msi", riskLevel: "high" },
  ],
  eventLogs: [
    {
      time: "14:32:18",
      event: "Suspicious Process Detected",
      details: "svchost_malware.exe running with elevated privileges",
    },
    { time: "14:28:45", event: "Unauthorized Network Connection", details: "Connection attempt to 192.168.1.103:8080" },
    { time: "14:15:22", event: "Registry Anomaly", details: "HKEY_LOCAL_MACHINE\\Software\\Run modified" },
  ],
}

export default function AIInvestigatorPage({
  userData,
  onNavigate,
}: {
  userData: UserData | null
  onNavigate: (page: string, data?: any) => void
}) {
  const API_BASE = process.env.NEXT_PUBLIC_API_BASE_URL || "http://localhost:5008"
  const SCAN_READY_PHRASES = [
    "a read-only forensic scan is recommended. you can click run scan now.",
    "read-only forensic scan is recommended",
    "you can click run scan now",
    "click run scan now",
    "run scan now",
    "recommendation (run scan)",
  ]

  // ===== ChatGPT-style chat state =====
  const [chats, setChats] = useState<ChatSummary[]>([])
  const [chatId, setChatId] = useState<string | null>(null)

  const buildWelcomeMessage = (): Message => ({
    id: "welcome",
    role: "assistant",
    content: `Hi ${userData?.email || "Investigator"}! I'm your AI forensic assistant. Tell me the issue you're experiencing so I can help guide your investigation.`,
    timestamp: new Date(),
    suggestions: ["System running slow", "Suspicious network activity", "Unauthorized data access", "Malware infection"],
  })

  const [messages, setMessages] = useState<Message[]>([buildWelcomeMessage()])
  const [inputValue, setInputValue] = useState("")
  const [isLoading, setIsLoading] = useState(false)
  const [isListening, setIsListening] = useState(false)
  const [loginSuccessToast, setLoginSuccessToast] = useState("")

  const [investigationContext, setInvestigationContext] = useState<InvestigationContext>({
    evidence: [],
    contextScore: 0,
  })
  const [canRunScan, setCanRunScan] = useState(false)

  const messagesEndRef = useRef<HTMLDivElement>(null)
  const mediaRecorderRef = useRef<MediaRecorder | null>(null)
  const loginToastTimerRef = useRef<number | null>(null)

  const getToken = () => {
    if (typeof window === "undefined") return null
    return localStorage.getItem("token") || localStorage.getItem("accessToken") || localStorage.getItem("jwt")
  }

  const friendlyAiUnavailableMessage =
    "The local AI model is currently unavailable. Please make sure the AI service is running, or continue using guided triage mode."

  const chatDisplayItems = useMemo(() => {
    const seenTitles = new Map<string, number>()

    return chats.slice(0, 20).map((chat) => {
      const baseTitle = (chat.title || "New Chat").trim() || "New Chat"
      const normalizedTitle = baseTitle.toLowerCase()
      const count = seenTitles.get(normalizedTitle) || 0
      seenTitles.set(normalizedTitle, count + 1)
      const dateSource = chat.updatedAt || chat.createdAt
      const date = dateSource ? new Date(dateSource) : null
      const suffix =
        count > 0 && date && !Number.isNaN(date.getTime())
          ? ` - ${date.toLocaleDateString([], { month: "short", day: "numeric" })} ${date.toLocaleTimeString([], {
              hour: "2-digit",
              minute: "2-digit",
            })}`
          : count > 0
            ? ` - ${count + 1}`
            : ""

      return {
        ...chat,
        displayTitle: `${baseTitle}${suffix}`,
      }
    })
  }, [chats])

  const scrollToBottom = () => {
    messagesEndRef.current?.scrollIntoView({ behavior: "smooth" })
  }

  useEffect(() => {
    scrollToBottom()
  }, [messages])

  useEffect(() => {
    if (typeof window === "undefined") return

    const message = sessionStorage.getItem("forensicnexus_login_success")
    if (!message) return

    sessionStorage.removeItem("forensicnexus_login_success")
    setLoginSuccessToast(message)
  }, [])

  useEffect(() => {
    if (!loginSuccessToast || typeof window === "undefined") return

    if (loginToastTimerRef.current) {
      window.clearTimeout(loginToastTimerRef.current)
    }

    loginToastTimerRef.current = window.setTimeout(() => {
      setLoginSuccessToast("")
      loginToastTimerRef.current = null
    }, 3000)

    return () => {
      if (loginToastTimerRef.current) {
        window.clearTimeout(loginToastTimerRef.current)
        loginToastTimerRef.current = null
      }
    }
  }, [loginSuccessToast])

  // ===== Load chats list (sidebar) =====
  const loadChats = async () => {
    try {
      const token = getToken()
      if (!token) return
      const res = await fetch(`${API_BASE}/api/chat/chats`, {
        method: "GET",
        headers: { Authorization: `Bearer ${token}` },
      })
      if (!res.ok) return
      const data = await res.json()
      if (!Array.isArray(data)) return
      setChats(data)
    } catch (e) {
      console.error(e)
    }
  }

  useEffect(() => {
    loadChats()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [API_BASE])

  // ===== New Chat =====
  const handleNewChat = async () => {
    try {
      const token = getToken()
      if (!token) {
        setMessages((prev) => [
          ...prev,
          {
            id: (Date.now() + 1000).toString(),
            role: "assistant",
            content: "❌ لازم تعمل Login الأول عشان تستخدم الشات.",
            timestamp: new Date(),
          },
        ])
        return null
      }

      const res = await fetch(`${API_BASE}/api/chat/new`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` },
      })

      const raw = await res.text()
      if (!res.ok) {
        setMessages((prev) => [
          ...prev,
          {
            id: (Date.now() + 1001).toString(),
            role: "assistant",
            content: `⚠️ New Chat Error: ${res.status}\n${raw}`,
            timestamp: new Date(),
          },
        ])
        return null
      }

      let data: any = {}
      try {
        data = JSON.parse(raw)
      } catch {
        data = {}
      }

      const newId = String(data?.id || "")
      if (!newId) return null

      // reset chat UI & context for new thread
      setChatId(newId)
      setMessages([buildWelcomeMessage()])
      setInvestigationContext({ evidence: [], contextScore: 0 })
      setCanRunScan(false)

      await loadChats()
      return newId
    } catch (e) {
      console.error(e)
      return null
    }
  }

  // ===== Load history for selected chat =====
  const loadHistory = async (selectedChatId: string) => {
    try {
      const token = getToken()
      if (!token) return

      const res = await fetch(`${API_BASE}/api/chat/history/${selectedChatId}`, {
        method: "GET",
        headers: { Authorization: `Bearer ${token}` },
      })

      if (!res.ok) return
      const data = await res.json()
      if (!Array.isArray(data)) return

      const mapped: Message[] = data.map((m: any) => ({
        id: String(m.id ?? Date.now()),
        role: m.role === "user" ? "user" : "assistant",
        content: String(m.content ?? ""),
        timestamp: new Date(m.createdAt ?? m.timestamp ?? Date.now()),
      }))

      setChatId(selectedChatId)

      // keep welcome as first message (مثل كودك القديم)
      setMessages(() => {
        const first = [buildWelcomeMessage()]
        return [...first, ...mapped]
      })

      // reset investigation context on switching threads (عشان ما يختلطش)
      setInvestigationContext({ evidence: [], contextScore: 0 })
      setCanRunScan(false)
    } catch (e) {
      console.error(e)
    }
  }

  // ===== Scan readiness is controlled by assistant triage =====
  useEffect(() => {
    const latestAssistantMessage = [...messages].reverse().find((message) => message.role === "assistant")
    const latestAssistantText = latestAssistantMessage?.content.toLowerCase() || ""

    setCanRunScan(SCAN_READY_PHRASES.some((phrase) => latestAssistantText.includes(phrase)))
  }, [messages])

  const handleStartVoiceInput = async () => {
    if (isListening) {
      if (mediaRecorderRef.current) {
        mediaRecorderRef.current.stop()
        setIsListening(false)
      }
      return
    }

    try {
      setIsListening(true)
      const simulatedTranscription = [
        "System has been running really slow lately",
        "I think there's suspicious network activity happening at night",
        "I noticed a lot of data being transferred",
        "Some unknown processes are using high CPU",
      ]

      const randomTranscription = simulatedTranscription[Math.floor(Math.random() * simulatedTranscription.length)]

      setTimeout(() => {
        setInputValue(randomTranscription)
        setIsListening(false)
      }, 1500)
    } catch (error) {
      console.error("Voice input error:", error)
      setIsListening(false)
    }
  }

  const updateInvestigationContext = (input: string) => {
    const lowerInput = input.toLowerCase()
    const newContext = { ...investigationContext }

    if (!newContext.description && lowerInput.length > 10) {
      newContext.description = input.substring(0, 100)
      newContext.originalIssue = input
    }

    if (lowerInput.includes("slow") || lowerInput.includes("performance")) {
      newContext.isSlow = true
      newContext.systemSlow = true
    }

    if (lowerInput.includes("network") || lowerInput.includes("traffic") || lowerInput.includes("bandwidth")) {
      newContext.highNetwork = true
      if (!newContext.networkConcerns) newContext.networkConcerns = []
      newContext.networkConcerns.push("High traffic detected")
    }

    if (
      lowerInput.includes("chrome") ||
      lowerInput.includes("firefox") ||
      lowerInput.includes("torrent") ||
      lowerInput.includes("app")
    ) {
      const apps: { [key: string]: string } = {
        chrome: "Chrome",
        firefox: "Firefox",
        torrent: "BitTorrent",
        teams: "Teams",
        outlook: "Outlook",
      }
      if (!newContext.suspectedApps) newContext.suspectedApps = []
      Object.entries(apps).forEach(([keyword, app]) => {
        if (lowerInput.includes(keyword) && !newContext.suspectedApps!.includes(app)) {
          newContext.suspectedApps!.push(app)
        }
      })
      newContext.suspiciousApps = newContext.suspectedApps
    }

    if (lowerInput.includes("unauthorized") || lowerInput.includes("access") || lowerInput.includes("data theft")) {
      newContext.unauthorizedAccess = true
    }

    if (lowerInput.includes("malware") || lowerInput.includes("virus") || lowerInput.includes("ransomware")) {
      newContext.malwareConcern = true
    }

    if (lowerInput.includes("week") || lowerInput.includes("monday") || lowerInput.includes("today")) {
      newContext.startDate = new Date().toISOString().split("T")[0]
      if (!newContext.evidence) newContext.evidence = []
      newContext.evidence.push("Timeline established")
    }

    if (!newContext.evidence) newContext.evidence = []
    if (lowerInput.includes("scan") && !newContext.evidence.includes("Scan planned")) {
      newContext.evidence.push("Scan planned")
    }

    setInvestigationContext(newContext)
  }

  // ===== Send message (UPDATED to chatId) =====
  const handleSendMessage = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!inputValue.trim()) return

    // لازم يبقى فيه ChatId — لو مفيش: اعمل New Chat تلقائيًا
    let activeChatId = chatId
    if (!activeChatId) {
      activeChatId = await handleNewChat()
      // بعد إنشاء الشات، لو لسه chatId null، وقف
      if (!activeChatId) return
    }

    const userText = inputValue.trim()

    const userMessage: Message = {
      id: Date.now().toString(),
      role: "user",
      content: userText,
      timestamp: new Date(),
    }

    setMessages((prev) => [...prev, userMessage])
    setInputValue("")
    setIsLoading(true)

    try {
      const token = getToken()
      if (!token) {
        const aiMsg: Message = {
          id: (Date.now() + 1).toString(),
          role: "assistant",
          content: "❌ لازم تعمل Login الأول عشان تستخدم الشات.",
          timestamp: new Date(),
        }
        setMessages((prev) => [...prev, aiMsg])
        return
      }

      const res = await fetch(`${API_BASE}/api/chat/send`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({
          chatId: activeChatId,
          message: userText,
        }),
      })

      const raw = await res.text()

      if (!res.ok) {
        console.error("Chat API error response:", res.status, raw)
        const aiErr: Message = {
          id: (Date.now() + 2).toString(),
          role: "assistant",
          content: friendlyAiUnavailableMessage,
          timestamp: new Date(),
        }
        setMessages((prev) => [...prev, aiErr])
        return
      }

      let data: any = {}
      try {
        data = JSON.parse(raw)
      } catch {
        data = { reply: raw }
      }

      const reply = String(data?.reply ?? "").trim()

      const aiMsg: Message = {
        id: (Date.now() + 3).toString(),
        role: "assistant",
        content: reply || friendlyAiUnavailableMessage,
        timestamp: new Date(),
      }

      setMessages((prev) => [...prev, aiMsg])
      updateInvestigationContext(userText)

      // refresh chats list (اختياري، بس يخليها دايمًا متزامنة)
      loadChats()
    } catch (err: any) {
      console.error("Chat API error:", err)
      const aiMsg: Message = {
        id: (Date.now() + 4).toString(),
        role: "assistant",
        content: friendlyAiUnavailableMessage,
        timestamp: new Date(),
      }
      setMessages((prev) => [...prev, aiMsg])
    } finally {
      setIsLoading(false)
    }
  }

  const handleQuickAction = (action: string) => {
    setInputValue(action)
    const form = document.querySelector("form") as HTMLFormElement
    setTimeout(() => form?.dispatchEvent(new Event("submit", { bubbles: true })), 100)
  }

  const handleNavigateToScanning = () => {
    const userMessages = messages.filter((message) => message.role === "user").map((message) => message.content)
    const allAssistantMessages = messages.filter((message) => message.role === "assistant").map((message) => message.content)
    const assistantTriageMessages = allAssistantMessages.filter((content) => content !== messages[0]?.content)
    const latestUserAnswers = userMessages.slice(-4)
    const assistantTriageSummary = assistantTriageMessages.at(-1) || allAssistantMessages.at(-1) || ""
    const suspiciousApps = investigationContext.suspiciousApps || investigationContext.suspectedApps || []
    const detectedFlags = {
      systemSlow: investigationContext.systemSlow ?? investigationContext.isSlow === true,
      highNetwork: investigationContext.highNetwork === true,
      suspiciousApps,
      unauthorizedAccess: investigationContext.unauthorizedAccess === true,
      malwareConcern: investigationContext.malwareConcern === true,
    }

    onNavigate("scanning", {
      investigationContext: {
        ...investigationContext,
        description: investigationContext.description || userMessages[0] || investigationContext.originalIssue,
        originalIssue: investigationContext.originalIssue || userMessages[0] || investigationContext.description,
        latestUserAnswers,
        assistantTriageSummary,
        userMessages,
        allUserMessages: userMessages,
        allAssistantMessages,
        assistantTriageMessages,
        suspectedApps: investigationContext.suspectedApps || suspiciousApps,
        suspiciousApps,
        systemSlow: detectedFlags.systemSlow,
        detectedFlags,
      },
    })
  }

  return (
    <div className="min-h-screen flex bg-background text-foreground">
      {loginSuccessToast && (
        <div className="fixed right-5 top-5 z-[100] max-w-sm rounded-xl border border-[#00D1C1]/35 bg-[#062727]/95 px-4 py-3 pr-10 text-[#E6FFFF] shadow-[0_18px_45px_rgba(0,209,193,0.18)] backdrop-blur-md">
          <div className="flex items-start gap-3">
            <div className="mt-0.5 rounded-full border border-[#00D1C1]/30 bg-[#00D1C1]/12 p-1.5 text-[#00D1C1]">
              <CheckCircle2 className="h-4 w-4" />
            </div>
            <div className="min-w-0">
              <p className="text-sm font-semibold leading-5">Login successful</p>
              <p className="text-sm leading-5 text-[#9BBFC0]">{loginSuccessToast}</p>
            </div>
          </div>
          <button
            type="button"
            aria-label="Dismiss login success notification"
            onClick={() => setLoginSuccessToast("")}
            className="absolute right-2.5 top-2.5 rounded-md p-1 text-[#9BBFC0] transition hover:bg-[#00D1C1]/10 hover:text-[#E6FFFF]"
          >
            <X className="h-4 w-4" />
          </button>
        </div>
      )}

      {/* ================= Sidebar (ChatGPT style) ================= */}
      <aside className="w-72 border-r border-border bg-[#062727]/95 backdrop-blur-md p-4 flex flex-col">
        <Button onClick={handleNewChat} className="mb-4 btn-primary font-semibold shadow-neumorphic">
          <Plus className="w-4 h-4 mr-2" />
          New Chat
        </Button>

        <div className="text-xs font-semibold uppercase tracking-wide text-[#6F8F90] mb-2">Your Chats</div>

        <div className="flex-1 overflow-y-auto space-y-2">
  {chatDisplayItems.map((c) => (
    <div key={c.id} className="flex items-center gap-1">
      <button
        onClick={() => loadHistory(c.id)}
        className={`flex-1 text-left px-3 py-2 rounded-md text-sm truncate ${
          chatId === c.id
            ? "bg-[#00D1C1]/14 text-[#E6FFFF] border border-[#00D1C1]/25"
            : "hover:bg-[#00D1C1]/8 text-[#9BBFC0]"
        }`}
      >
        {c.displayTitle}
      </button>

      <button
        onClick={async () => {
          if (!confirm("Delete this chat?")) return
          const token = getToken()
          if (!token) return

          await fetch(`${API_BASE}/api/chat/${c.id}`, {
            method: "DELETE",
            headers: { Authorization: `Bearer ${token}` },
          })

          if (chatId === c.id) {
            setChatId(null)
            setMessages([buildWelcomeMessage()])
          }

          loadChats()
        }}
        className="text-red-400 hover:text-red-600 px-2"
        title="Delete chat"
      >
        ✕
      </button>
    </div>
  ))}
</div>


        <div className="pt-3 border-t border-border/20">
          <Button
            variant="outline"
            size="sm"
            onClick={() => onNavigate("case-management")}
            className="w-full text-xs border-border/50 hover:bg-accent/10"
          >
            All Cases
          </Button>
        </div>
      </aside>

      {/* ================= Main (Your original UI) ================= */}
      <div className="flex-1 min-h-screen flex flex-col">
        <header className="border-b border-border bg-[#062727]/85 backdrop-blur-md sticky top-0 z-20">
          <div className="max-w-6xl mx-auto px-4 py-4 flex items-center justify-between">
            <div className="flex items-center gap-3">
              <div className="w-10 h-10 rounded-lg bg-transparent flex items-center justify-center">
                <Image
                  src="/forensicnexus-logo-transparent.png"
                  alt="ForensicNexus logo"
                  width={40}
                  height={40}
                  className="rounded-md"
                />
              </div>
              <div>
                <h1 className="text-lg font-bold text-foreground">ForensicNexus AI Investigator</h1>
                <p className="text-sm font-medium text-[#9BBFC0]">Smart Digital Evidence Assistant</p>
              </div>
            </div>
            <div className="flex items-center gap-2">
              <span className="text-sm text-[#9BBFC0]">{userData?.email}</span>
              <Button
                variant="ghost"
                size="sm"
                onClick={() => onNavigate("case-management")}
                className="text-muted-foreground hover:text-foreground"
              >
                All Cases
              </Button>
            </div>
          </div>

          {(investigationContext.description ||
            investigationContext.suspectedApps?.length ||
            investigationContext.startDate) && (
            <div className="border-t border-border bg-[#031A1A]/45 px-4 py-3">
              <div className="max-w-6xl mx-auto flex flex-wrap gap-3 text-xs">
                {investigationContext.description && (
                  <div className="flex items-center gap-2 cyber-badge">
                    <span className="text-[#9BBFC0]">Issue:</span>
                    <span className="text-accent font-medium truncate max-w-xs">{investigationContext.description}</span>
                  </div>
                )}
                {investigationContext.isSlow && (
                  <div className="flex items-center gap-2 cyber-badge risk-high">
                    <span className="w-2 h-2 bg-[#FB923C] rounded-full" />
                    <span>System slow</span>
                  </div>
                )}
                {investigationContext.highNetwork && (
                  <div className="flex items-center gap-2 cyber-badge risk-critical">
                    <span className="w-2 h-2 bg-[#EF4444] rounded-full" />
                    <span>High network</span>
                  </div>
                )}
                {investigationContext.suspectedApps?.length ? (
                  <div className="flex items-center gap-2 cyber-badge">
                    <span className="text-[#9BBFC0]">Apps:</span>
                    <span className="text-primary font-medium">{investigationContext.suspectedApps.join(", ")}</span>
                  </div>
                ) : null}
              </div>
            </div>
          )}
        </header>

        <div className="flex-1 flex flex-col max-w-4xl mx-auto w-full">
          <div className="flex-1 overflow-y-auto p-6 space-y-4">
            {messages.map((message) => (
              <div key={message.id}>
                <div className={`flex ${message.role === "user" ? "justify-end" : "justify-start"}`}>
                  <div
                    className={`max-w-md lg:max-w-lg px-4 py-3 rounded-lg ${
                      message.role === "user"
                        ? "bg-[#00D1C1] text-[#031A1A] rounded-br-none shadow-[0_10px_24px_rgba(0,0,0,0.18)]"
                        : "bg-[#062727] border border-border text-[#E6FFFF] rounded-bl-none shadow-[0_10px_24px_rgba(0,0,0,0.18)]"
                    }`}
                  >
                    <p className="text-sm whitespace-pre-wrap">{message.content}</p>
                    <span
                      className={`text-xs mt-1 block ${
                        message.role === "user" ? "text-slate-100/70" : "text-muted-foreground"
                      }`}
                    >
                      {message.timestamp.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}
                    </span>
                  </div>
                </div>

                {message.suggestions && message.role === "assistant" && (
                  <div className="flex justify-start mt-2">
                    <div className="flex flex-wrap gap-2">
                      {message.suggestions.map((suggestion, idx) => (
                        <Button
                          key={idx}
                          size="sm"
                          variant="outline"
                          onClick={() => handleQuickAction(suggestion)}
                          className="text-xs border-[#00D1C1]/40 text-[#00D1C1] hover:bg-[#00D1C1]/10"
                        >
                          {suggestion}
                        </Button>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            ))}

            {isLoading && (
              <div className="flex justify-start">
                <div className="bg-[#062727] border border-border px-4 py-3 rounded-lg rounded-bl-none">
                  <div className="flex gap-2">
                    <div className="w-2 h-2 bg-[#00D1C1] rounded-full animate-pulse" />
                    <div className="w-2 h-2 bg-[#00D1C1] rounded-full animate-pulse delay-100" />
                    <div className="w-2 h-2 bg-[#00D1C1] rounded-full animate-pulse delay-200" />
                  </div>
                </div>
              </div>
            )}

            <div ref={messagesEndRef} />
          </div>

          <div className="px-6 py-4 border-t border-border bg-[#062727]/70 space-y-3">
            <p className="text-xs font-semibold uppercase tracking-wide text-[#6F8F90]">Quick Actions</p>
            <div className="grid grid-cols-2 md:grid-cols-4 gap-2">
              {canRunScan && (
                <Button
                  onClick={handleNavigateToScanning}
                  className="btn-primary font-semibold shadow-neumorphic col-span-2 md:col-span-1"
                >
                  Run Scan
                </Button>
              )}
              <Button
                variant="outline"
                size="sm"
                onClick={() => onNavigate("forensic-dashboard")}
                className="text-xs border-border hover:bg-[#00D1C1]/10"
              >
                Dashboard
              </Button>
              <Button
                variant="outline"
                size="sm"
                onClick={() => onNavigate("case-management")}
                className="text-xs border-border hover:bg-[#00D1C1]/10"
              >
                Cases
              </Button>
            </div>
            <p className={`cyber-badge ${canRunScan ? "text-[#00D1C1]" : "text-[#9BBFC0]"}`}>
              {canRunScan
                ? "Ready for read-only forensic scan."
                : "Answer a few triage questions before running a scan."}
            </p>
          </div>

          <form onSubmit={handleSendMessage} className="border-t border-border bg-[#062727]/85 backdrop-blur-md p-4">
            <div className="flex gap-2">
              <Button
                type="button"
                size="sm"
                variant="outline"
                onClick={handleStartVoiceInput}
                className={`px-3 border-border/50 ${isListening ? "bg-red-500/20 border-red-500/50 text-red-400" : ""}`}
                title="Click to enable voice input (simulated)"
              >
                {isListening ? <MicOff className="w-4 h-4" /> : <Mic className="w-4 h-4" />}
              </Button>

              <Input
                placeholder={chatId ? "Describe your investigation or click mic to speak..." : "Click New Chat to start..."}
                value={inputValue}
                onChange={(e) => setInputValue(e.target.value)}
                className="flex-1 bg-[#031A1A] border border-border focus:border-[#00D1C1] text-sm"
                disabled={isLoading}
              />

              <Button
                type="submit"
                disabled={isLoading || !inputValue.trim()}
                className="btn-primary font-semibold shadow-neumorphic"
              >
                Send
              </Button>
            </div>

            <p className="text-xs text-[#6F8F90] mt-2">
              {isListening ? "Listening..." : "Voice input simulated for demo - ready for real STT integration"}
            </p>
          </form>
        </div>
      </div>
    </div>
  )
}
