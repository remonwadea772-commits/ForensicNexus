"use client";

import type React from "react";
import { useState, useRef, useEffect, useMemo } from "react";
import Image from "next/image";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { CheckCircle2, LogOut, Mic, MicOff, Plus, X } from "lucide-react";
import type { UserData } from "@/app/page";

interface Message {
  id: string;
  role: "user" | "assistant";
  content: string;
  timestamp: Date;
  suggestions?: string[];
}

interface ChatSummary {
  id: string;
  title?: string;
  createdAt?: string;
  updatedAt?: string;
}

interface InvestigationContext {
  description?: string;
  originalIssue?: string;
  latestUserAnswers?: string[];
  assistantTriageSummary?: string;
  suspectedApps?: string[];
  startDate?: string;
  networkConcerns?: string[];
  isSlow?: boolean;
  highNetwork?: boolean;
  systemSlow?: boolean;
  suspiciousApps?: string[];
  unauthorizedAccess?: boolean;
  malwareConcern?: boolean;
  evidence: string[];
  contextScore: number;
  userMessages?: string[];
  allUserMessages?: string[];
  allAssistantMessages?: string[];
  assistantTriageMessages?: string[];
  detectedFlags?: {
    systemSlow: boolean;
    highNetwork: boolean;
    suspiciousApps: string[];
    unauthorizedAccess: boolean;
    malwareConcern: boolean;
  };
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
    {
      name: "BitTorrent App",
      path: "C:\\ProgramData\\BitTorrent\\app.exe",
      autoStart: true,
    },
    {
      name: "CCleaner",
      path: "C:\\Program Files\\CCleaner\\CCleaner.exe",
      autoStart: true,
    },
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
    {
      name: "ransomware.exe",
      reason: "unsigned",
      path: "C:\\Windows\\Temp\\ransomware.exe",
      riskLevel: "critical",
    },
    {
      name: "config_remote.dll",
      reason: "rare_ip_contact",
      path: "C:\\Users\\AppData\\Local\\config_remote.dll",
      riskLevel: "high",
    },
    {
      name: "installer.msi",
      reason: "removable_media",
      path: "D:\\installer.msi",
      riskLevel: "high",
    },
  ],
  eventLogs: [
    {
      time: "14:32:18",
      event: "Suspicious Process Detected",
      details: "svchost_malware.exe running with elevated privileges",
    },
    {
      time: "14:28:45",
      event: "Unauthorized Network Connection",
      details: "Connection attempt to 192.168.1.103:8080",
    },
    {
      time: "14:15:22",
      event: "Registry Anomaly",
      details: "HKEY_LOCAL_MACHINE\\Software\\Run modified",
    },
  ],
};

export default function AIInvestigatorPage({
  userData,
  onNavigate,
}: {
  userData: UserData | null;
  onNavigate: (page: string, data?: any) => void;
}) {
  const API_BASE =
    process.env.NEXT_PUBLIC_API_BASE_URL || "http://localhost:5008";
  const SCAN_READY_PHRASES = [
    "a read-only forensic scan is recommended. you can click run scan now.",
    "read-only forensic scan is recommended",
    "you can click run scan now",
    "click run scan now",
    "run scan now",
    "recommendation (run scan)",
  ];

  // ===== ChatGPT-style chat state =====
  const [chats, setChats] = useState<ChatSummary[]>([]);
  const [chatId, setChatId] = useState<string | null>(null);

  const buildWelcomeMessage = (): Message => ({
    id: "welcome",
    role: "assistant",
    content: `Hi ${userData?.email || "Investigator"}! I'm your AI forensic assistant. Tell me the issue you're experiencing so I can help guide your investigation.`,
    timestamp: new Date(),
    suggestions: [
      "System running slow",
      "Suspicious network activity",
      "Unauthorized data access",
      "Malware infection",
    ],
  });

  const [messages, setMessages] = useState<Message[]>([buildWelcomeMessage()]);
  const [inputValue, setInputValue] = useState("");
  const [isLoading, setIsLoading] = useState(false);
  const [isListening, setIsListening] = useState(false);
  const [loginSuccessToast, setLoginSuccessToast] = useState("");

  const [investigationContext, setInvestigationContext] =
    useState<InvestigationContext>({
      evidence: [],
      contextScore: 0,
    });
  const [canRunScan, setCanRunScan] = useState(false);

  const messagesEndRef = useRef<HTMLDivElement>(null);
  const mediaRecorderRef = useRef<MediaRecorder | null>(null);
  const loginToastTimerRef = useRef<number | null>(null);

  const getToken = () => {
    if (typeof window === "undefined") return null;
    return (
      localStorage.getItem("token") ||
      localStorage.getItem("accessToken") ||
      localStorage.getItem("jwt")
    );
  };

  const friendlyAiUnavailableMessage =
    "The local AI model is currently unavailable. Please make sure the AI service is running, or continue using guided triage mode.";

  const chatDisplayItems = useMemo(() => {
    const seenTitles = new Map<string, number>();

    return chats.slice(0, 20).map((chat) => {
      const baseTitle = (chat.title || "New Chat").trim() || "New Chat";
      const normalizedTitle = baseTitle.toLowerCase();
      const count = seenTitles.get(normalizedTitle) || 0;
      seenTitles.set(normalizedTitle, count + 1);
      const dateSource = chat.updatedAt || chat.createdAt;
      const date = dateSource ? new Date(dateSource) : null;
      const suffix =
        count > 0 && date && !Number.isNaN(date.getTime())
          ? ` - ${date.toLocaleDateString([], { month: "short", day: "numeric" })} ${date.toLocaleTimeString(
            [],
            {
              hour: "2-digit",
              minute: "2-digit",
            },
          )}`
          : count > 0
            ? ` - ${count + 1}`
            : "";

      return {
        ...chat,
        displayTitle: `${baseTitle}${suffix}`,
      };
    });
  }, [chats]);

  const scrollToBottom = () => {
    messagesEndRef.current?.scrollIntoView({ behavior: "smooth" });
  };

  useEffect(() => {
    scrollToBottom();
  }, [messages]);

  useEffect(() => {
    if (typeof window === "undefined") return;

    const message = sessionStorage.getItem("forensicnexus_login_success");
    if (!message) return;

    sessionStorage.removeItem("forensicnexus_login_success");
    setLoginSuccessToast(message);
  }, []);

  useEffect(() => {
    if (!loginSuccessToast || typeof window === "undefined") return;

    if (loginToastTimerRef.current) {
      window.clearTimeout(loginToastTimerRef.current);
    }

    loginToastTimerRef.current = window.setTimeout(() => {
      setLoginSuccessToast("");
      loginToastTimerRef.current = null;
    }, 3000);

    return () => {
      if (loginToastTimerRef.current) {
        window.clearTimeout(loginToastTimerRef.current);
        loginToastTimerRef.current = null;
      }
    };
  }, [loginSuccessToast]);

  // ===== Load chats list (sidebar) =====
  const loadChats = async () => {
    try {
      const token = getToken();
      if (!token) return;
      const res = await fetch(`${API_BASE}/api/chat/chats`, {
        method: "GET",
        headers: { Authorization: `Bearer ${token}` },
      });
      if (!res.ok) return;
      const data = await res.json();
      if (!Array.isArray(data)) return;
      setChats(data);
    } catch (e) {
      console.error(e);
    }
  };

  useEffect(() => {
    loadChats();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [API_BASE]);

  // ===== New Chat =====
  const handleNewChat = async () => {
    try {
      const token = getToken();
      if (!token) {
        setMessages((prev) => [
          ...prev,
          {
            id: (Date.now() + 1000).toString(),
            role: "assistant",
            content: "❌ لازم تعمل Login الأول عشان تستخدم الشات.",
            timestamp: new Date(),
          },
        ]);
        return null;
      }

      const res = await fetch(`${API_BASE}/api/chat/new`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` },
      });

      const raw = await res.text();
      if (!res.ok) {
        setMessages((prev) => [
          ...prev,
          {
            id: (Date.now() + 1001).toString(),
            role: "assistant",
            content: `⚠️ New Chat Error: ${res.status}\n${raw}`,
            timestamp: new Date(),
          },
        ]);
        return null;
      }

      let data: any = {};
      try {
        data = JSON.parse(raw);
      } catch {
        data = {};
      }

      const newId = String(data?.id || "");
      if (!newId) return null;

      // reset chat UI & context for new thread
      setChatId(newId);
      setMessages([buildWelcomeMessage()]);
      setInvestigationContext({ evidence: [], contextScore: 0 });
      setCanRunScan(false);

      await loadChats();
      return newId;
    } catch (e) {
      console.error(e);
      return null;
    }
  };

  // ===== Load history for selected chat =====
  const loadHistory = async (selectedChatId: string) => {
    try {
      const token = getToken();
      if (!token) return;

      const res = await fetch(
        `${API_BASE}/api/chat/history/${selectedChatId}`,
        {
          method: "GET",
          headers: { Authorization: `Bearer ${token}` },
        },
      );

      if (!res.ok) return;
      const data = await res.json();
      if (!Array.isArray(data)) return;

      const mapped: Message[] = data.map((m: any) => ({
        id: String(m.id ?? Date.now()),
        role: m.role === "user" ? "user" : "assistant",
        content: String(m.content ?? ""),
        timestamp: new Date(m.createdAt ?? m.timestamp ?? Date.now()),
      }));

      setChatId(selectedChatId);

      // keep welcome as first message (مثل كودك القديم)
      setMessages(() => {
        const first = [buildWelcomeMessage()];
        return [...first, ...mapped];
      });

      // reset investigation context on switching threads (عشان ما يختلطش)
      setInvestigationContext({ evidence: [], contextScore: 0 });
      setCanRunScan(false);
    } catch (e) {
      console.error(e);
    }
  };

  // ===== Scan readiness is controlled by assistant triage =====
  useEffect(() => {
    const latestAssistantMessage = [...messages]
      .reverse()
      .find((message) => message.role === "assistant");
    const latestAssistantText =
      latestAssistantMessage?.content.toLowerCase() || "";

    setCanRunScan(
      SCAN_READY_PHRASES.some((phrase) => latestAssistantText.includes(phrase)),
    );
  }, [messages]);

  const handleStartVoiceInput = async () => {
    if (isListening) {
      if (mediaRecorderRef.current) {
        mediaRecorderRef.current.stop();
        setIsListening(false);
      }
      return;
    }

    try {
      setIsListening(true);
      const simulatedTranscription = [
        "System has been running really slow lately",
        "I think there's suspicious network activity happening at night",
        "I noticed a lot of data being transferred",
        "Some unknown processes are using high CPU",
      ];

      const randomTranscription =
        simulatedTranscription[
        Math.floor(Math.random() * simulatedTranscription.length)
        ];

      setTimeout(() => {
        setInputValue(randomTranscription);
        setIsListening(false);
      }, 1500);
    } catch (error) {
      console.error("Voice input error:", error);
      setIsListening(false);
    }
  };

  const updateInvestigationContext = (input: string) => {
    const lowerInput = input.toLowerCase();
    const newContext = { ...investigationContext };

    if (!newContext.description && lowerInput.length > 10) {
      newContext.description = input.substring(0, 100);
      newContext.originalIssue = input;
    }

    if (lowerInput.includes("slow") || lowerInput.includes("performance")) {
      newContext.isSlow = true;
      newContext.systemSlow = true;
    }

    if (
      lowerInput.includes("network") ||
      lowerInput.includes("traffic") ||
      lowerInput.includes("bandwidth")
    ) {
      newContext.highNetwork = true;
      if (!newContext.networkConcerns) newContext.networkConcerns = [];
      newContext.networkConcerns.push("High traffic detected");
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
      };
      if (!newContext.suspectedApps) newContext.suspectedApps = [];
      Object.entries(apps).forEach(([keyword, app]) => {
        if (
          lowerInput.includes(keyword) &&
          !newContext.suspectedApps!.includes(app)
        ) {
          newContext.suspectedApps!.push(app);
        }
      });
      newContext.suspiciousApps = newContext.suspectedApps;
    }

    if (
      lowerInput.includes("unauthorized") ||
      lowerInput.includes("access") ||
      lowerInput.includes("data theft")
    ) {
      newContext.unauthorizedAccess = true;
    }

    if (
      lowerInput.includes("malware") ||
      lowerInput.includes("virus") ||
      lowerInput.includes("ransomware")
    ) {
      newContext.malwareConcern = true;
    }

    if (
      lowerInput.includes("week") ||
      lowerInput.includes("monday") ||
      lowerInput.includes("today")
    ) {
      newContext.startDate = new Date().toISOString().split("T")[0];
      if (!newContext.evidence) newContext.evidence = [];
      newContext.evidence.push("Timeline established");
    }

    if (!newContext.evidence) newContext.evidence = [];
    if (
      lowerInput.includes("scan") &&
      !newContext.evidence.includes("Scan planned")
    ) {
      newContext.evidence.push("Scan planned");
    }

    setInvestigationContext(newContext);
  };

  // ===== Send message (UPDATED to chatId) =====
  const handleSendMessage = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!inputValue.trim()) return;

    // لازم يبقى فيه ChatId — لو مفيش: اعمل New Chat تلقائيًا
    let activeChatId = chatId;
    if (!activeChatId) {
      activeChatId = await handleNewChat();
      // بعد إنشاء الشات، لو لسه chatId null، وقف
      if (!activeChatId) return;
    }

    const userText = inputValue.trim();

    const userMessage: Message = {
      id: Date.now().toString(),
      role: "user",
      content: userText,
      timestamp: new Date(),
    };

    setMessages((prev) => [...prev, userMessage]);
    setInputValue("");
    setIsLoading(true);

    try {
      const token = getToken();
      if (!token) {
        const aiMsg: Message = {
          id: (Date.now() + 1).toString(),
          role: "assistant",
          content: "❌ لازم تعمل Login الأول عشان تستخدم الشات.",
          timestamp: new Date(),
        };
        setMessages((prev) => [...prev, aiMsg]);
        return;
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
      });

      const raw = await res.text();

      if (!res.ok) {
        console.error("Chat API error response:", res.status, raw);
        const aiErr: Message = {
          id: (Date.now() + 2).toString(),
          role: "assistant",
          content: friendlyAiUnavailableMessage,
          timestamp: new Date(),
        };
        setMessages((prev) => [...prev, aiErr]);
        return;
      }

      let data: any = {};
      try {
        data = JSON.parse(raw);
      } catch {
        data = { reply: raw };
      }

      const reply = String(data?.reply ?? "").trim();

      const aiMsg: Message = {
        id: (Date.now() + 3).toString(),
        role: "assistant",
        content: reply || friendlyAiUnavailableMessage,
        timestamp: new Date(),
      };

      setMessages((prev) => [...prev, aiMsg]);
      updateInvestigationContext(userText);

      // refresh chats list (اختياري، بس يخليها دايمًا متزامنة)
      loadChats();
    } catch (err: any) {
      console.error("Chat API error:", err);
      const aiMsg: Message = {
        id: (Date.now() + 4).toString(),
        role: "assistant",
        content: friendlyAiUnavailableMessage,
        timestamp: new Date(),
      };
      setMessages((prev) => [...prev, aiMsg]);
    } finally {
      setIsLoading(false);
    }
  };

  const handleQuickAction = (action: string) => {
    setInputValue(action);
    const form = document.querySelector("form") as HTMLFormElement;
    setTimeout(
      () => form?.dispatchEvent(new Event("submit", { bubbles: true })),
      100,
    );
  };

  const handleNavigateToScanning = () => {
    const userMessages = messages
      .filter((message) => message.role === "user")
      .map((message) => message.content);
    const allAssistantMessages = messages
      .filter((message) => message.role === "assistant")
      .map((message) => message.content);
    const assistantTriageMessages = allAssistantMessages.filter(
      (content) => content !== messages[0]?.content,
    );
    const latestUserAnswers = userMessages.slice(-4);
    const assistantTriageSummary =
      assistantTriageMessages.at(-1) || allAssistantMessages.at(-1) || "";
    const suspiciousApps =
      investigationContext.suspiciousApps ||
      investigationContext.suspectedApps ||
      [];
    const detectedFlags = {
      systemSlow:
        investigationContext.systemSlow ?? investigationContext.isSlow === true,
      highNetwork: investigationContext.highNetwork === true,
      suspiciousApps,
      unauthorizedAccess: investigationContext.unauthorizedAccess === true,
      malwareConcern: investigationContext.malwareConcern === true,
    };

    onNavigate("scanning", {
      investigationContext: {
        ...investigationContext,
        description:
          investigationContext.description ||
          userMessages[0] ||
          investigationContext.originalIssue,
        originalIssue:
          investigationContext.originalIssue ||
          userMessages[0] ||
          investigationContext.description,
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
    });
  };

  const handleLogout = () => {
    if (typeof window !== "undefined") {
      localStorage.removeItem("token");
      localStorage.removeItem("accessToken");
      localStorage.removeItem("jwt");
      localStorage.removeItem("userEmail");
      sessionStorage.removeItem("forensicnexus_login_success");
    }

    onNavigate("login");
  };

  return (
    <div className="relative flex min-h-screen overflow-hidden bg-[#0b1118] text-white">
      <style jsx global>{`
        @keyframes forensicRise {
          from {
            opacity: 0;
            transform: translateY(14px) scale(0.98);
          }
          to {
            opacity: 1;
            transform: translateY(0) scale(1);
          }
        }
        @keyframes softGlow {
          0%,
          100% {
            box-shadow: 0 0 0 rgba(45, 212, 191, 0);
          }
          50% {
            box-shadow: 0 0 34px rgba(45, 212, 191, 0.12);
          }
        }
        @keyframes gridShift {
          from {
            background-position: 0 0;
          }
          to {
            background-position: 80px 80px;
          }
        }
        @keyframes radarSweep {
          from {
            transform: rotate(0deg);
          }
          to {
            transform: rotate(360deg);
          }
        }
        @keyframes floatOrb {
          0%,
          100% {
            transform: translateY(0);
            opacity: 0.65;
          }
          50% {
            transform: translateY(-10px);
            opacity: 1;
          }
        }
        @keyframes typingPulse {
          0%,
          100% {
            transform: translateY(0);
            opacity: 0.45;
          }
          50% {
            transform: translateY(-4px);
            opacity: 1;
          }
        }
        .ai-forensic-panel {
          animation:
            forensicRise 0.45s ease-out both,
            softGlow 5s ease-in-out infinite;
        }
        .ai-grid-bg {
          background-image:
            linear-gradient(rgba(45, 212, 191, 0.07) 1px, transparent 1px),
            linear-gradient(
              90deg,
              rgba(45, 212, 191, 0.07) 1px,
              transparent 1px
            );
          background-size: 80px 80px;
          animation: gridShift 22s linear infinite;
        }
        .ai-radar-sweep::after {
          content: "";
          position: absolute;
          inset: 8px;
          border-radius: 9999px;
          background: conic-gradient(
            from 0deg,
            rgba(45, 212, 191, 0),
            rgba(45, 212, 191, 0.35),
            rgba(45, 212, 191, 0) 36%
          );
          animation: radarSweep 3.8s linear infinite;
        }
        .ai-chat-scroll::-webkit-scrollbar {
          width: 8px;
        }
        .ai-chat-scroll::-webkit-scrollbar-track {
          background: rgba(15, 23, 42, 0.5);
          border-radius: 999px;
        }
        .ai-chat-scroll::-webkit-scrollbar-thumb {
          background: rgba(45, 212, 191, 0.35);
          border-radius: 999px;
        }
      `}</style>

      <div className="pointer-events-none absolute inset-0 bg-[radial-gradient(circle_at_25%_15%,rgba(45,212,191,0.16),transparent_34%),radial-gradient(circle_at_80%_80%,rgba(14,165,233,0.13),transparent_36%),linear-gradient(135deg,#0b1118_0%,#020617_55%,#0f2928_100%)]" />
      <div className="ai-grid-bg pointer-events-none absolute inset-0 opacity-60" />
      <div className="pointer-events-none absolute left-16 top-20 h-72 w-72 rounded-full bg-teal-300/10 blur-3xl" />
      <div className="pointer-events-none absolute bottom-16 right-20 h-96 w-96 rounded-full bg-cyan-400/10 blur-3xl" />

      {loginSuccessToast && (
        <div className="fixed right-5 top-5 z-[100] max-w-sm rounded-2xl border border-teal-300/30 bg-slate-950/90 px-4 py-3 pr-10 text-white shadow-2xl shadow-teal-500/10 backdrop-blur-xl">
          <div className="flex items-start gap-3">
            <div className="mt-0.5 rounded-full border border-teal-300/30 bg-teal-300/10 p-1.5 text-teal-100">
              <CheckCircle2 className="h-4 w-4" />
            </div>
            <div className="min-w-0">
              <p className="text-sm font-semibold leading-5">
                Login successful
              </p>
              <p className="text-sm leading-5 text-cyan-100/70">
                {loginSuccessToast}
              </p>
            </div>
          </div>
          <button
            type="button"
            aria-label="Dismiss login success notification"
            onClick={() => setLoginSuccessToast("")}
            className="absolute right-2.5 top-2.5 rounded-md p-1 text-cyan-100/70 transition hover:bg-teal-300/15 hover:text-white"
          >
            <X className="h-4 w-4" />
          </button>
        </div>
      )}

      <aside className="relative z-10 flex w-72 flex-col border-r border-teal-300/15 bg-slate-950/70 p-4 shadow-2xl shadow-black/30 backdrop-blur-xl">
        <Button
          onClick={handleNewChat}
          className="mb-4 rounded-2xl border border-teal-300/25 bg-teal-300/15 text-teal-100 shadow-lg shadow-teal-500/10 transition hover:-translate-y-0.5 hover:bg-teal-300/25"
        >
          <Plus className="mr-2 h-4 w-4" />
          New Chat
        </Button>

        <div className="mb-3 rounded-2xl border border-teal-300/15 bg-teal-300/5 p-3">
          <p className="text-xs font-black uppercase tracking-[0.25em] text-teal-100/70">
            AI Memory
          </p>
          <p className="mt-2 text-2xl font-black text-white">
            {chatDisplayItems.length}
          </p>
          <p className="text-xs text-cyan-100/55">
            Saved investigation threads
          </p>
        </div>

        <div className="mb-2 text-xs font-semibold uppercase tracking-wide text-cyan-100/50">
          Your Chats
        </div>

        <div className="ai-chat-scroll flex-1 space-y-2 overflow-y-auto pr-1">
          {chatDisplayItems.map((c) => (
            <div key={c.id} className="flex items-center gap-1">
              <button
                onClick={() => loadHistory(c.id)}
                className={`flex-1 truncate rounded-2xl px-3 py-2 text-left text-sm transition duration-300 ${chatId === c.id
                  ? "border border-teal-300/30 bg-teal-300/15 text-teal-100 shadow-lg shadow-teal-500/10"
                  : "text-cyan-100/70 hover:bg-teal-300/10 hover:text-teal-100"
                  }`}
              >
                {c.displayTitle}
              </button>

              <button
                onClick={async () => {
                  if (!confirm("Delete this chat?")) return;
                  const token = getToken();
                  if (!token) return;

                  await fetch(`${API_BASE}/api/chat/${c.id}`, {
                    method: "DELETE",
                    headers: { Authorization: `Bearer ${token}` },
                  });

                  if (chatId === c.id) {
                    setChatId(null);
                    setMessages([buildWelcomeMessage()]);
                  }

                  loadChats();
                }}
                className="rounded-xl px-2 text-red-400 transition hover:bg-red-500/10 hover:text-red-300"
                title="Delete chat"
              >
                ✕
              </button>
            </div>
          ))}
        </div>

        <div className="mt-3 border-t border-teal-300/15 pt-3">
          <Button
            variant="outline"
            size="sm"
            onClick={() => onNavigate("case-management")}
            className="w-full rounded-2xl border-teal-300/20 bg-teal-300/10 text-xs text-teal-100 hover:bg-teal-300/20"
          >
            All Cases
          </Button>
        </div>
      </aside>

      <div className="relative z-10 flex min-h-screen flex-1 flex-col">
        <header className="sticky top-0 z-20 border-b border-teal-300/15 bg-[#0b1118]/85 backdrop-blur-xl">
          <div className="mx-auto flex max-w-6xl items-center justify-between px-4 py-4">
            <div className="flex items-center gap-3">
              <div className="relative flex h-12 w-12 items-center justify-center rounded-2xl border border-teal-300/20 bg-teal-300/10 shadow-lg shadow-teal-500/10">
                <Image
                  src="/forensicnexus-logo-transparent.png"
                  alt="ForensicNexus logo"
                  width={42}
                  height={42}
                  className="rounded-md"
                />
              </div>
              <div>
                <h1 className="text-lg font-black text-white">
                  ForensicNexus AI Investigator
                </h1>
                <p className="text-sm font-medium text-cyan-100/70">
                  Smart Digital Evidence Assistant
                </p>
              </div>
            </div>
            <div className="flex items-center gap-2">
              <span className="hidden text-sm text-cyan-100/70 md:inline">
                {userData?.email}
              </span>
              <Button
                variant="ghost"
                size="sm"
                onClick={() => onNavigate("case-management")}
                className="rounded-2xl text-cyan-100/70 hover:bg-teal-300/10 hover:text-white"
              >
                All Cases
              </Button>
              <Button
                variant="outline"
                size="sm"
                onClick={handleLogout}
                className="rounded-2xl border-red-400/25 bg-red-500/10 text-red-100 hover:bg-red-500/20 hover:text-white"
              >
                <LogOut className="mr-2 h-4 w-4" />
                Logout
              </Button>
            </div>
          </div>

          {(investigationContext.description ||
            investigationContext.suspectedApps?.length ||
            investigationContext.startDate) && (
              <div className="border-t border-teal-300/15 bg-slate-950/55 px-4 py-3">
                <div className="mx-auto flex max-w-6xl flex-wrap gap-3 text-xs">
                  {investigationContext.description && (
                    <div className="flex items-center gap-2 rounded-full border border-teal-300/20 bg-teal-300/10 px-3 py-1 text-teal-100">
                      <span className="text-cyan-100/70">Issue:</span>
                      <span className="max-w-xs truncate font-medium text-teal-100">
                        {investigationContext.description}
                      </span>
                    </div>
                  )}
                  {investigationContext.isSlow && (
                    <div className="flex items-center gap-2 rounded-full border border-orange-300/25 bg-orange-300/10 px-3 py-1 text-orange-100">
                      <span className="h-2 w-2 rounded-full bg-orange-400" />
                      <span>System slow</span>
                    </div>
                  )}
                  {investigationContext.highNetwork && (
                    <div className="flex items-center gap-2 rounded-full border border-red-300/25 bg-red-300/10 px-3 py-1 text-red-100">
                      <span className="h-2 w-2 rounded-full bg-red-400" />
                      <span>High network</span>
                    </div>
                  )}
                  {investigationContext.suspectedApps?.length ? (
                    <div className="flex items-center gap-2 rounded-full border border-teal-300/20 bg-teal-300/10 px-3 py-1 text-teal-100">
                      <span className="text-cyan-100/70">Apps:</span>
                      <span className="font-medium text-teal-100">
                        {investigationContext.suspectedApps.join(", ")}
                      </span>
                    </div>
                  ) : null}
                </div>
              </div>
            )}
        </header>

        <div className="mx-auto flex w-full max-w-5xl flex-1 flex-col">
          <section className="mx-4 mt-6 overflow-hidden rounded-[2rem] border border-teal-300/20 bg-slate-950/55 p-5 shadow-2xl shadow-black/30 backdrop-blur-xl ai-forensic-panel">
            <div className="grid gap-5 md:grid-cols-[auto_1fr_auto] md:items-center">
              <div className="ai-radar-sweep relative flex h-24 w-24 items-center justify-center overflow-hidden rounded-full border border-teal-300/25 bg-teal-300/10 shadow-[0_0_35px_rgba(45,212,191,0.12)]">
                <div className="relative z-10 flex h-14 w-14 items-center justify-center rounded-full border border-teal-300/35 bg-[#0b1118] text-2xl font-black text-teal-100">
                  AI
                </div>
              </div>
              <div>
                <p className="text-xs font-bold uppercase tracking-[0.32em] text-teal-100/70">
                  Live Triage Assistant
                </p>
                <h2 className="mt-2 text-3xl font-black text-white">
                  Talk to the AI before running the scan
                </h2>
                <p className="mt-2 max-w-2xl text-sm leading-6 text-cyan-100/70">
                  The assistant collects symptoms, builds investigation context,
                  then enables a read-only forensic scan when enough details are
                  available.
                </p>
              </div>
              <div className="grid grid-cols-2 gap-2 text-center md:w-52">
                <div className="rounded-2xl border border-teal-300/15 bg-teal-300/10 p-3">
                  <p className="text-2xl font-black text-white">
                    {messages.filter((m) => m.role === "user").length}
                  </p>
                  <p className="text-[10px] uppercase tracking-[0.18em] text-cyan-100/55">
                    answers
                  </p>
                </div>
                <div className="rounded-2xl border border-teal-300/15 bg-teal-300/10 p-3">
                  <p className="text-2xl font-black text-white">
                    {canRunScan ? "Yes" : "No"}
                  </p>
                  <p className="text-[10px] uppercase tracking-[0.18em] text-cyan-100/55">
                    scan ready
                  </p>
                </div>
              </div>
            </div>
          </section>

          <div className="ai-chat-scroll flex-1 space-y-5 overflow-y-auto p-6">
            {messages.map((message) => (
              <div key={message.id}>
                <div
                  className={`flex ${message.role === "user" ? "justify-end" : "justify-start"}`}
                >
                  <div
                    className={`flex max-w-[82%] gap-3 ${message.role === "user" ? "flex-row-reverse" : ""}`}
                  >
                    <div
                      className={`mt-1 flex h-9 w-9 shrink-0 items-center justify-center rounded-2xl border text-xs font-black ${message.role === "user"
                        ? "border-teal-300/30 bg-teal-300 text-[#0b1118]"
                        : "border-teal-300/25 bg-teal-300/10 text-teal-100"
                        }`}
                    >
                      {message.role === "user" ? "YOU" : "AI"}
                    </div>
                    <div
                      className={`rounded-3xl px-5 py-4 shadow-xl ${message.role === "user"
                        ? "rounded-br-md border border-teal-300/30 bg-teal-300 text-[#0b1118] shadow-teal-500/10"
                        : "rounded-bl-md border border-teal-300/15 bg-slate-950/65 text-white shadow-black/20"
                        }`}
                    >
                      <p className="whitespace-pre-wrap text-sm leading-6">
                        {message.content}
                      </p>
                      <span
                        className={`mt-2 block text-xs ${message.role === "user" ? "text-slate-900/65" : "text-cyan-100/50"}`}
                      >
                        {message.timestamp.toLocaleTimeString([], {
                          hour: "2-digit",
                          minute: "2-digit",
                        })}
                      </span>
                    </div>
                  </div>
                </div>

                {message.suggestions && message.role === "assistant" && (
                  <div className="mt-3 flex justify-start pl-12">
                    <div className="flex flex-wrap gap-2">
                      {message.suggestions.map((suggestion, idx) => (
                        <Button
                          key={idx}
                          size="sm"
                          variant="outline"
                          onClick={() => handleQuickAction(suggestion)}
                          className="rounded-2xl border-teal-300/25 bg-teal-300/10 text-xs text-teal-100 hover:-translate-y-0.5 hover:bg-teal-300/20"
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
                <div className="rounded-3xl rounded-bl-md border border-teal-300/15 bg-slate-950/65 px-5 py-4 shadow-xl">
                  <div className="flex items-center gap-2">
                    <span className="text-xs font-bold uppercase tracking-[0.18em] text-cyan-100/55">
                      AI thinking
                    </span>
                    <div
                      className="h-2 w-2 rounded-full bg-teal-300"
                      style={{
                        animation: "typingPulse .9s ease-in-out infinite",
                      }}
                    />
                    <div
                      className="h-2 w-2 rounded-full bg-teal-300"
                      style={{
                        animation: "typingPulse .9s ease-in-out .12s infinite",
                      }}
                    />
                    <div
                      className="h-2 w-2 rounded-full bg-teal-300"
                      style={{
                        animation: "typingPulse .9s ease-in-out .24s infinite",
                      }}
                    />
                  </div>
                </div>
              </div>
            )}

            <div ref={messagesEndRef} />
          </div>

          <div className="mx-4 rounded-t-[2rem] border border-b-0 border-teal-300/15 bg-slate-950/75 p-4 shadow-2xl shadow-black/30 backdrop-blur-xl">
            <div className="mb-3 flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
              <div>
                <p className="text-xs font-black uppercase tracking-[0.25em] text-cyan-100/50">
                  Quick Actions
                </p>
                <p
                  className={`mt-1 inline-flex rounded-full border border-teal-300/20 bg-teal-300/10 px-3 py-1 text-xs ${canRunScan ? "text-teal-100" : "text-cyan-100/70"}`}
                >
                  {canRunScan
                    ? "Ready for read-only forensic scan."
                    : "Answer a few triage questions before running a scan."}
                </p>
              </div>
              <div className="grid grid-cols-2 gap-2 md:flex">
                {canRunScan && (
                  <Button
                    onClick={handleNavigateToScanning}
                    className="rounded-2xl border border-teal-300/25 bg-teal-300 text-[#0b1118] font-black shadow-lg shadow-teal-500/10 hover:bg-teal-200"
                  >
                    Run Scan
                  </Button>
                )}
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => onNavigate("forensic-dashboard")}
                  className="rounded-2xl border-teal-300/20 bg-teal-300/10 text-teal-100 hover:bg-teal-300/20"
                >
                  Dashboard
                </Button>
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => onNavigate("case-management")}
                  className="rounded-2xl border-teal-300/20 bg-teal-300/10 text-teal-100 hover:bg-teal-300/20"
                >
                  Cases
                </Button>
              </div>
            </div>

            <form
              onSubmit={handleSendMessage}
              className="rounded-3xl border border-teal-300/15 bg-[#0b1118]/85 p-3"
            >
              <div className="flex gap-2">
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  onClick={handleStartVoiceInput}
                  className={`rounded-2xl border-teal-300/20 px-3 text-teal-100 hover:bg-teal-300/15 ${isListening ? "border-red-400/50 bg-red-500/20 text-red-300" : "bg-teal-300/10"}`}
                  title="Click to enable voice input (simulated)"
                >
                  {isListening ? (
                    <MicOff className="h-4 w-4" />
                  ) : (
                    <Mic className="h-4 w-4" />
                  )}
                </Button>

                <Input
                  placeholder={
                    chatId
                      ? "Describe your investigation or click mic to speak..."
                      : "Click New Chat to start..."
                  }
                  value={inputValue}
                  onChange={(e) => setInputValue(e.target.value)}
                  className="flex-1 rounded-2xl border border-teal-300/20 bg-slate-950/70 text-sm text-white placeholder:text-cyan-100/40 focus:border-teal-300"
                  disabled={isLoading}
                />

                <Button
                  type="submit"
                  disabled={isLoading || !inputValue.trim()}
                  className="rounded-2xl border border-teal-300/25 bg-teal-300 text-[#0b1118] font-black shadow-lg shadow-teal-500/10 hover:bg-teal-200"
                >
                  Send
                </Button>
              </div>

              <p className="mt-2 text-xs text-cyan-100/45">
                {isListening
                  ? "Listening..."
                  : "Voice input simulated for demo - ready for real STT integration"}
              </p>
            </form>
          </div>
        </div>
      </div>
    </div>
  );
}
