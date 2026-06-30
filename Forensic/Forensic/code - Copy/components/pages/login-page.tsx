"use client"

import type React from "react"
import { useEffect, useRef, useState } from "react"
import Image from "next/image"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Card } from "@/components/ui/card"
import { CheckCircle2, LockKeyhole, Mail, ShieldCheck, Sparkles, X } from "lucide-react"

const API_URL = "http://localhost:5008/api/auth"

export default function LoginPage({
  onLogin,
  onRegisterClick,
}: {
  onLogin: (email: string) => void
  onRegisterClick: () => void
}) {
  const [email, setEmail] = useState("")
  const [password, setPassword] = useState("")
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState("")
  const [registerSuccessToast, setRegisterSuccessToast] = useState("")
  const registerToastTimerRef = useRef<number | null>(null)

  useEffect(() => {
    if (typeof window === "undefined") return

    const message = sessionStorage.getItem("forensicnexus_register_success")
    if (!message) return

    sessionStorage.removeItem("forensicnexus_register_success")
    setRegisterSuccessToast(message)
  }, [])

  useEffect(() => {
    if (!registerSuccessToast || typeof window === "undefined") return

    if (registerToastTimerRef.current) {
      window.clearTimeout(registerToastTimerRef.current)
    }

    registerToastTimerRef.current = window.setTimeout(() => {
      setRegisterSuccessToast("")
      registerToastTimerRef.current = null
    }, 3000)

    return () => {
      if (registerToastTimerRef.current) {
        window.clearTimeout(registerToastTimerRef.current)
        registerToastTimerRef.current = null
      }
    }
  }, [registerSuccessToast])

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    setLoading(true)
    setError("")

    try {
      const response = await fetch(`${API_URL}/login`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ email, password }),
      })

      const data = await response.json()

      if (!response.ok) {
        throw new Error(data.message || "Login failed")
      }

      localStorage.setItem("token", data.token)
      localStorage.setItem("userEmail", data.email)
      sessionStorage.setItem("forensicnexus_login_success", "Login successful. Welcome back to ForensicNexus.")

      onLogin(email)
    } catch (err: any) {
      setError(err.message || "Invalid email or password")
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="relative min-h-screen overflow-hidden bg-[#0b1118] text-white">
      <style jsx global>{`
        @keyframes forensicRise {
          from { opacity: 0; transform: translateY(14px) scale(0.98); }
          to { opacity: 1; transform: translateY(0) scale(1); }
        }
        @keyframes cyberFloat {
          0%, 100% { transform: translateY(0); }
          50% { transform: translateY(-10px); }
        }
        @keyframes radarSweep {
          from { transform: rotate(0deg); }
          to { transform: rotate(360deg); }
        }
        @keyframes pulseGlow {
          0%, 100% { box-shadow: 0 0 24px rgba(45, 212, 191, 0.12); }
          50% { box-shadow: 0 0 55px rgba(45, 212, 191, 0.32); }
        }
        .login-wow-card {
          animation: forensicRise 0.55s ease-out both, pulseGlow 5s ease-in-out infinite;
        }
        .login-float {
          animation: cyberFloat 4s ease-in-out infinite;
        }
        .login-radar-sweep {
          animation: radarSweep 6s linear infinite;
          transform-origin: center;
        }
      `}</style>

      {registerSuccessToast && (
        <div className="fixed right-5 top-5 z-[100] max-w-sm rounded-2xl border border-teal-300/30 bg-slate-950/90 px-4 py-3 pr-10 text-white shadow-2xl shadow-teal-500/10 backdrop-blur-xl">
          <div className="flex items-start gap-3">
            <div className="mt-0.5 rounded-full border border-teal-300/30 bg-teal-300/10 p-1.5 text-teal-100">
              <CheckCircle2 className="h-4 w-4" />
            </div>
            <p className="text-sm leading-5 text-cyan-100/90">{registerSuccessToast}</p>
          </div>
          <button
            type="button"
            aria-label="Dismiss registration success notification"
            onClick={() => setRegisterSuccessToast("")}
            className="absolute right-2.5 top-2.5 rounded-md p-1 text-cyan-100/70 transition hover:bg-teal-300/15 hover:text-white"
          >
            <X className="h-4 w-4" />
          </button>
        </div>
      )}

      {/* Cyber background */}
      <div className="absolute inset-0">
        <div className="absolute inset-0 bg-[radial-gradient(circle_at_20%_20%,rgba(45,212,191,0.18),transparent_30%),radial-gradient(circle_at_80%_70%,rgba(34,211,238,0.12),transparent_32%),linear-gradient(135deg,#0b1118_0%,#020617_45%,#042f2e_100%)]" />
        <div className="absolute inset-0 opacity-[0.08] [background-image:linear-gradient(rgba(45,212,191,0.25)_1px,transparent_1px),linear-gradient(90deg,rgba(45,212,191,0.25)_1px,transparent_1px)] [background-size:72px_72px]" />
        <div className="absolute left-[-8rem] top-[-8rem] h-96 w-96 rounded-full bg-teal-300/15 blur-3xl" />
        <div className="absolute bottom-[-8rem] right-[-8rem] h-[28rem] w-[28rem] rounded-full bg-cyan-300/10 blur-3xl" />
      </div>

      {/* Decorative side cards */}
      <div className="pointer-events-none absolute left-8 top-24 hidden w-64 rounded-[2rem] border border-teal-300/10 bg-slate-950/25 p-5 backdrop-blur-md lg:block login-float">
        <div className="flex items-center gap-3">
          <div className="rounded-2xl border border-teal-300/20 bg-teal-300/10 p-3 text-teal-100">
            <ShieldCheck className="h-5 w-5" />
          </div>
          <div>
            <p className="text-sm font-black text-white">Secure Portal</p>
            <p className="text-xs text-cyan-100/50">Protected access</p>
          </div>
        </div>
      </div>

      <div className="pointer-events-none absolute bottom-24 right-8 hidden w-72 rounded-[2rem] border border-cyan-300/10 bg-slate-950/25 p-5 backdrop-blur-md lg:block login-float">
        <div className="flex items-center gap-3">
          <div className="rounded-2xl border border-cyan-300/20 bg-cyan-300/10 p-3 text-cyan-100">
            <Sparkles className="h-5 w-5" />
          </div>
          <div>
            <p className="text-sm font-black text-white">ForensicNexus</p>
            <p className="text-xs text-cyan-100/50">AI + DFIR workspace</p>
          </div>
        </div>
      </div>

      <div className="relative z-10 flex min-h-screen items-center justify-center p-4">
        <Card className="login-wow-card w-full max-w-md overflow-hidden rounded-[2rem] border border-teal-300/20 bg-slate-950/75 shadow-2xl shadow-teal-500/10 backdrop-blur-2xl">
          <div className="relative p-8">
            <div className="absolute inset-x-0 top-0 h-1 bg-gradient-to-r from-transparent via-teal-300 to-transparent" />
            <div className="absolute right-[-5rem] top-[-5rem] h-40 w-40 rounded-full bg-teal-300/10 blur-3xl" />

            <div className="mb-8 flex flex-col items-center text-center">
              <div className="relative mb-4 flex h-28 w-28 items-center justify-center">
                <div className="absolute inset-0 rounded-full border border-teal-300/20 bg-teal-300/10" />
                <div className="absolute inset-3 rounded-full border border-cyan-300/10" />
                <div className="login-radar-sweep absolute h-24 w-24 rounded-full bg-[conic-gradient(from_0deg,rgba(45,212,191,0.35),transparent_35%,transparent_100%)] opacity-60" />
                <div className="relative h-20 w-20 rounded-full border border-teal-300/20 bg-slate-950/80 p-2 shadow-2xl shadow-teal-500/10">
                  <Image
                    src="/forensicnexus-logo-transparent.png"
                    alt="ForensicNexus Logo"
                    fill
                    className="object-contain p-2 drop-shadow-lg"
                    priority
                  />
                </div>
              </div>

              <p className="text-xs font-black uppercase tracking-[0.35em] text-teal-100/70">Digital Forensics Portal</p>
              <h1 className="mt-3 text-3xl font-black tracking-tight text-white">ForensicNexus</h1>
              <p className="mt-2 text-sm leading-6 text-cyan-100/65">
                Sign in to continue your AI investigation and cyber evidence workflow.
              </p>
            </div>

            {error && (
              <div className="mb-4 rounded-2xl border border-red-400/30 bg-red-500/10 p-3 text-sm text-red-100">
                {error}
              </div>
            )}

            <form onSubmit={handleSubmit} className="space-y-4">
              <div>
                <label className="mb-2 block text-sm font-bold text-cyan-100">Email</label>
                <div className="relative">
                  <Mail className="pointer-events-none absolute left-4 top-1/2 h-4 w-4 -translate-y-1/2 text-teal-100/70" />
                  <Input
                    type="email"
                    placeholder="you@example.com"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    className="h-12 rounded-2xl border border-teal-300/20 bg-slate-950/70 pl-11 text-white placeholder:text-cyan-100/35 focus:border-teal-300 focus:ring-teal-300/20"
                    required
                    disabled={loading}
                  />
                </div>
              </div>

              <div>
                <label className="mb-2 block text-sm font-bold text-cyan-100">Password</label>
                <div className="relative">
                  <LockKeyhole className="pointer-events-none absolute left-4 top-1/2 h-4 w-4 -translate-y-1/2 text-teal-100/70" />
                  <Input
                    type="password"
                    placeholder="••••••••"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    className="h-12 rounded-2xl border border-teal-300/20 bg-slate-950/70 pl-11 text-white placeholder:text-cyan-100/35 focus:border-teal-300 focus:ring-teal-300/20"
                    required
                    disabled={loading}
                  />
                </div>
              </div>

              <Button
                type="submit"
                className="h-12 w-full rounded-2xl border border-teal-300/20 bg-teal-300 text-slate-950 font-black shadow-lg shadow-teal-500/20 transition hover:-translate-y-0.5 hover:bg-teal-200"
                disabled={loading}
              >
                {loading ? "Signing in..." : "Sign In"}
              </Button>
            </form>

            <div className="mt-6 text-center">
              <p className="mb-3 text-xs text-cyan-100/50">Don&apos;t have an account?</p>
              <Button
                type="button"
                variant="outline"
                className="h-12 w-full rounded-2xl border border-teal-300/20 bg-teal-300/10 font-black text-teal-100 transition hover:-translate-y-0.5 hover:bg-teal-300/20 hover:text-white"
                onClick={onRegisterClick}
                disabled={loading}
              >
                Create Account
              </Button>
            </div>

          </div>
        </Card>
      </div>
    </div>
  )
}
