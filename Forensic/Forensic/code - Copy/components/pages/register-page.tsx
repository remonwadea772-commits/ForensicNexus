"use client"

import type React from "react"
import { useState } from "react"
import Image from "next/image"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Card } from "@/components/ui/card"
import {
  CheckCircle2,
  Eye,
  EyeOff,
  HardDrive,
  Info,
  LockKeyhole,
  Mail,
  ShieldCheck,
  User,
  X,
} from "lucide-react"

const API_URL = "http://localhost:5008/api/auth"

export interface RegistrationData {
  firstName: string
  lastName: string
  email: string
  password: string
  confirmPassword: string
  operatingSystem: string
  deviceName: string
}

export default function RegisterPage({
  onRegister,
  onLoginClick,
}: {
  onRegister: (userData: RegistrationData) => void
  onLoginClick: () => void
}) {
  const [step, setStep] = useState(1)
  const [formData, setFormData] = useState<RegistrationData>({
    firstName: "",
    lastName: "",
    email: "",
    password: "",
    confirmPassword: "",
    operatingSystem: "Windows",
    deviceName: "",
  })

  const [showPassword, setShowPassword] = useState(false)
  const [showConfirmPassword, setShowConfirmPassword] = useState(false)
  const [toastMessage, setToastMessage] = useState("")
  const [toastType, setToastType] = useState<"success" | "info">("info")
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState("")

  const whiteInputStyle: React.CSSProperties = {
    backgroundColor: "#ffffff",
    color: "#0f172a",
    WebkitTextFillColor: "#0f172a",
    caretColor: "#00D1C1",
  }

  const inputClass =
    "h-12 rounded-2xl border border-[#00D1C1]/45 !bg-white !text-slate-950 placeholder:!text-slate-500 shadow-[0_0_0_1px_rgba(0,209,193,0.08)] outline-none transition focus-visible:border-[#00D1C1] focus-visible:ring-2 focus-visible:ring-[#00D1C1]/35"

  const labelClass = "mb-2 block text-sm font-black text-[#E6FFFF]"

  const handleInputChange = (e: React.ChangeEvent<HTMLInputElement | HTMLSelectElement>) => {
    const { name, value } = e.target
    setFormData((prev) => ({ ...prev, [name]: value }))
  }

  const showToast = (message: string, type: "success" | "info" = "info") => {
    setToastMessage(message)
    setToastType(type)
    window.setTimeout(() => setToastMessage(""), 3000)
  }

  const handleNextStep = (e: React.FormEvent) => {
    e.preventDefault()

    if (step === 1) {
      if (!formData.firstName.trim()) {
        setError("First Name is required")
        return
      }

      if (!formData.lastName.trim()) {
        setError("Last Name is required")
        return
      }

      if (!formData.operatingSystem) {
        setError("Operating System is required")
        return
      }

      setError("")
      setStep(2)
    }
  }

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()

    if (formData.password !== formData.confirmPassword) {
      setError("Passwords do not match")
      return
    }

    if (formData.password.length < 8) {
      setError("Password must be at least 8 characters long")
      return
    }

    setLoading(true)
    setError("")

    try {
      const response = await fetch(`${API_URL}/register`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          firstName: formData.firstName.trim(),
          lastName: formData.lastName.trim(),
          email: formData.email.trim(),
          password: formData.password,
          confirmPassword: formData.confirmPassword,
          operatingSystem: formData.operatingSystem,
          deviceName: formData.deviceName.trim() || "Unknown Device",
        }),
      })

      const data = await response.json()

      if (!response.ok) {
        const backendMessage = String(data.message || data.error || "")

        if (/duplicate|already exists|email/i.test(backendMessage)) {
          throw new Error("An account with this email already exists.")
        }

        throw new Error(backendMessage || "Registration failed")
      }

      sessionStorage.setItem(
        "forensicnexus_register_success",
        "Account created successfully. You can now sign in.",
      )

      showToast("Account created successfully. You can now sign in.", "success")
      window.setTimeout(() => onLoginClick(), 900)
    } catch (err: any) {
      setError(err.message || "Registration failed. Please try again.")
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="relative min-h-screen overflow-hidden bg-[#0b1118] text-white">
      <style jsx global>{`
        @keyframes forensicRise {
          from {
            opacity: 0;
            transform: translateY(18px) scale(0.98);
          }
          to {
            opacity: 1;
            transform: translateY(0) scale(1);
          }
        }

        @keyframes scanPulse {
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

        @keyframes floatGlow {
          0%,
          100% {
            transform: translateY(0);
          }
          50% {
            transform: translateY(-8px);
          }
        }

        .register-rise {
          animation: forensicRise 0.6s ease-out both;
        }

        .register-float {
          animation: floatGlow 4s ease-in-out infinite;
        }

        .register-white-input,
        .register-white-input input,
        .register-white-input:-webkit-autofill,
        .register-white-input:-webkit-autofill:hover,
        .register-white-input:-webkit-autofill:focus {
          background-color: #ffffff !important;
          color: #0f172a !important;
          -webkit-text-fill-color: #0f172a !important;
          caret-color: #00d1c1 !important;
          box-shadow: 0 0 0 1000px #ffffff inset !important;
        }

        .register-white-input::placeholder {
          color: #64748b !important;
          -webkit-text-fill-color: #64748b !important;
        }

        select.register-white-input {
          background-color: #ffffff !important;
          color: #0f172a !important;
          -webkit-text-fill-color: #0f172a !important;
        }
      `}</style>

      {toastMessage && (
        <div className="fixed right-5 top-5 z-[100] max-w-sm rounded-2xl border border-[#00D1C1]/35 bg-[#081722]/95 px-4 py-3 pr-10 text-[#E6FFFF] shadow-[0_20px_55px_rgba(0,209,193,0.18)] backdrop-blur-xl">
          <div className="flex items-start gap-3">
            <div className="mt-0.5 rounded-full border border-[#00D1C1]/30 bg-[#00D1C1]/12 p-1.5 text-[#00D1C1]">
              {toastType === "success" ? <CheckCircle2 className="h-4 w-4" /> : <Info className="h-4 w-4" />}
            </div>
            <p className="text-sm leading-5 text-[#E6FFFF]">{toastMessage}</p>
          </div>

          <button
            type="button"
            aria-label="Dismiss notification"
            onClick={() => setToastMessage("")}
            className="absolute right-2.5 top-2.5 rounded-md p-1 text-[#9BBFC0] transition hover:bg-[#00D1C1]/10 hover:text-[#E6FFFF]"
          >
            <X className="h-4 w-4" />
          </button>
        </div>
      )}

      {/* Background */}
      <div className="pointer-events-none absolute inset-0">
        <div className="absolute inset-0 bg-[radial-gradient(circle_at_top_left,rgba(0,209,193,0.18),transparent_30%),radial-gradient(circle_at_bottom_right,rgba(20,184,166,0.18),transparent_34%),linear-gradient(180deg,#0b1118_0%,#071923_55%,#0b1118_100%)]" />
        <div className="absolute inset-0 opacity-[0.07] [background-image:linear-gradient(rgba(0,209,193,0.25)_1px,transparent_1px),linear-gradient(90deg,rgba(0,209,193,0.25)_1px,transparent_1px)] [background-size:72px_72px]" />
        <div className="absolute left-[-120px] top-20 h-80 w-80 rounded-full bg-[#00D1C1]/20 blur-3xl" />
        <div className="absolute bottom-[-120px] right-[-100px] h-96 w-96 rounded-full bg-[#00D1C1]/16 blur-3xl" />
      </div>

      <main className="relative z-10 flex min-h-screen items-center justify-center px-4 py-8">
        <div className="flex w-full max-w-2xl justify-center">
          {/* Register card */}
          <section className="register-rise">
            <Card className="relative overflow-hidden rounded-[2.2rem] border border-[#00D1C1]/25 bg-[#07111E]/94 shadow-[0_35px_110px_rgba(0,0,0,0.45)] backdrop-blur-xl">
              <div className="absolute right-[-80px] top-[-80px] h-52 w-52 rounded-full bg-[#00D1C1]/12 blur-3xl" />
              <div className="absolute bottom-[-90px] left-[-80px] h-52 w-52 rounded-full bg-[#00D1C1]/10 blur-3xl" />

              <div className="relative p-6 sm:p-8">
                {/* Header */}
                <div className="mb-7 flex flex-col items-center text-center">
                  <div className="relative mb-4 flex h-28 w-28 items-center justify-center">
                    <div
                      className="absolute inset-0 rounded-full border border-[#00D1C1]/25"
                      style={{ animation: "scanPulse 2.8s ease-in-out infinite" }}
                    />
                    <div
                      className="absolute inset-3 rounded-full border border-[#00D1C1]/20"
                      style={{ animation: "scanPulse 2.8s ease-in-out infinite 0.4s" }}
                    />
                    <div className="relative flex h-20 w-20 items-center justify-center rounded-full border border-[#00D1C1]/35 bg-[#00D1C1]/10 shadow-[0_0_35px_rgba(0,209,193,0.14)]">
                      <Image
                        src="/forensicnexus-logo-transparent.png"
                        alt="ForensicNexus Logo"
                        width={62}
                        height={62}
                        className="object-contain drop-shadow-lg"
                        priority
                      />
                    </div>
                  </div>

                  <p className="text-xs font-black uppercase tracking-[0.45em] text-[#B9FFFA]">
                    ForensicNexus
                  </p>

                  <h1 className="mt-3 text-3xl font-black text-white sm:text-4xl">
                    Create Investigator Account
                  </h1>

                  <p className="mt-2 max-w-xl text-sm leading-6 text-[#9BBFC0]">
                    Register once, then start AI-guided forensic investigations, device scans, and reports.
                  </p>

                  <div className="mt-5 grid w-full grid-cols-2 gap-3">
                    <div
                      className={`rounded-2xl border p-3 transition ${step === 1
                        ? "border-[#00D1C1]/45 bg-[#00D1C1]/12 text-[#B9FFFA]"
                        : "border-[#00D1C1]/15 bg-[#0A1726]/65 text-[#9BBFC0]"
                        }`}
                    >
                      <p className="text-xs font-black uppercase tracking-[0.25em]">Step 01</p>
                      <p className="mt-1 font-black">Profile</p>
                    </div>

                    <div
                      className={`rounded-2xl border p-3 transition ${step === 2
                        ? "border-[#00D1C1]/45 bg-[#00D1C1]/12 text-[#B9FFFA]"
                        : "border-[#00D1C1]/15 bg-[#0A1726]/65 text-[#9BBFC0]"
                        }`}
                    >
                      <p className="text-xs font-black uppercase tracking-[0.25em]">Step 02</p>
                      <p className="mt-1 font-black">Security</p>
                    </div>
                  </div>
                </div>

                {error && (
                  <div className="mb-4 rounded-2xl border border-red-400/40 bg-red-500/10 p-4 text-sm font-semibold text-red-100">
                    {error}
                  </div>
                )}

                <form onSubmit={step === 1 ? handleNextStep : handleSubmit} className="space-y-4">
                  {step === 1 ? (
                    <>
                      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                        <div>
                          <label className={labelClass}>First Name</label>
                          <div className="relative">
                            <User className="pointer-events-none absolute left-4 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" />
                            <Input
                              type="text"
                              name="firstName"
                              placeholder="John"
                              value={formData.firstName}
                              onChange={handleInputChange}
                              className={`${inputClass} register-white-input pl-11`}
                              style={whiteInputStyle}
                              required
                              disabled={loading}
                            />
                          </div>
                        </div>

                        <div>
                          <label className={labelClass}>Last Name</label>
                          <div className="relative">
                            <User className="pointer-events-none absolute left-4 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" />
                            <Input
                              type="text"
                              name="lastName"
                              placeholder="Doe"
                              value={formData.lastName}
                              onChange={handleInputChange}
                              className={`${inputClass} register-white-input pl-11`}
                              style={whiteInputStyle}
                              required
                              disabled={loading}
                            />
                          </div>
                        </div>
                      </div>

                      <div>
                        <label className={labelClass}>Device Name</label>
                        <div className="relative">
                          <HardDrive className="pointer-events-none absolute left-4 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" />
                          <Input
                            type="text"
                            name="deviceName"
                            placeholder="LAPTOP-HR-001"
                            value={formData.deviceName}
                            onChange={handleInputChange}
                            className={`${inputClass} register-white-input pl-11`}
                            style={whiteInputStyle}
                            disabled={loading}
                          />
                        </div>
                      </div>

                      <div>
                        <label className={labelClass}>Operating System</label>
                        <select
                          name="operatingSystem"
                          value={formData.operatingSystem}
                          onChange={handleInputChange}
                          className="register-white-input h-12 w-full rounded-2xl border border-[#00D1C1]/45 !bg-white px-4 py-3 !text-slate-950 shadow-[0_0_0_1px_rgba(0,209,193,0.08)] outline-none transition focus:border-[#00D1C1] focus:ring-2 focus:ring-[#00D1C1]/35"
                          style={whiteInputStyle}
                          required
                          disabled={loading}
                        >
                          <option value="Windows">Windows</option>
                          <option value="Linux">Linux</option>
                          <option value="macOS">macOS</option>
                          <option value="Other">Other</option>
                        </select>
                      </div>

                      <Button
                        type="submit"
                        className="h-13 w-full rounded-2xl bg-[#00D1C1] py-6 text-base font-black text-[#06111D] shadow-[0_18px_45px_rgba(0,209,193,0.18)] transition hover:-translate-y-0.5 hover:bg-[#20EFE0]"
                        disabled={loading}
                      >
                        Continue Setup
                      </Button>
                    </>
                  ) : (
                    <>
                      <div>
                        <label className={labelClass}>Email</label>
                        <div className="relative">
                          <Mail className="pointer-events-none absolute left-4 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" />
                          <Input
                            type="email"
                            name="email"
                            placeholder="you@example.com"
                            value={formData.email}
                            onChange={handleInputChange}
                            className={`${inputClass} register-white-input pl-11`}
                            style={whiteInputStyle}
                            required
                            disabled={loading}
                          />
                        </div>
                      </div>

                      <div>
                        <label className={labelClass}>Password</label>
                        <div className="relative">
                          <LockKeyhole className="pointer-events-none absolute left-4 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" />
                          <Input
                            type={showPassword ? "text" : "password"}
                            name="password"
                            placeholder="••••••••"
                            value={formData.password}
                            onChange={handleInputChange}
                            className={`${inputClass} register-white-input pl-11 pr-12`}
                            style={whiteInputStyle}
                            required
                            disabled={loading}
                          />

                          <button
                            type="button"
                            onClick={() => setShowPassword(!showPassword)}
                            className="absolute right-4 top-1/2 -translate-y-1/2 text-slate-700 transition hover:text-black"
                            disabled={loading}
                          >
                            {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                          </button>
                        </div>
                      </div>

                      <div>
                        <label className={labelClass}>Confirm Password</label>
                        <div className="relative">
                          <ShieldCheck className="pointer-events-none absolute left-4 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" />
                          <Input
                            type={showConfirmPassword ? "text" : "password"}
                            name="confirmPassword"
                            placeholder="••••••••"
                            value={formData.confirmPassword}
                            onChange={handleInputChange}
                            className={`${inputClass} register-white-input pl-11 pr-12`}
                            style={whiteInputStyle}
                            required
                            disabled={loading}
                          />

                          <button
                            type="button"
                            onClick={() => setShowConfirmPassword(!showConfirmPassword)}
                            className="absolute right-4 top-1/2 -translate-y-1/2 text-slate-700 transition hover:text-black"
                            disabled={loading}
                          >
                            {showConfirmPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                          </button>
                        </div>
                      </div>

                      <div className="grid grid-cols-2 gap-3">
                        <Button
                          type="button"
                          onClick={() => setStep(1)}
                          variant="outline"
                          className="h-13 rounded-2xl border border-[#00D1C1]/25 bg-transparent py-6 font-black text-[#E6FFFF] transition hover:-translate-y-0.5 hover:bg-[#00D1C1]/10 hover:text-[#E6FFFF]"
                          disabled={loading}
                        >
                          Back
                        </Button>

                        <Button
                          type="submit"
                          className="h-13 rounded-2xl bg-[#00D1C1] py-6 font-black text-[#06111D] shadow-[0_18px_45px_rgba(0,209,193,0.18)] transition hover:-translate-y-0.5 hover:bg-[#20EFE0]"
                          disabled={loading}
                        >
                          {loading ? "Creating..." : "Create Account"}
                        </Button>
                      </div>
                    </>
                  )}
                </form>

                <div className="mt-6 text-center">
                  <p className="text-xs font-semibold text-[#9BBFC0]">Already have an account?</p>

                  <Button
                    type="button"
                    variant="outline"
                    className="mt-3 w-full rounded-2xl border border-[#00D1C1]/25 bg-[#00D1C1]/8 py-5 font-black text-[#E6FFFF] transition hover:-translate-y-0.5 hover:bg-[#00D1C1]/14 hover:text-[#E6FFFF]"
                    onClick={onLoginClick}
                    disabled={loading}
                  >
                    Sign In
                  </Button>

                  <Button
                    type="button"
                    variant="ghost"
                    className="mt-2 w-full text-xs font-bold text-[#00D1C1] hover:bg-[#00D1C1]/10 hover:text-[#B9FFFA]"
                    onClick={() => showToast("Password recovery is not available in this demo version.", "info")}
                    disabled={loading}
                  >
                    Forgot Password?
                  </Button>
                </div>
              </div>
            </Card>
          </section>
        </div>
      </main>
    </div>
  )
}