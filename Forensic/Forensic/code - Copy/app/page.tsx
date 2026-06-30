"use client"

import type React from "react"
import { useEffect, useState } from "react"

import LoginPage from "@/components/pages/login-page"
import RegisterPage from "@/components/pages/register-page"
import AIInvestigatorPage from "@/components/pages/ai-investigator-page"
import ScanningPage from "@/components/pages/scanning-page"
import ForensicDashboardPage from "@/components/pages/forensic-dashboard-page"
import ReportPage from "@/components/pages/report-page"
import CaseManagementPage from "@/components/pages/case-management-page"

export type PageType =
  | "login"
  | "register"
  | "ai-investigator"
  | "scanning"
  | "forensic-dashboard"
  | "report"
  | "case-management"

export interface UserData {
  email: string
  firstName?: string
  lastName?: string
  osType?: string
  birthDate?: string
  deviceName?: string
  description?: string
}

const allowedPages: PageType[] = [
  "login",
  "register",
  "ai-investigator",
  "scanning",
  "forensic-dashboard",
  "report",
  "case-management",
]

export default function Home() {
  const [currentPage, setCurrentPage] = useState<PageType>("login")
  const [isAuthenticated, setIsAuthenticated] = useState(false)
  const [userData, setUserData] = useState<UserData | null>(null)
  const [scanResults, setScanResults] = useState<any>(null)

  
  useEffect(() => {
    const path = window.location.pathname.replace("/", "") as PageType
    if (allowedPages.includes(path)) {
      setCurrentPage(path)
    } else {
      setCurrentPage("login")
    }

    const handlePopState = () => {
      const urlPage = window.location.pathname.replace("/", "") as PageType
      if (allowedPages.includes(urlPage)) {
        setCurrentPage(urlPage)
      } else {
        setCurrentPage("login")
      }
    }

    window.addEventListener("popstate", handlePopState)
    return () => window.removeEventListener("popstate", handlePopState)
  }, [])

  
  const navigate = (page: string, data?: any) => {
    if (data !== undefined) {
      setScanResults(data)
    }

    const safePage: PageType = allowedPages.includes(page as PageType) ? (page as PageType) : "login"

    const url = safePage === "login" ? "/" : `/${safePage}`
    window.history.pushState({}, "", url)
    setCurrentPage(safePage)
  }

  const handleNavigation = (page: string, data?: any) => {
    navigate(page, data)
  }

  
  const handleLogin = (email: string) => {
    setUserData({ email })
    setIsAuthenticated(true)
    navigate("ai-investigator")
  }

  const handleRegister = (formData: any) => {
    setUserData({
      email: formData.email,
      firstName: formData.firstName,
      lastName: formData.lastName,
      osType: formData.osType,
      birthDate: formData.birthDate,
    })
    setIsAuthenticated(true)
    navigate("ai-investigator")
  }

  const handleLogout = () => {
    setIsAuthenticated(false)
    setUserData(null)
    setScanResults(null)
    navigate("login")
  }

  
  const pages: Record<PageType, React.ReactNode> = {
    login: <LoginPage onLogin={handleLogin} onRegisterClick={() => navigate("register")} />,

    register: <RegisterPage onRegister={handleRegister} onLoginClick={() => navigate("login")} />,

    "ai-investigator": <AIInvestigatorPage userData={userData} onNavigate={handleNavigation} />,

    scanning: <ScanningPage onNavigate={handleNavigation} incomingData={scanResults} />,

    "forensic-dashboard": (
      <ForensicDashboardPage scanResults={scanResults} onNavigate={handleNavigation} />
    ),

    report: <ReportPage scanResults={scanResults} onNavigate={handleNavigation} />,

    "case-management": (
      <CaseManagementPage onNavigate={handleNavigation} onLogout={handleLogout} />
    ),
  }

  return pages[currentPage]
}
