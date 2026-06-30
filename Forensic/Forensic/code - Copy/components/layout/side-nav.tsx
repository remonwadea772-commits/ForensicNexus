"use client"

import { Button } from "@/components/ui/button"
import { useState } from "react"
import Image from "next/image"

type PageType = "login" | "dashboard" | "scanning" | "threats" | "actions" | "report" | "createCase"

export default function SideNav({ onNavigate }: { onNavigate: (page: PageType) => void }) {
  const [isOpen, setIsOpen] = useState(true)

  return (
    <nav
      className={`${
        isOpen ? "w-64" : "w-20"
      } bg-secondary/40 border-r border-border/30 transition-all duration-300 p-4 flex flex-col`}
    >
      {/* Logo */}
      <div className="flex items-center justify-between mb-8">
        <div className={`flex items-center gap-3 ${!isOpen && "justify-center w-full"}`}>
          <div className="w-10 h-10 rounded-xl bg-gradient-to-br from-teal-500 to-emerald-500 flex items-center justify-center flex-shrink-0 shadow-neumorphic">
            <svg className="w-5 h-5 text-slate-950" fill="none" viewBox="0 0 24 24" stroke="currentColor">
              <circle cx="11" cy="11" r="5" strokeWidth="1.8" />
              <path
                d="M9.5 11.2c0-1 0.6-1.8 1.5-1.8 1 0 1.6.8 1.6 1.8 0 .8-.3 1.4-.8 1.9"
                strokeWidth="1.4"
                strokeLinecap="round"
              />
              <line x1="15" y1="15" x2="19" y2="19" strokeWidth="1.8" strokeLinecap="round" />
            </svg>
          </div>
          {isOpen && <span className="font-bold text-foreground tracking-tight">ForensicNexus</span>}
        </div>
        <button
          onClick={() => setIsOpen(!isOpen)}
          className="p-1 hover:bg-background/40 rounded transition-colors"
        >
          <svg className="w-4 h-4 text-foreground" fill="none" stroke="currentColor" viewBox="0 0 24 24">
            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M15 19l-7-7 7-7" />
          </svg>
        </button>
      </div>

      
      <div className="space-y-2 flex-1">
        <Button
          onClick={() => onNavigate("dashboard")}
          variant="ghost"
          className={`w-full justify-start ${
            isOpen ? "" : "justify-center p-0"
          } hover:bg-accent/25 text-foreground`}
          title="Dashboard"
        >
          <svg className="w-5 h-5 mr-2" fill="none" stroke="currentColor" viewBox="0 0 24 24">
            <path
              strokeLinecap="round"
              strokeLinejoin="round"
              strokeWidth={2}
              d="M3 12l2-3m2 3l2-3m2 3l2-3m2-4a7 7 0 11-14 0 7 7 0 0114 0z"
            />
          </svg>
          {isOpen && <span>Dashboard</span>}
        </Button>

        <Button
          onClick={() => onNavigate("scanning")}
          variant="ghost"
          className={`w-full justify-start ${
            isOpen ? "" : "justify-center p-0"
          } hover:bg-accent/25 text-foreground`}
          title="Scan System"
        >
          <svg className="w-5 h-5 mr-2" fill="none" stroke="currentColor" viewBox="0 0 24 24">
            <path
              strokeLinecap="round"
              strokeLinejoin="round"
              strokeWidth={2}
              d="M21 21l-6-6m2-5a7 7 0 11-14 0 7 7 0 0114 0z"
            />
          </svg>
          {isOpen && <span>Scan System</span>}
        </Button>

        <Button
          onClick={() => onNavigate("threats")}
          variant="ghost"
          className={`w-full justify-start ${
            isOpen ? "" : "justify-center p-0"
          } hover:bg-accent/25 text-foreground`}
          title="Threats"
        >
          <svg className="w-5 h-5 mr-2" fill="none" stroke="currentColor" viewBox="0 0 24 24">
            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M12 9v2m0 4v2m0 4v2M8 15h8m-8-4h8" />
          </svg>
          {isOpen && <span>Threats</span>}
        </Button>

        <Button
          onClick={() => onNavigate("actions")}
          variant="ghost"
          className={`w-full justify-start ${
            isOpen ? "" : "justify-center p-0"
          } hover:bg-accent/25 text-foreground`}
          title="Actions"
        >
          <svg className="w-5 h-5 mr-2" fill="none" stroke="currentColor" viewBox="0 0 24 24">
            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M13 10V3L4 14h7v7l9-11h-7z" />
          </svg>
          {isOpen && <span>Actions</span>}
        </Button>
      </div>

      
      <Button
        onClick={() => onNavigate("login")}
        variant="outline"
        className={`w-full ${
          isOpen ? "justify-start" : "justify-center p-0"
        } border-border/60 text-foreground hover:bg-destructive/20 hover:text-destructive-foreground`}
        title="Logout"
      >
        <svg className="w-5 h-5 mr-2" fill="none" stroke="currentColor" viewBox="0 0 24 24">
          <path
            strokeLinecap="round"
            strokeLinejoin="round"
            strokeWidth={2}
            d="M17 16l4-4m0 0l-4-4m4 4H7m6 4v1a3 3 0 01-3 3H6a3 3 0 01-3-3V7a3 3 0 013-3h4a3 3 0 013 3v1"
          />
        </svg>
        {isOpen && <span>Logout</span>}
      </Button>
    </nav>
  )
}
