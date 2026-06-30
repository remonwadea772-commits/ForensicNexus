"use client"

import { useState } from "react"
import { Button } from "@/components/ui/button"
import { Card } from "@/components/ui/card"
import SideNav from "@/components/layout/side-nav"
import ThreatList from "@/components/threats/threat-list"
import ThreatDetails from "@/components/threats/threat-details"

type PageType = "login" | "dashboard" | "scanning" | "threats" | "actions" | "report" | "createCase"

const threats = [
  {
    id: 1,
    name: "weird.exe",
    pid: 4402,
    risk: "High",
    cpu: "12.4%",
    memory: "45.2 MB",
    path: "C:\\Users\\Admin\\AppData\\Local\\Temp\\weird.exe",
    confidence: 96,
    reasons: ["Unsigned binary", "Rare IP connection", "Suspicious parent process"],
  },
  {
    id: 2,
    name: "svchost.exe",
    pid: 1024,
    risk: "Medium",
    cpu: "2.1%",
    memory: "8.5 MB",
    path: "C:\\Windows\\System32\\svchost.exe",
    confidence: 45,
    reasons: ["Legitimate Windows process", "Unusual network activity"],
  },
  {
    id: 3,
    name: "miner.exe",
    pid: 3812,
    risk: "High",
    cpu: "89.2%",
    memory: "234.7 MB",
    path: "C:\\Users\\Admin\\Downloads\\miner.exe",
    confidence: 98,
    reasons: ["Cryptocurrency mining detected", "High CPU usage", "Blocked IPs"],
  },
]

export default function ThreatsPage({ onNavigate }: { onNavigate: (page: PageType) => void }) {
  const [selectedThreat, setSelectedThreat] = useState(threats[0])

  return (
    <div className="min-h-screen bg-background flex">
      <SideNav onNavigate={onNavigate} />

      <div className="flex-1 p-6 overflow-auto">
        <div className="max-w-7xl mx-auto">
          {/* Header */}
          <div className="mb-6">
            <h1 className="text-3xl font-bold text-foreground">Threat Analysis</h1>
            <p className="text-muted-foreground mt-1">LAPTOP-HR - 3 threats detected</p>
          </div>

          {/* Content Grid */}
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            {/* Threats List */}
            <div className="lg:col-span-1">
              <Card className="shadow-neumorphic bg-card/50 backdrop-blur-md border border-border/20">
                <div className="p-4">
                  <h2 className="font-semibold text-foreground mb-4">Detected Threats</h2>
                  <ThreatList threats={threats} selectedId={selectedThreat.id} onSelect={setSelectedThreat} />
                </div>
              </Card>
            </div>

            {/* Threat Details */}
            <div className="lg:col-span-2 space-y-4">
              <ThreatDetails threat={selectedThreat} />

              {/* Action Buttons */}
              <Card className="shadow-neumorphic bg-card/50 backdrop-blur-md border border-border/20">
                <div className="p-6 flex flex-wrap gap-3">
                  <Button className="bg-yellow-600 hover:bg-yellow-700 text-foreground">Quarantine File</Button>
                  <Button className="bg-red-600 hover:bg-red-700 text-foreground">Terminate Process</Button>
                  <Button onClick={() => onNavigate("report")} variant="outline">
                    Generate Report
                  </Button>
                  <Button onClick={() => onNavigate("actions")} variant="outline">
                    Open Actions
                  </Button>
                </div>
              </Card>
            </div>
          </div>
        </div>
      </div>
    </div>
  )
}
