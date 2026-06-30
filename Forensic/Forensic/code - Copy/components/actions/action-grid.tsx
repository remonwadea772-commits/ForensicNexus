"use client"

import { Card } from "@/components/ui/card"
import { Button } from "@/components/ui/button"
import { useState } from "react"

const actions = [
  {
    id: 1,
    name: "Quarantine",
    description: "Isolate the file in quarantine storage",
    icon: "🔒",
  },
  {
    id: 2,
    name: "Terminate",
    description: "Stop the malicious process immediately",
    icon: "⛔",
  },
  {
    id: 3,
    name: "Memory Dump",
    description: "Collect process memory for analysis",
    icon: "💾",
  },
  {
    id: 4,
    name: "Block IP",
    description: "Add IP address to firewall blocklist",
    icon: "🚫",
  },
]

export default function ActionGrid({ onApply }: { onApply: (action: string) => void }) {
  const [loading, setLoading] = useState<number | null>(null)

  const handleApply = async (actionId: number, actionName: string) => {
    setLoading(actionId)
    setTimeout(() => {
      onApply(actionName)
      setLoading(null)
    }, 1000)
  }

  return (
    <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
      {actions.map((action) => (
        <Card
          key={action.id}
          className="shadow-neumorphic bg-card/60 backdrop-blur-md border border-border/30 rounded-2xl"
        >
          <div className="p-6 space-y-4">
            <div className="flex items-start justify-between">
              <div>
                <div className="text-3xl mb-2">{action.icon}</div>
                <h3 className="font-semibold text-foreground">{action.name}</h3>
                <p className="text-sm text-muted-foreground mt-1">{action.description}</p>
              </div>
            </div>
            <Button
              onClick={() => handleApply(action.id, action.name)}
              disabled={loading === action.id}
              className="w-full btn-primary"
            >
              {loading === action.id ? "Applying..." : "Apply"}
            </Button>
          </div>
        </Card>
      ))}
    </div>
  )
}
