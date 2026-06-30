interface Threat {
  id: number
  name: string
  pid: number
  risk: string
  cpu: string
  memory: string
  path: string
  confidence: number
  reasons: string[]
}

import { Card } from "@/components/ui/card"

export default function ThreatDetails({ threat }: { threat: Threat }) {
  return (
    <Card className="shadow-neumorphic bg-card/50 backdrop-blur-md border border-border/20">
      <div className="p-6 space-y-6">
        {/* Header */}
        <div className="flex items-start justify-between border-b border-border/20 pb-4">
          <div>
            <h2 className="text-2xl font-bold text-foreground">{threat.name}</h2>
            <p className="text-sm text-muted-foreground mt-1">Process ID: {threat.pid}</p>
          </div>
          <span
            className={`px-4 py-2 rounded-lg font-medium ${
              threat.risk === "High" ? "bg-red-500/20 text-red-400" : "bg-yellow-500/20 text-yellow-400"
            }`}
          >
            {threat.risk} Risk
          </span>
        </div>

        {/* Metrics */}
        <div className="grid grid-cols-3 gap-4">
          <div className="bg-background/50 border border-border/20 rounded-lg p-4">
            <p className="text-xs text-muted-foreground">CPU Usage</p>
            <p className="text-lg font-mono text-accent mt-1">{threat.cpu}</p>
          </div>
          <div className="bg-background/50 border border-border/20 rounded-lg p-4">
            <p className="text-xs text-muted-foreground">Memory</p>
            <p className="text-lg font-mono text-accent mt-1">{threat.memory}</p>
          </div>
          <div className="bg-background/50 border border-border/20 rounded-lg p-4">
            <p className="text-xs text-muted-foreground">Confidence</p>
            <p className="text-lg font-mono text-accent mt-1">{threat.confidence}%</p>
          </div>
        </div>

        {/* File Path */}
        <div>
          <p className="text-sm text-muted-foreground mb-2">File Path</p>
          <p className="text-sm bg-background/50 border border-border/20 rounded-lg p-3 font-mono text-foreground break-all">
            {threat.path}
          </p>
        </div>

        {/* Reasons */}
        <div>
          <p className="text-sm text-muted-foreground mb-3">Detection Reasons</p>
          <div className="space-y-2">
            {threat.reasons.map((reason, idx) => (
              <div
                key={idx}
                className="flex items-start gap-2 p-3 bg-destructive/10 border border-destructive/20 rounded-lg"
              >
                <span className="text-destructive mt-1">●</span>
                <span className="text-sm text-foreground">{reason}</span>
              </div>
            ))}
          </div>
        </div>
      </div>
    </Card>
  )
}
