"use client"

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

interface ThreatListProps {
  threats: Threat[]
  selectedId: number
  onSelect: (threat: Threat) => void
}

export default function ThreatList({ threats, selectedId, onSelect }: ThreatListProps) {
  return (
    <div className="space-y-2">
      {threats.map((threat) => (
        <button
          key={threat.id}
          onClick={() => onSelect(threat)}
          className={`w-full text-left p-3 rounded-lg border transition-all ${
            selectedId === threat.id
              ? "bg-accent/20 border-accent/50 shadow-neumorphic"
              : "bg-background/50 border-border/20 hover:bg-background/70"
          }`}
        >
          <div className="flex items-start justify-between">
            <div className="min-w-0 flex-1">
              <p className="font-medium text-foreground text-sm truncate">{threat.name}</p>
              <p className="text-xs text-muted-foreground">PID: {threat.pid}</p>
            </div>
            <span
              className={`text-xs px-2 py-1 rounded flex-shrink-0 ${
                threat.risk === "High" ? "bg-red-500/20 text-red-400" : "bg-yellow-500/20 text-yellow-400"
              }`}
            >
              {threat.risk}
            </span>
          </div>
        </button>
      ))}
    </div>
  )
}
