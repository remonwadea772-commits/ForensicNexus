"use client"

const cases = [
  { id: 1, name: "Incident #2024-001", device: "LAPTOP-HR", date: "2024-11-02", status: "Active" },
  { id: 2, name: "Incident #2024-002", device: "DESKTOP-JK", date: "2024-11-01", status: "Resolved" },
  { id: 3, name: "Incident #2024-003", device: "SERVER-01", date: "2024-10-31", status: "Pending" },
]

export default function CasesList() {
  return (
    <div className="space-y-2">
      {cases.map((caseItem) => (
        <div
          key={caseItem.id}
          className="flex items-center justify-between p-3 bg-background/60 border border-border/30 rounded-xl hover:bg-background/80 transition-colors cursor-pointer"
        >
          <div className="flex-1 min-w-0">
            <p className="font-medium text-foreground truncate">{caseItem.name}</p>
            <p className="text-xs text-muted-foreground">{caseItem.device}</p>
          </div>
          <div className="flex items-center gap-3">
            <span className="text-xs text-muted-foreground">{caseItem.date}</span>
            <span
              className={`text-xs px-2 py-1 rounded ${
                caseItem.status === "Active"
                  ? "bg-accent/20 text-accent"
                  : caseItem.status === "Resolved"
                  ? "bg-green-500/20 text-green-400"
                  : "bg-yellow-500/20 text-yellow-400"
              }`}
            >
              {caseItem.status}
            </span>
          </div>
        </div>
      ))}
    </div>
  )
}
