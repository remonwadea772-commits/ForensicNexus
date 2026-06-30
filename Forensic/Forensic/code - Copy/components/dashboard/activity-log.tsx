"use client"

const activities = [
  { id: 1, action: "System scan completed", device: "LAPTOP-HR", time: "2 min ago", icon: "✓" },
  { id: 2, action: "Threat detected: weird.exe", device: "LAPTOP-HR", time: "5 min ago", icon: "⚠️" },
  { id: 3, action: "File quarantined", device: "DESKTOP-JK", time: "1 hour ago", icon: "🔒" },
  { id: 4, action: "IP blocked: 192.168.x.x", device: "SERVER-01", time: "3 hours ago", icon: "🚫" },
]

export default function ActivityLog() {
  return (
    <div className="space-y-3">
      {activities.map((activity) => (
        <div key={activity.id} className="flex gap-3 pb-3 border-b border-border/20 last:border-0">
          <div className="flex-shrink-0 w-8 h-8 bg-primary/20 rounded-full flex items-center justify-center text-sm">
            {activity.icon}
          </div>
          <div className="flex-1 min-w-0">
            <p className="text-sm text-foreground">{activity.action}</p>
            <p className="text-xs text-muted-foreground">
              {activity.device} • {activity.time}
            </p>
          </div>
        </div>
      ))}
    </div>
  )
}
