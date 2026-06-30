interface LogEntry {
  id: number
  action: string
  status: string
  time: string
}

export default function ExecutionLog({ logs }: { logs: LogEntry[] }) {
  return (
    <div className="space-y-3">
      {logs.length === 0 ? (
        <p className="text-sm text-muted-foreground text-center py-8">
          No actions executed yet
        </p>
      ) : (
        logs.map((log) => (
          <div
            key={log.id}
            className="flex items-center justify-between p-3 bg-background/60 border border-border/30 rounded-xl"
          >
            <div className="flex items-center gap-3">
              <div
                className={`w-2 h-2 rounded-full ${
                  log.status === "Success"
                    ? "bg-green-500"
                    : log.status === "Pending"
                    ? "bg-yellow-500"
                    : "bg-red-500"
                }`}
              />
              <div>
                <p className="text-sm font-medium text-foreground">{log.action}</p>
                <p className="text-xs text-muted-foreground">{log.time}</p>
              </div>
            </div>
            <span
              className={`text-xs px-2 py-1 rounded ${
                log.status === "Success"
                  ? "bg-green-500/20 text-green-400"
                  : log.status === "Pending"
                  ? "bg-yellow-500/20 text-yellow-400"
                  : "bg-red-500/20 text-red-400"
              }`}
            >
              {log.status}
            </span>
          </div>
        ))
      )}
    </div>
  )
}
