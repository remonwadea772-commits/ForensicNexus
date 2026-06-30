import { Card } from "@/components/ui/card"

export default function ReportSummary() {
  return (
    <div className="space-y-6">
      {/* Executive Summary */}
      <Card className="shadow-neumorphic bg-card/50 backdrop-blur-md border border-border/20">
        <div className="p-6 space-y-4">
          <h2 className="text-lg font-semibold text-foreground">Executive Summary</h2>
          <p className="text-sm text-foreground leading-relaxed">
            A comprehensive forensic analysis was conducted on LAPTOP-HR. The system showed signs of compromise with
            three high-risk threats identified. Immediate remediation actions were taken to isolate and neutralize
            threats.
          </p>
        </div>
      </Card>

      {/* Key Findings */}
      <Card className="shadow-neumorphic bg-card/50 backdrop-blur-md border border-border/20">
        <div className="p-6 space-y-4">
          <h2 className="text-lg font-semibold text-foreground">Key Findings</h2>
          <div className="space-y-3">
            <div className="flex gap-3">
              <span className="text-red-500 font-bold">●</span>
              <div>
                <p className="font-medium text-foreground">Malware Detected</p>
                <p className="text-sm text-muted-foreground">weird.exe and miner.exe identified as malicious</p>
              </div>
            </div>
            <div className="flex gap-3">
              <span className="text-red-500 font-bold">●</span>
              <div>
                <p className="font-medium text-foreground">Unauthorized Activity</p>
                <p className="text-sm text-muted-foreground">Suspicious network connections to blocked IP ranges</p>
              </div>
            </div>
            <div className="flex gap-3">
              <span className="text-yellow-500 font-bold">●</span>
              <div>
                <p className="font-medium text-foreground">Resource Abuse</p>
                <p className="text-sm text-muted-foreground">CPU usage spike from cryptocurrency mining processes</p>
              </div>
            </div>
          </div>
        </div>
      </Card>

      {/* Recommendations */}
      <Card className="shadow-neumorphic bg-card/50 backdrop-blur-md border border-border/20">
        <div className="p-6 space-y-4">
          <h2 className="text-lg font-semibold text-foreground">Recommendations</h2>
          <ol className="list-decimal list-inside space-y-2 text-sm text-foreground">
            <li>Isolate affected device from network until patching complete</li>
            <li>Update all software to latest security patches</li>
            <li>Reset user credentials and monitor account activity</li>
            <li>Implement enhanced endpoint detection and response (EDR)</li>
            <li>Review event logs for indicators of compromise</li>
          </ol>
        </div>
      </Card>

      {/* Timeline */}
      <Card className="shadow-neumorphic bg-card/50 backdrop-blur-md border border-border/20">
        <div className="p-6 space-y-4">
          <h2 className="text-lg font-semibold text-foreground">Timeline of Events</h2>
          <div className="space-y-4">
            {[
              { time: "2024-11-02 10:30", event: "System scan initiated" },
              { time: "2024-11-02 10:45", event: "Malware detected: weird.exe" },
              { time: "2024-11-02 10:50", event: "File quarantined" },
              { time: "2024-11-02 11:00", event: "Mining process terminated" },
              { time: "2024-11-02 11:15", event: "Report generated" },
            ].map((item, idx) => (
              <div key={idx} className="flex gap-4">
                <div className="flex flex-col items-center">
                  <div className="w-3 h-3 bg-accent rounded-full mt-1" />
                  {idx !== 4 && <div className="w-0.5 h-12 bg-border/30 mt-2" />}
                </div>
                <div>
                  <p className="text-xs font-mono text-muted-foreground">{item.time}</p>
                  <p className="text-sm text-foreground">{item.event}</p>
                </div>
              </div>
            ))}
          </div>
        </div>
      </Card>

      {/* Statistics */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <Card className="shadow-neumorphic bg-card/50 backdrop-blur-md border border-border/20 p-6">
          <p className="text-sm text-muted-foreground">Scan Duration</p>
          <p className="text-2xl font-bold text-foreground mt-1">15m 42s</p>
        </Card>
        <Card className="shadow-neumorphic bg-card/50 backdrop-blur-md border border-border/20 p-6">
          <p className="text-sm text-muted-foreground">Files Analyzed</p>
          <p className="text-2xl font-bold text-foreground mt-1">47,832</p>
        </Card>
      </div>
    </div>
  )
}
