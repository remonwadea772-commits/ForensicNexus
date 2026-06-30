import { Card } from "@/components/ui/card"

interface StatCardProps {
  icon: string
  label: string
  value: string
  trend: string
}

export default function StatCard({ icon, label, value, trend }: StatCardProps) {
  return (
    <Card className="shadow-neumorphic bg-card/60 backdrop-blur-md border border-border/30 rounded-2xl p-6">
      <div className="flex items-start justify-between">
        <div className="space-y-2">
          <p className="text-sm text-muted-foreground">{label}</p>
          <p className="text-2xl font-bold text-foreground">{value}</p>
          <p className="text-xs text-accent">{trend}</p>
        </div>
        <div className="text-3xl">{icon}</div>
      </div>
    </Card>
  )
}
