"use client"
import { Button } from "@/components/ui/button"
import { Card } from "@/components/ui/card"
import SideNav from "@/components/layout/side-nav"
import StatCard from "@/components/dashboard/stat-card"
import CasesList from "@/components/dashboard/cases-list"
import ActivityLog from "@/components/dashboard/activity-log"

type PageType =
  | "login"
  | "register"
  | "ai-investigator"
  | "scanning"
  | "forensic-dashboard"
  | "report"
  | "case-management"
  | "dashboard"
  | "threats"
  | "actions"
  | "createCase"


export default function DashboardPage({ onNavigate }: { onNavigate: (page: PageType) => void }) {
  return (
    <div className="min-h-screen flex">
      <SideNav onNavigate={onNavigate} />

      <div className="flex-1 p-6 overflow-auto">
        <div className="max-w-7xl mx-auto space-y-6">
          
          {/* Header */}
          <div className="flex justify-between items-center">
            <div>
              <h1 className="text-3xl font-bold text-foreground">Dashboard</h1>
              <p className="text-muted-foreground mt-1">Welcome back, Security Analyst</p>
            </div>

           
            <Button
              onClick={() => onNavigate("case-management")}
              className="bg-gradient-to-r from-accent to-primary hover:from-accent/90 hover:to-primary/90 text-background"
            >
              View History Cases
            </Button>
          </div>

          {/* Stats Grid */}
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <StatCard icon="📱" label="Devices" value="3" trend="Active" />
            <StatCard icon="🔍" label="Active Scans" value="1" trend="Running" />
            <StatCard icon="⚠️" label="Threats Detected" value="7" trend="High Risk" />
          </div>

          {/* Main Content Grid */}
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">

            {/* Recent Activity */}
            <div className="lg:col-span-2">
              <Card className="shadow-neumorphic bg-card/50 backdrop-blur-md border border-border/20">
                <div className="p-6">
                  <h2 className="text-lg font-semibold text-foreground mb-4">Recent Activity</h2>
                  <ActivityLog />
                </div>
              </Card>
            </div>

            {/* Quick Actions */}
            <Card className="shadow-neumorphic bg-card/50 backdrop-blur-md border border-border/20">
              <div className="p-6">
                <h2 className="text-lg font-semibold text-foreground mb-4">Quick Actions</h2>
                <div className="space-y-2">
                  <Button
                    onClick={() => onNavigate("scanning")}
                    className="w-full justify-start bg-secondary/50 hover:bg-secondary/70 text-foreground"
                  >
                    Scan My System
                  </Button>

                  <Button
                    onClick={() => onNavigate("case-management")}
                    variant="outline"
                    className="w-full justify-start hover:bg-accent/10"
                  >
                    View All Cases
                  </Button>

                  <Button
                    onClick={() => onNavigate("report")}
                    variant="outline"
                    className="w-full justify-start hover:bg-accent/10"
                  >
                    Generate Report
                  </Button>
                </div>
              </div>
            </Card>
          </div>

          {/* Cases Section */}
          <Card className="shadow-neumorphic bg-card/50 backdrop-blur-md border border-border/20">
            <div className="p-6">
              <h2 className="text-lg font-semibold text-foreground mb-4">Previous Cases</h2>
              <CasesList />
            </div>
          </Card>
        </div>
      </div>
    </div>
  )
}
