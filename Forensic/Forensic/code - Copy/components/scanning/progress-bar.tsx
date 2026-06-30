interface ProgressBarProps {
  progress: number
}

export default function ProgressBar({ progress }: ProgressBarProps) {
  return (
    <div className="w-full bg-[#031A1A]/80 border border-[rgba(0,209,193,0.18)] rounded-full h-3 overflow-hidden shadow-inner">
      <div
        className="h-full bg-gradient-to-r from-[#00D1C1] to-[#19E6D2] transition-all duration-700 ease-out rounded-full shadow-[0_0_16px_rgba(0,209,193,0.28)]"
        style={{ width: `${progress}%` }}
      />
    </div>
  )
}
