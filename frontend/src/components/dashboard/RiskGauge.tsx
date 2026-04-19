import React from 'react'

interface Props {
  score: number
}

export default function RiskGauge({ score }: Props) {
  const clamped = Math.min(100, Math.max(0, score))
  const color = clamped >= 70 ? '#ef4444' : clamped >= 40 ? '#f97316' : '#22c55e'
  const label = clamped >= 70 ? 'CRITICAL RISK' : clamped >= 40 ? 'HIGH RISK' : 'LOW RISK'

  const radius = 70
  const circumference = Math.PI * radius
  const offset = circumference - (clamped / 100) * circumference

  return (
    <div className="flex flex-col items-center">
      <svg width="180" height="100" viewBox="0 0 180 100">
        {/* Background arc */}
        <path
          d="M 10 90 A 80 80 0 0 1 170 90"
          fill="none"
          stroke="#1e293b"
          strokeWidth="16"
          strokeLinecap="round"
        />
        {/* Score arc */}
        <path
          d="M 10 90 A 80 80 0 0 1 170 90"
          fill="none"
          stroke={color}
          strokeWidth="16"
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={offset}
          style={{ transition: 'stroke-dashoffset 1s ease' }}
        />
        {/* Score text */}
        <text x="90" y="80" textAnchor="middle" fill="white" fontSize="28" fontWeight="bold">
          {Math.round(clamped)}
        </text>
        <text x="90" y="95" textAnchor="middle" fill="#64748b" fontSize="10">
          /100
        </text>
      </svg>
      <span className="text-xs font-semibold mt-1" style={{ color }}>{label}</span>
    </div>
  )
}
