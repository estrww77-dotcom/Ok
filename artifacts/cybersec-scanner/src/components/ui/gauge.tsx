import React from 'react';

export function Gauge({ score, size = 160, strokeWidth = 12 }: { score: number, size?: number, strokeWidth?: number }) {
  const radius = (size - strokeWidth) / 2;
  const circumference = radius * 2 * Math.PI;
  const offset = circumference - (score / 100) * circumference;

  let color = "text-primary";
  if (score > 30) color = "text-amber-500";
  if (score > 60) color = "text-orange-500";
  if (score > 80) color = "text-destructive";

  return (
    <div className="relative flex items-center justify-center" style={{ width: size, height: size }}>
      <svg className="transform -rotate-90 w-full h-full">
        <circle
          className="text-secondary stroke-current"
          strokeWidth={strokeWidth}
          fill="transparent"
          r={radius}
          cx={size / 2}
          cy={size / 2}
        />
        <circle
          className={`${color} stroke-current transition-all duration-1000 ease-out`}
          strokeWidth={strokeWidth}
          strokeDasharray={circumference}
          strokeDashoffset={offset}
          strokeLinecap="round"
          fill="transparent"
          r={radius}
          cx={size / 2}
          cy={size / 2}
        />
      </svg>
      <div className="absolute flex flex-col items-center justify-center">
        <span className={`text-4xl font-mono font-bold ${color}`}>{Math.round(score)}</span>
        <span className="text-xs font-mono text-muted-foreground mt-1">RISK</span>
      </div>
    </div>
  );
}
