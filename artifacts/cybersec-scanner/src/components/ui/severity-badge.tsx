import React from "react";

export function SeverityBadge({ severity }: { severity: string }) {
  const colors: Record<string, string> = {
    critical: "bg-destructive/10 text-destructive border-destructive/30",
    high: "bg-orange-500/10 text-orange-500 border-orange-500/30",
    medium: "bg-amber-500/10 text-amber-500 border-amber-500/30",
    low: "bg-blue-500/10 text-blue-500 border-blue-500/30",
    info: "bg-gray-500/10 text-gray-400 border-gray-500/30",
  };

  const className = colors[severity.toLowerCase()] || colors.info;

  return (
    <span className={`px-2 py-0.5 rounded-sm text-xs font-mono font-medium border uppercase tracking-wider ${className}`}>
      {severity}
    </span>
  );
}
