import React from "react";
import { useListScans } from "@workspace/api-client-react";
import { Link } from "wouter";
import { History, Search, Crosshair } from "lucide-react";

export default function Scans() {
  const { data: scans, isLoading } = useListScans();

  return (
    <div className="p-8 max-w-7xl mx-auto space-y-6 animate-in fade-in duration-500">
      <div className="border-b border-border pb-6 flex items-center justify-between">
        <div>
          <h1 className="text-3xl font-bold font-mono tracking-tight text-foreground flex items-center gap-3">
            <History className="w-8 h-8 text-primary" />
            SCAN_HISTORY_
          </h1>
          <p className="text-muted-foreground mt-2 font-mono">Full log of all previous security scanning operations.</p>
        </div>
        <Link href="/">
          <span className="bg-primary/10 text-primary border border-primary/20 hover:bg-primary/20 px-4 py-2 rounded-md font-mono font-medium text-sm transition-colors flex items-center gap-2 cursor-pointer uppercase tracking-wider">
            <Crosshair className="w-4 h-4" /> New Scan
          </span>
        </Link>
      </div>

      <div className="bg-card border border-border rounded-md shadow-sm overflow-hidden">
        <div className="p-4 border-b border-border bg-secondary/30 flex items-center justify-between">
          <div className="flex items-center gap-2 text-muted-foreground font-mono text-sm">
            <Search className="w-4 h-4" />
            <input 
              type="text" 
              placeholder="Filter by target URL..." 
              className="bg-transparent border-none focus:outline-none focus:ring-0 text-foreground w-64 placeholder:text-muted-foreground/50"
            />
          </div>
          <div className="text-xs font-mono text-muted-foreground">
            {scans?.length || 0} RECORDS FOUND
          </div>
        </div>
        <table className="w-full text-left font-mono text-sm">
          <thead className="bg-secondary/50 text-muted-foreground">
            <tr>
              <th className="px-6 py-3 font-medium">TARGET</th>
              <th className="px-6 py-3 font-medium">STATUS</th>
              <th className="px-6 py-3 font-medium">RISK SCORE</th>
              <th className="px-6 py-3 font-medium">FINDINGS</th>
              <th className="px-6 py-3 font-medium">DATE STARTED</th>
              <th className="px-6 py-3 font-medium text-right">ACTION</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-border">
            {isLoading && (
              <tr>
                <td colSpan={6} className="px-6 py-12 text-center text-muted-foreground animate-pulse">
                  Querying database...
                </td>
              </tr>
            )}
            {scans?.map(scan => (
              <tr key={scan.id} className="hover:bg-secondary/30 transition-colors group">
                <td className="px-6 py-4 truncate max-w-[300px] text-foreground font-medium">{scan.url}</td>
                <td className="px-6 py-4">
                  <span className={`px-2 py-0.5 rounded-sm text-xs border ${scan.status === 'completed' ? 'bg-primary/10 text-primary border-primary/20' : scan.status === 'failed' ? 'bg-destructive/10 text-destructive border-destructive/20' : scan.status === 'cancelled' ? 'bg-muted text-muted-foreground border-border' : 'bg-blue-500/10 text-blue-500 border-blue-500/20'} uppercase tracking-wider`}>
                    {scan.status}
                  </span>
                </td>
                <td className="px-6 py-4">
                  <span className={scan.riskScore > 60 ? 'text-destructive font-bold' : scan.riskScore > 30 ? 'text-orange-500 font-bold' : 'text-primary'}>
                    {scan.riskScore}
                  </span>
                </td>
                <td className="px-6 py-4 text-foreground">{scan.findingsCount}</td>
                <td className="px-6 py-4 text-muted-foreground">{new Date(scan.createdAt).toLocaleString()}</td>
                <td className="px-6 py-4 text-right">
                  <Link href={`/scans/${scan.id}`} className="text-primary hover:text-primary/80 opacity-0 group-hover:opacity-100 transition-opacity uppercase text-xs tracking-wider border border-primary/30 px-3 py-1.5 rounded-sm hover:bg-primary/10">
                    Analyze
                  </Link>
                </td>
              </tr>
            ))}
            {!isLoading && scans?.length === 0 && (
              <tr>
                <td colSpan={6} className="px-6 py-16 text-center">
                  <div className="flex flex-col items-center justify-center gap-4 text-muted-foreground">
                    <History className="w-12 h-12 opacity-20" />
                    <p className="font-mono">No operations log found.</p>
                    <Link href="/">
                      <button className="bg-primary text-primary-foreground hover:bg-primary/90 px-6 py-2 rounded-md font-mono font-bold uppercase tracking-wider text-sm">
                        Start First Scan
                      </button>
                    </Link>
                  </div>
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
