import React, { useState } from "react";
import { useGetScanStats, useCreateScan, useListScans } from "@workspace/api-client-react";
import { useLocation, Link } from "wouter";
import { Activity, ShieldAlert, Target, Crosshair, Loader2, ServerCrash, AlertTriangle } from "lucide-react";

export default function Home() {
  const { data: stats, isLoading: statsLoading } = useGetScanStats();
  const { data: scans, isLoading: scansLoading } = useListScans();
  const createScan = useCreateScan();
  const [, setLocation] = useLocation();
  const [url, setUrl] = useState("");

  const handleScan = (e: React.FormEvent) => {
    e.preventDefault();
    if (!url) return;
    let targetUrl = url;
    if (!targetUrl.startsWith("http")) {
      targetUrl = `https://${targetUrl}`;
    }
    createScan.mutate({ data: { url: targetUrl } }, {
      onSuccess: (scan) => {
        setLocation(`/scans/${scan.id}`);
      }
    });
  };

  return (
    <div className="p-8 max-w-7xl mx-auto space-y-8 animate-in fade-in duration-500">
      <div className="border-b border-border pb-6">
        <h1 className="text-3xl font-bold font-mono tracking-tight text-foreground flex items-center gap-3">
          <Activity className="w-8 h-8 text-primary" />
          DASHBOARD_
        </h1>
        <p className="text-muted-foreground mt-2 font-mono">Overview of recent security operations and aggregate vulnerability metrics.</p>
      </div>

      {statsLoading ? (
        <div className="grid grid-cols-1 md:grid-cols-4 gap-4 animate-pulse">
          {[1,2,3,4].map(i => <div key={i} className="h-32 bg-card rounded-md border border-border"></div>)}
        </div>
      ) : stats && (
        <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
          <div className="p-6 bg-card border border-border rounded-md hover:border-primary/50 transition-colors">
            <div className="text-muted-foreground font-mono text-sm uppercase mb-2 flex items-center gap-2">
              <Target className="w-4 h-4" /> Total Scans
            </div>
            <div className="text-4xl font-mono text-foreground">{stats.totalScans}</div>
          </div>
          <div className="p-6 bg-card border border-border rounded-md hover:border-primary/50 transition-colors">
            <div className="text-muted-foreground font-mono text-sm uppercase mb-2 flex items-center gap-2">
              <ShieldAlert className="w-4 h-4" /> Avg Risk Score
            </div>
            <div className={`text-4xl font-mono ${stats.avgRiskScore > 60 ? 'text-destructive' : stats.avgRiskScore > 30 ? 'text-amber-500' : 'text-primary'}`}>
              {stats.avgRiskScore.toFixed(1)}
            </div>
          </div>
          <div className="p-6 bg-card border border-destructive/20 rounded-md hover:border-destructive/50 transition-colors relative overflow-hidden">
            <div className="absolute top-0 right-0 p-4 opacity-10">
              <ServerCrash className="w-16 h-16 text-destructive" />
            </div>
            <div className="text-destructive font-mono text-sm uppercase mb-2 flex items-center gap-2 relative z-10">
              <AlertTriangle className="w-4 h-4" /> Critical Findings
            </div>
            <div className="text-4xl font-mono text-destructive relative z-10">{stats.criticalCount}</div>
          </div>
          <div className="p-6 bg-card border border-orange-500/20 rounded-md hover:border-orange-500/50 transition-colors relative overflow-hidden">
            <div className="absolute top-0 right-0 p-4 opacity-10">
              <ShieldAlert className="w-16 h-16 text-orange-500" />
            </div>
            <div className="text-orange-500 font-mono text-sm uppercase mb-2 relative z-10 flex items-center gap-2">
              <AlertTriangle className="w-4 h-4" /> High Findings
            </div>
            <div className="text-4xl font-mono text-orange-500 relative z-10">{stats.highCount}</div>
          </div>
        </div>
      )}

      <div className="p-8 bg-card border border-border rounded-md shadow-2xl relative overflow-hidden">
        <div className="absolute top-0 left-0 w-full h-1 bg-gradient-to-r from-transparent via-primary to-transparent opacity-50"></div>
        <h2 className="text-xl font-mono mb-4 flex items-center gap-2">
          <span className="text-primary">{">"}</span> LAUNCH_NEW_SCAN
        </h2>
        <form onSubmit={handleScan} className="flex flex-col sm:flex-row gap-4">
          <input
            type="text"
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            placeholder="https://example.com"
            className="flex-1 bg-background border border-border rounded-md px-4 py-3 font-mono text-lg focus:outline-none focus:border-primary focus:ring-1 focus:ring-primary transition-all placeholder:text-muted-foreground"
          />
          <button
            type="submit"
            disabled={createScan.isPending || !url}
            className="bg-primary text-primary-foreground hover:bg-primary/90 px-8 py-3 rounded-md font-mono font-bold uppercase tracking-wider flex items-center justify-center gap-2 disabled:opacity-50 transition-colors whitespace-nowrap"
          >
            {createScan.isPending ? <Loader2 className="w-5 h-5 animate-spin" /> : <Crosshair className="w-5 h-5" />}
            Engage Scanner
          </button>
        </form>
      </div>

      <div>
        <div className="flex items-center justify-between border-b border-border pb-2 mb-4 mt-12">
          <h2 className="text-xl font-mono text-muted-foreground">RECENT_OPERATIONS</h2>
          <Link href="/scans" className="text-sm font-mono text-primary hover:underline">View All {"->"}</Link>
        </div>
        <div className="bg-card border border-border rounded-md overflow-hidden">
          <table className="w-full text-left font-mono text-sm">
            <thead className="bg-secondary/50 text-muted-foreground border-b border-border">
              <tr>
                <th className="px-6 py-3 font-medium">TARGET</th>
                <th className="px-6 py-3 font-medium">STATUS</th>
                <th className="px-6 py-3 font-medium">RISK</th>
                <th className="px-6 py-3 font-medium">FINDINGS</th>
                <th className="px-6 py-3 font-medium">TIMESTAMP</th>
                <th className="px-6 py-3 font-medium text-right">ACTION</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border">
              {scansLoading && <tr><td colSpan={6} className="px-6 py-8 text-center text-muted-foreground">Loading operations...</td></tr>}
              {scans?.slice(0, 5).map(scan => (
                <tr key={scan.id} className="hover:bg-secondary/30 transition-colors group">
                  <td className="px-6 py-4 truncate max-w-[250px] text-foreground">{scan.url}</td>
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
                      View
                    </Link>
                  </td>
                </tr>
              ))}
              {!scansLoading && scans?.length === 0 && (
                <tr>
                  <td colSpan={6} className="px-6 py-12 text-center text-muted-foreground border-dashed border-2 border-border m-4">
                    No recent operations found. Launch a scan above.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
