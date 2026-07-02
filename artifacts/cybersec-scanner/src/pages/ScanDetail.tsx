import React, { useMemo } from "react";
import { useGetScan, getGetScanQueryKey, useCancelScan } from "@workspace/api-client-react";
import { useParams, Link } from "wouter";
import { Gauge } from "@/components/ui/gauge";
import { SeverityBadge } from "@/components/ui/severity-badge";
import { AlertCircle, Target, Clock, ShieldCheck, Bug, TerminalSquare, RefreshCw, XCircle, ArrowLeft } from "lucide-react";
import { useQueryClient } from "@tanstack/react-query";

export default function ScanDetail() {
  const { id } = useParams<{ id: string }>();
  const scanId = parseInt(id, 10);
  const queryClient = useQueryClient();

  const { data: scan, isLoading } = useGetScan(scanId, {
    query: {
      enabled: !!scanId,
      queryKey: getGetScanQueryKey(scanId),
      refetchInterval: (query) => {
        const state = query.state.data;
        if (state && (state.status === 'running' || state.status === 'pending')) {
          return 2000;
        }
        return false;
      }
    }
  });

  const cancelScan = useCancelScan();

  const handleCancel = () => {
    cancelScan.mutate({ scanId }, {
      onSuccess: () => {
        queryClient.invalidateQueries({ queryKey: getGetScanQueryKey(scanId) });
      }
    });
  };

  const sortedFindings = useMemo(() => {
    if (!scan?.findings) return [];
    const severityWeight: Record<string, number> = {
      critical: 4, high: 3, medium: 2, low: 1, info: 0
    };
    return [...scan.findings].sort((a, b) => {
      return severityWeight[b.severity] - severityWeight[a.severity];
    });
  }, [scan?.findings]);

  if (isLoading) {
    return (
      <div className="p-8 max-w-5xl mx-auto flex flex-col items-center justify-center min-h-[50vh] space-y-4">
        <RefreshCw className="w-12 h-12 text-primary animate-spin" />
        <p className="font-mono text-muted-foreground uppercase tracking-widest">Accessing records...</p>
      </div>
    );
  }

  if (!scan) {
    return (
      <div className="p-8 max-w-5xl mx-auto">
        <div className="bg-destructive/10 border border-destructive/20 text-destructive p-6 rounded-md font-mono flex items-center gap-3">
          <AlertCircle className="w-6 h-6" />
          <span>Operation record not found.</span>
        </div>
      </div>
    );
  }

  const isRunning = scan.status === 'pending' || scan.status === 'running';

  return (
    <div className="p-8 max-w-6xl mx-auto space-y-8 animate-in fade-in duration-500">
      <div className="flex items-center gap-2 text-muted-foreground font-mono text-sm mb-4">
        <Link href="/scans" className="hover:text-primary transition-colors flex items-center gap-1">
          <ArrowLeft className="w-4 h-4" /> Log
        </Link>
        <span>/</span>
        <span className="text-foreground">OP-{scan.id.toString().padStart(4, '0')}</span>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2 space-y-6">
          <div className="bg-card border border-border p-6 rounded-md shadow-sm">
            <div className="flex items-start justify-between border-b border-border pb-4 mb-4">
              <div>
                <h1 className="text-2xl font-bold font-mono tracking-tight text-foreground flex items-center gap-2">
                  <Target className="w-6 h-6 text-primary" />
                  {scan.url}
                </h1>
                <div className="flex items-center gap-4 mt-3">
                  <span className={`px-2 py-0.5 rounded-sm text-xs border font-mono ${scan.status === 'completed' ? 'bg-primary/10 text-primary border-primary/20' : scan.status === 'failed' ? 'bg-destructive/10 text-destructive border-destructive/20' : scan.status === 'cancelled' ? 'bg-muted text-muted-foreground border-border' : 'bg-blue-500/10 text-blue-500 border-blue-500/20'} uppercase tracking-wider flex items-center gap-2`}>
                    {isRunning && <RefreshCw className="w-3 h-3 animate-spin" />}
                    {scan.status}
                  </span>
                  <span className="text-xs font-mono text-muted-foreground flex items-center gap-1">
                    <Clock className="w-3 h-3" />
                    {new Date(scan.createdAt).toLocaleString()}
                  </span>
                </div>
              </div>
              {isRunning && (
                <button 
                  onClick={handleCancel}
                  disabled={cancelScan.isPending}
                  className="bg-destructive/10 text-destructive hover:bg-destructive/20 border border-destructive/20 px-4 py-2 rounded-sm font-mono text-xs uppercase tracking-wider flex items-center gap-2 transition-colors"
                >
                  <XCircle className="w-4 h-4" /> Abort
                </button>
              )}
            </div>

            {isRunning ? (
              <div className="bg-black/50 border border-border rounded-md p-4 font-mono text-sm h-48 overflow-hidden relative">
                <div className="text-primary opacity-80 mb-2">{">"} INITIATING SEQUENCE...</div>
                <div className="text-primary opacity-80 mb-2">{">"} RESOLVING TARGET {scan.url}</div>
                <div className="text-primary opacity-80 mb-2">{">"} RUNNING PAYLOAD INJECTION MODULES...</div>
                <div className="text-primary opacity-80 animate-pulse">{">"} AWAITING RESPONSES_</div>
                <div className="absolute bottom-0 left-0 w-full h-1 bg-secondary">
                  <div className="h-full bg-primary animate-[pulse_2s_ease-in-out_infinite]" style={{ width: '60%' }}></div>
                </div>
              </div>
            ) : scan.errorMessage ? (
              <div className="bg-destructive/10 border border-destructive/20 text-destructive p-4 rounded-md font-mono text-sm flex items-start gap-3">
                <AlertCircle className="w-5 h-5 shrink-0 mt-0.5" />
                <div>
                  <div className="font-bold mb-1">SCAN_FAILED</div>
                  <div>{scan.errorMessage}</div>
                </div>
              </div>
            ) : (
              <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                <div className="bg-secondary/30 p-4 rounded-md border border-border">
                  <div className="text-xs font-mono text-muted-foreground mb-1 uppercase">Total Findings</div>
                  <div className="text-2xl font-mono text-foreground">{scan.findingsCount}</div>
                </div>
                <div className="bg-destructive/10 p-4 rounded-md border border-destructive/20">
                  <div className="text-xs font-mono text-destructive mb-1 uppercase">Critical</div>
                  <div className="text-2xl font-mono text-destructive">{scan.findings.filter(f => f.severity === 'critical').length}</div>
                </div>
                <div className="bg-orange-500/10 p-4 rounded-md border border-orange-500/20">
                  <div className="text-xs font-mono text-orange-500 mb-1 uppercase">High</div>
                  <div className="text-2xl font-mono text-orange-500">{scan.findings.filter(f => f.severity === 'high').length}</div>
                </div>
                <div className="bg-amber-500/10 p-4 rounded-md border border-amber-500/20">
                  <div className="text-xs font-mono text-amber-500 mb-1 uppercase">Medium</div>
                  <div className="text-2xl font-mono text-amber-500">{scan.findings.filter(f => f.severity === 'medium').length}</div>
                </div>
              </div>
            )}
          </div>
        </div>

        <div className="bg-card border border-border p-6 rounded-md shadow-sm flex flex-col items-center justify-center">
          <h3 className="font-mono text-sm text-muted-foreground uppercase tracking-wider mb-6 w-full border-b border-border pb-2 text-left">Threat Level</h3>
          {isRunning ? (
            <div className="w-[160px] h-[160px] flex items-center justify-center border-4 border-dashed border-secondary rounded-full animate-[spin_10s_linear_infinite]">
              <span className="font-mono text-muted-foreground animate-[spin_10s_linear_infinite_reverse] text-xs">ANALYZING</span>
            </div>
          ) : (
            <Gauge score={scan.riskScore} />
          )}
          
          <div className="mt-6 text-center">
            {scan.riskScore === 0 && !isRunning && (
              <span className="text-primary font-mono text-sm flex items-center gap-2 justify-center bg-primary/10 px-3 py-1.5 rounded-sm border border-primary/20">
                <ShieldCheck className="w-4 h-4" /> NO MAJOR VULNERABILITIES
              </span>
            )}
          </div>
        </div>
      </div>

      {!isRunning && sortedFindings.length > 0 && (
        <div className="space-y-4">
          <h2 className="text-xl font-mono mb-4 text-foreground flex items-center gap-2 border-b border-border pb-2">
            <Bug className="w-5 h-5 text-primary" /> VULNERABILITY_REPORT
          </h2>
          
          <div className="space-y-4">
            {sortedFindings.map((finding) => (
              <div key={finding.id} className="bg-card border border-border rounded-md overflow-hidden shadow-sm">
                <div className="bg-secondary/40 px-6 py-3 border-b border-border flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                  <div className="flex items-center gap-3">
                    <SeverityBadge severity={finding.severity} />
                    <span className="font-mono font-bold text-foreground text-sm uppercase">{finding.title}</span>
                  </div>
                  <div className="flex items-center gap-4 text-xs font-mono text-muted-foreground">
                    <span className="bg-background px-2 py-1 rounded-sm border border-border">{finding.checkType}</span>
                    {finding.cvssScore && (
                      <span className="flex items-center gap-1">CVSS: <span className="text-foreground">{finding.cvssScore}</span></span>
                    )}
                  </div>
                </div>
                <div className="p-6 space-y-6">
                  <div>
                    <h4 className="text-xs font-mono text-muted-foreground uppercase tracking-wider mb-2">Description</h4>
                    <p className="text-sm text-foreground leading-relaxed">{finding.description}</p>
                  </div>
                  
                  {finding.evidence && (
                    <div>
                      <h4 className="text-xs font-mono text-muted-foreground uppercase tracking-wider mb-2 flex items-center gap-2">
                        <TerminalSquare className="w-4 h-4" /> Evidence
                      </h4>
                      <pre className="bg-[#050508] p-4 rounded-md border border-border/50 text-xs font-mono text-primary/80 overflow-x-auto">
                        <code>{finding.evidence}</code>
                      </pre>
                    </div>
                  )}
                  
                  <div className="bg-primary/5 border border-primary/20 p-4 rounded-md">
                    <h4 className="text-xs font-mono text-primary uppercase tracking-wider mb-2">Recommendation</h4>
                    <p className="text-sm text-foreground/90">{finding.recommendation}</p>
                  </div>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
