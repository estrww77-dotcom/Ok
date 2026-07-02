import React, { useEffect, useRef, useState, useCallback } from "react";
import { X, Square, Zap, AlertTriangle, CheckCircle2, XCircle, Loader2, Copy } from "lucide-react";

interface AttackRecord {
  id: number;
  status: "running" | "completed" | "failed" | "aborted";
  output: string;
  summary?: string;
  successPayload?: string;
  exfiltratedData?: string;
  startedAt: string;
  completedAt?: string;
}

interface AttackConsoleProps {
  attackId: number;
  checkType: string;
  targetUrl: string;
  onClose: () => void;
}

const API_BASE = import.meta.env.BASE_URL?.replace(/\/$/, "") ?? "";

function colorize(line: string): React.ReactNode {
  if (line.startsWith("[!]")) return <span className="text-red-400">{line}</span>;
  if (line.startsWith("[+]")) return <span className="text-green-400">{line}</span>;
  if (line.startsWith("[-]")) return <span className="text-zinc-500">{line}</span>;
  if (line.startsWith("[*]")) return <span className="text-blue-400">{line}</span>;
  if (line.startsWith("[>]")) return <span className="text-yellow-400">{line}</span>;
  if (line.startsWith("[<]")) return <span className="text-cyan-400">{line}</span>;
  if (line.startsWith("[~]")) return <span className="text-orange-400">{line}</span>;
  if (line.startsWith("[ERROR]")) return <span className="text-red-500 font-bold">{line}</span>;
  if (line.startsWith("═") || line.startsWith("─")) return <span className="text-zinc-600">{line}</span>;
  if (line.startsWith("STATUS:")) return <span className="text-primary font-bold">{line}</span>;
  if (line.startsWith("SUMMARY:")) return <span className="text-green-300">{line}</span>;
  return <span className="text-zinc-300">{line}</span>;
}

export function AttackConsole({ attackId, checkType, targetUrl, onClose }: AttackConsoleProps) {
  const [attack, setAttack] = useState<AttackRecord | null>(null);
  const [copied, setCopied] = useState(false);
  const outputRef = useRef<HTMLDivElement>(null);
  const intervalRef = useRef<ReturnType<typeof setInterval> | null>(null);

  const fetchAttack = useCallback(async () => {
    try {
      const res = await fetch(`${API_BASE}/attacks/${attackId}`);
      if (!res.ok) return;
      const data: AttackRecord = await res.json();
      setAttack(data);
      if (data.status !== "running") {
        if (intervalRef.current) clearInterval(intervalRef.current);
      }
    } catch {
      // network error — keep polling
    }
  }, [attackId]);

  useEffect(() => {
    fetchAttack();
    intervalRef.current = setInterval(fetchAttack, 600);
    return () => {
      if (intervalRef.current) clearInterval(intervalRef.current);
    };
  }, [fetchAttack]);

  // Auto-scroll to bottom on new output
  useEffect(() => {
    if (outputRef.current) {
      outputRef.current.scrollTop = outputRef.current.scrollHeight;
    }
  }, [attack?.output]);

  const handleAbort = async () => {
    try {
      await fetch(`${API_BASE}/attacks/${attackId}`, { method: "DELETE" });
      fetchAttack();
    } catch {
      // ignore
    }
  };

  const handleCopy = () => {
    if (attack?.output) {
      navigator.clipboard.writeText(attack.output).catch(() => {});
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    }
  };

  const isRunning = !attack || attack.status === "running";

  const statusIcon = () => {
    if (isRunning) return <Loader2 className="w-4 h-4 animate-spin text-yellow-400" />;
    if (attack?.status === "completed") return <CheckCircle2 className="w-4 h-4 text-green-400" />;
    if (attack?.status === "failed") return <XCircle className="w-4 h-4 text-red-400" />;
    if (attack?.status === "aborted") return <Square className="w-4 h-4 text-zinc-400" />;
    return null;
  };

  const statusLabel = () => {
    if (isRunning) return "EXECUTING";
    if (attack?.status === "completed") return "COMPLETED";
    if (attack?.status === "failed") return "FAILED";
    if (attack?.status === "aborted") return "ABORTED";
    return "";
  };

  const lines = (attack?.output ?? "Connecting to attack module...").split("\n");

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 backdrop-blur-sm p-4">
      <div className="w-full max-w-4xl bg-[#0a0a0f] border border-primary/30 rounded-md shadow-2xl shadow-primary/10 flex flex-col"
           style={{ height: "85vh", maxHeight: "700px" }}>

        {/* Header */}
        <div className="flex items-center justify-between px-4 py-3 border-b border-border/50 bg-secondary/30">
          <div className="flex items-center gap-3">
            <Zap className="w-4 h-4 text-primary" />
            <span className="font-mono text-sm font-bold text-foreground uppercase tracking-wider">
              ATTACK CONSOLE
            </span>
            <span className="font-mono text-xs text-muted-foreground bg-background px-2 py-0.5 rounded-sm border border-border">
              {checkType}
            </span>
          </div>
          <div className="flex items-center gap-3">
            <div className="flex items-center gap-2 font-mono text-xs">
              {statusIcon()}
              <span className={
                attack?.status === "completed" ? "text-green-400" :
                attack?.status === "failed" ? "text-red-400" :
                attack?.status === "aborted" ? "text-zinc-400" :
                "text-yellow-400"
              }>{statusLabel()}</span>
            </div>
            {isRunning && (
              <button
                onClick={handleAbort}
                className="flex items-center gap-1.5 bg-destructive/10 hover:bg-destructive/20 text-destructive border border-destructive/20 rounded-sm px-3 py-1 font-mono text-xs uppercase tracking-wider transition-colors"
              >
                <Square className="w-3 h-3" /> Abort
              </button>
            )}
            <button
              onClick={handleCopy}
              className="flex items-center gap-1.5 bg-secondary hover:bg-secondary/80 text-muted-foreground border border-border rounded-sm px-3 py-1 font-mono text-xs uppercase tracking-wider transition-colors"
            >
              <Copy className="w-3 h-3" /> {copied ? "Copied!" : "Copy"}
            </button>
            <button
              onClick={onClose}
              className="text-muted-foreground hover:text-foreground transition-colors p-1 rounded-sm hover:bg-secondary"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        </div>

        {/* Target bar */}
        <div className="px-4 py-2 border-b border-border/30 bg-black/40 font-mono text-xs text-muted-foreground flex items-center gap-2">
          <span className="text-primary">TARGET</span>
          <span className="text-foreground">{targetUrl}</span>
          {attack?.startedAt && (
            <span className="ml-auto">{new Date(attack.startedAt).toLocaleTimeString()}</span>
          )}
        </div>

        {/* Terminal output */}
        <div
          ref={outputRef}
          className="flex-1 overflow-y-auto p-4 font-mono text-xs leading-relaxed bg-[#050508]"
          style={{ scrollBehavior: "smooth" }}
        >
          {lines.map((line, i) => (
            <div key={i} className="min-h-[1.4em] whitespace-pre-wrap break-all">
              {line ? colorize(line) : <>&nbsp;</>}
            </div>
          ))}
          {isRunning && (
            <div className="flex items-center gap-1 mt-1">
              <span className="text-primary animate-pulse">█</span>
            </div>
          )}
        </div>

        {/* Results summary */}
        {attack?.status === "completed" && (attack.exfiltratedData || attack.successPayload) && (
          <div className="border-t border-primary/20 bg-primary/5 p-4 space-y-3">
            {attack.exfiltratedData && (
              <div>
                <div className="font-mono text-xs text-primary uppercase tracking-wider mb-1 flex items-center gap-2">
                  <AlertTriangle className="w-3 h-3" /> Exfiltrated Data
                </div>
                <pre className="font-mono text-xs text-green-300 bg-black/40 p-3 rounded-sm border border-green-900/40 overflow-x-auto max-h-32 whitespace-pre-wrap break-all">
                  {attack.exfiltratedData}
                </pre>
              </div>
            )}
            {attack.successPayload && (
              <div>
                <div className="font-mono text-xs text-yellow-400 uppercase tracking-wider mb-1">Success Payload</div>
                <pre className="font-mono text-xs text-yellow-300 bg-black/40 p-3 rounded-sm border border-yellow-900/40 overflow-x-auto max-h-20 whitespace-pre-wrap break-all">
                  {attack.successPayload}
                </pre>
              </div>
            )}
          </div>
        )}

        {/* Footer */}
        <div className="px-4 py-2 border-t border-border/30 bg-secondary/20 font-mono text-xs text-muted-foreground flex items-center justify-between">
          <span>Attack ID: {attackId}</span>
          <span>{lines.length} lines</span>
          {attack?.completedAt && (
            <span>Completed: {new Date(attack.completedAt).toLocaleTimeString()}</span>
          )}
        </div>
      </div>
    </div>
  );
}
