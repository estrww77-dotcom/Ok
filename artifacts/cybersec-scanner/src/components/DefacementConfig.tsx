import React, { useState, useMemo } from "react";
import { X, Zap, Eye, Loader2, AlertTriangle } from "lucide-react";

export interface AttackConfig {
  message: string;
  alias: string;
  theme: "red" | "green" | "blue" | "matrix";
  imageUrl: string;
}

interface DefacementConfigProps {
  finding: { checkType: string; title: string; severity: string };
  targetUrl: string;
  onLaunch: (config: AttackConfig) => void;
  onClose: () => void;
  isLaunching: boolean;
}

const THEMES: Array<{ value: AttackConfig["theme"]; label: string; primary: string; glow: string }> = [
  { value: "red",    label: "Red Alert",   primary: "#ff2222", glow: "rgba(255,34,34,0.4)" },
  { value: "green",  label: "Matrix",      primary: "#00ff41", glow: "rgba(0,255,65,0.35)" },
  { value: "blue",   label: "Ice Breach",  primary: "#00ccff", glow: "rgba(0,204,255,0.35)" },
  { value: "matrix", label: "Dark Matrix", primary: "#00ff41", glow: "rgba(0,255,65,0.15)" },
];

function DefacementPreview({ config, host }: { config: AttackConfig; host: string }) {
  const theme = THEMES.find((t) => t.value === config.theme) ?? THEMES[0]!;
  const date = new Date().toISOString().replace("T", " ").slice(0, 19);

  return (
    <div
      className="w-full aspect-video rounded border border-border overflow-hidden relative flex flex-col items-center justify-center text-center"
      style={{ background: "#000", fontFamily: "monospace" }}
    >
      {/* Scan line animation */}
      <div
        className="absolute left-0 w-full h-0.5 opacity-60"
        style={{
          background: `linear-gradient(transparent, ${theme.glow}, transparent)`,
          animation: "scanline 3s linear infinite",
          top: "0",
        }}
      />
      <style>{`
        @keyframes scanline { 0% { top: -5% } 100% { top: 110% } }
        @keyframes glitch2 { 0%,100% { text-shadow: 2px 0 #f00, -2px 0 #0ff } 50% { text-shadow: -2px 0 #f00, 2px 0 #0ff } }
        @keyframes blink2 { 0%,49%,100% { opacity:1 } 50%,99% { opacity:0 } }
      `}</style>

      {/* Header label */}
      <div style={{ color: theme.primary, fontSize: "9px", letterSpacing: "4px", marginBottom: "8px", opacity: 0.9 }}>
        ▌ SECURITY BREACH DETECTED ▐
      </div>

      {/* Main title */}
      <div
        style={{
          color: theme.primary,
          fontSize: "min(3vw, 22px)",
          fontWeight: 900,
          letterSpacing: "2px",
          animation: "glitch2 0.4s infinite",
          textShadow: `0 0 15px ${theme.primary}`,
          marginBottom: "10px",
        }}
      >
        ⚠ SYSTEM COMPROMISED ⚠
      </div>

      {/* Message box */}
      <div
        style={{
          border: `1px solid ${theme.primary}`,
          padding: "10px 16px",
          maxWidth: "75%",
          boxShadow: `0 0 20px ${theme.glow}`,
          marginBottom: "10px",
        }}
      >
        <div style={{ color: "#eee", fontSize: "11px", lineHeight: 1.6 }}>
          {config.message || "This system has been compromised."}
        </div>
      </div>

      {/* Image preview */}
      {config.imageUrl && (
        <img
          src={config.imageUrl}
          alt=""
          style={{
            maxHeight: "50px",
            maxWidth: "100px",
            objectFit: "contain",
            border: `1px solid ${theme.primary}`,
            marginBottom: "8px",
          }}
          onError={(e) => { (e.target as HTMLImageElement).style.display = "none"; }}
        />
      )}

      {/* Footer */}
      <div style={{ color: "#555", fontSize: "9px", letterSpacing: "2px" }}>
        {date} UTC &nbsp;|&nbsp;
        <span style={{ color: theme.primary }}>[ {config.alias || "Anonymous"} ]</span>
      </div>
      <div style={{ color: theme.primary, fontSize: "8px", marginTop: "6px", letterSpacing: "2px" }}>
        <span style={{ animation: "blink2 1s infinite" }}>█</span>
        {" "}{host}{" "}
        <span style={{ animation: "blink2 1s infinite 0.5s" }}>█</span>
      </div>
    </div>
  );
}

export function DefacementConfig({ finding, targetUrl, onLaunch, onClose, isLaunching }: DefacementConfigProps) {
  const host = useMemo(() => {
    try { return new URL(targetUrl).hostname; } catch { return targetUrl; }
  }, [targetUrl]);

  const [config, setConfig] = useState<AttackConfig>({
    message: "This site has been pwned. Security is not optional.",
    alias: "Anonymous",
    theme: "red",
    imageUrl: "",
  });

  const update = (patch: Partial<AttackConfig>) => setConfig((c) => ({ ...c, ...patch }));

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/85 backdrop-blur-sm p-4">
      <div className="w-full max-w-3xl bg-[#0a0a0f] border border-primary/30 rounded-md shadow-2xl shadow-primary/10 overflow-hidden">

        {/* Header */}
        <div className="flex items-center justify-between px-5 py-3 border-b border-border/50 bg-secondary/30">
          <div className="flex items-center gap-3">
            <Zap className="w-4 h-4 text-red-400" />
            <span className="font-mono text-sm font-bold text-foreground uppercase tracking-wider">Visual Defacement Attack</span>
            <span className="font-mono text-xs text-muted-foreground bg-background px-2 py-0.5 rounded-sm border border-border">{finding.checkType}</span>
          </div>
          <button onClick={onClose} className="text-muted-foreground hover:text-foreground p-1 rounded-sm hover:bg-secondary transition-colors">
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-5 grid grid-cols-1 md:grid-cols-2 gap-5">
          {/* Config form */}
          <div className="space-y-4">
            <div>
              <label className="font-mono text-xs text-muted-foreground uppercase tracking-wider block mb-1.5">
                Defacement Message
              </label>
              <textarea
                value={config.message}
                onChange={(e) => update({ message: e.target.value })}
                maxLength={300}
                rows={3}
                className="w-full bg-black/50 border border-border rounded-sm px-3 py-2 font-mono text-sm text-foreground placeholder-muted-foreground resize-none focus:outline-none focus:border-primary/50 transition-colors"
                placeholder="Enter message to display on defaced site..."
              />
              <div className="text-xs text-muted-foreground mt-1 text-right">{config.message.length}/300</div>
            </div>

            <div>
              <label className="font-mono text-xs text-muted-foreground uppercase tracking-wider block mb-1.5">
                Attacker Alias / Handle
              </label>
              <input
                type="text"
                value={config.alias}
                onChange={(e) => update({ alias: e.target.value })}
                maxLength={50}
                className="w-full bg-black/50 border border-border rounded-sm px-3 py-2 font-mono text-sm text-foreground placeholder-muted-foreground focus:outline-none focus:border-primary/50 transition-colors"
                placeholder="Anonymous"
              />
            </div>

            <div>
              <label className="font-mono text-xs text-muted-foreground uppercase tracking-wider block mb-2">
                Color Theme
              </label>
              <div className="grid grid-cols-2 gap-2">
                {THEMES.map((t) => (
                  <button
                    key={t.value}
                    onClick={() => update({ theme: t.value })}
                    className={`border rounded-sm px-3 py-2 font-mono text-xs transition-all ${
                      config.theme === t.value
                        ? "border-primary/60 bg-primary/10"
                        : "border-border hover:border-border/80 hover:bg-secondary/30"
                    }`}
                    style={{ color: t.primary }}
                  >
                    ● {t.label}
                  </button>
                ))}
              </div>
            </div>

            <div>
              <label className="font-mono text-xs text-muted-foreground uppercase tracking-wider block mb-1.5">
                Image URL <span className="text-muted-foreground/50 normal-case">(optional — shown on defaced page)</span>
              </label>
              <input
                type="url"
                value={config.imageUrl}
                onChange={(e) => update({ imageUrl: e.target.value })}
                maxLength={500}
                className="w-full bg-black/50 border border-border rounded-sm px-3 py-2 font-mono text-xs text-foreground placeholder-muted-foreground focus:outline-none focus:border-primary/50 transition-colors"
                placeholder="https://example.com/image.png"
              />
            </div>

            <div className="bg-destructive/10 border border-destructive/20 rounded-sm p-3 flex items-start gap-2">
              <AlertTriangle className="w-4 h-4 text-destructive shrink-0 mt-0.5" />
              <p className="text-xs text-destructive/80 font-mono">
                This attack will attempt to inject the overlay into <strong>{host}</strong> via XSS, stored injection, file upload, and HTML injection vectors.
              </p>
            </div>
          </div>

          {/* Live preview */}
          <div className="space-y-3">
            <div className="flex items-center gap-2">
              <Eye className="w-4 h-4 text-muted-foreground" />
              <span className="font-mono text-xs text-muted-foreground uppercase tracking-wider">Live Preview</span>
            </div>
            <DefacementPreview config={config} host={host} />
            <div className="font-mono text-xs text-muted-foreground text-center">
              This is how the page will appear to victims
            </div>
          </div>
        </div>

        {/* Footer actions */}
        <div className="px-5 py-4 border-t border-border/50 bg-secondary/20 flex items-center justify-between">
          <div className="font-mono text-xs text-muted-foreground">
            Target: <span className="text-foreground">{targetUrl}</span>
          </div>
          <div className="flex items-center gap-3">
            <button onClick={onClose} className="px-4 py-2 rounded-sm border border-border font-mono text-xs text-muted-foreground hover:text-foreground hover:bg-secondary transition-colors">
              Cancel
            </button>
            <button
              onClick={() => onLaunch(config)}
              disabled={isLaunching}
              className="flex items-center gap-2 px-5 py-2 bg-red-900/30 hover:bg-red-900/50 text-red-400 border border-red-500/30 rounded-sm font-mono text-xs uppercase tracking-wider transition-all disabled:opacity-50"
            >
              {isLaunching ? <Loader2 className="w-3 h-3 animate-spin" /> : <Zap className="w-3 h-3" />}
              {isLaunching ? "Launching..." : "⚡ Launch Visual Attack"}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
