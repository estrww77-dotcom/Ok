import { Link } from "wouter";
import { AlertTriangle } from "lucide-react";

export default function NotFound() {
  return (
    <div className="min-h-full flex items-center justify-center p-8 text-center animate-in fade-in duration-500">
      <div className="bg-card border border-border p-8 rounded-md max-w-md shadow-2xl relative overflow-hidden">
        <div className="absolute top-0 left-0 w-full h-1 bg-destructive"></div>
        <AlertTriangle className="w-16 h-16 text-destructive mx-auto mb-6 opacity-80" />
        <h1 className="text-4xl font-mono font-bold text-foreground mb-2">404</h1>
        <h2 className="text-xl font-mono text-muted-foreground mb-6 uppercase tracking-widest">Target Not Found</h2>
        <p className="text-sm text-foreground/80 mb-8 font-mono">
          The requested system route does not exist in the current sector. Ensure your coordinates are correct.
        </p>
        <Link href="/">
          <span className="inline-block bg-primary text-primary-foreground hover:bg-primary/90 px-6 py-3 rounded-md font-mono font-bold uppercase tracking-wider transition-colors cursor-pointer">
            Return to Base
          </span>
        </Link>
      </div>
    </div>
  );
}
