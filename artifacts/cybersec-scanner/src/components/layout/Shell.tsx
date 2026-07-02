import { Link, useLocation } from "wouter";
import { Shield, LayoutDashboard, History, BookOpen, Terminal } from "lucide-react";
import React from "react";

export function Shell({ children }: { children: React.ReactNode }) {
  const [location] = useLocation();

  const navItems = [
    { href: "/", label: "Dashboard", icon: LayoutDashboard },
    { href: "/scans", label: "Scan History", icon: History },
    { href: "/vulnerabilities", label: "Vulnerabilities", icon: BookOpen },
  ];

  return (
    <div className="flex h-screen overflow-hidden bg-background text-foreground">
      <aside className="w-64 border-r border-border bg-card flex flex-col">
        <div className="p-4 border-b border-border flex items-center gap-3">
          <Terminal className="w-6 h-6 text-primary" />
          <span className="font-mono font-bold text-lg tracking-tight">SEC_SCAN<span className="text-primary animate-pulse">_</span></span>
        </div>
        <nav className="p-4 space-y-2 flex-1">
          {navItems.map((item) => {
            const active = location === item.href || (item.href !== "/" && location.startsWith(item.href));
            return (
              <Link 
                key={item.href} 
                href={item.href} 
                className={`flex items-center gap-3 px-3 py-2 rounded-md font-mono text-sm transition-colors ${active ? "bg-primary/10 text-primary border border-primary/20" : "text-muted-foreground hover:bg-secondary hover:text-foreground border border-transparent"}`}
              >
                <item.icon className="w-4 h-4" />
                {item.label}
              </Link>
            );
          })}
        </nav>
        <div className="p-4 border-t border-border text-xs font-mono text-muted-foreground">
          <div className="flex items-center gap-2">
            <span className="relative flex h-2 w-2">
              <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-primary opacity-75"></span>
              <span className="relative inline-flex rounded-full h-2 w-2 bg-primary"></span>
            </span>
            SYSTEM ONLINE
          </div>
        </div>
      </aside>
      <main className="flex-1 overflow-auto bg-background">
        <div className="min-h-full">
          {children}
        </div>
      </main>
    </div>
  );
}
