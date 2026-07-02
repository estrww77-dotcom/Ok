import React, { useState } from "react";
import { useListVulnerabilityTypes } from "@workspace/api-client-react";
import { BookOpen, Search, ShieldAlert } from "lucide-react";
import { SeverityBadge } from "@/components/ui/severity-badge";

export default function Vulnerabilities() {
  const { data: types, isLoading } = useListVulnerabilityTypes();
  const [search, setSearch] = useState("");

  const filteredTypes = types?.filter(t => 
    t.name.toLowerCase().includes(search.toLowerCase()) || 
    t.description.toLowerCase().includes(search.toLowerCase()) ||
    t.category.toLowerCase().includes(search.toLowerCase())
  );

  const categories = Array.from(new Set(types?.map(t => t.category) || []));

  return (
    <div className="p-8 max-w-7xl mx-auto space-y-8 animate-in fade-in duration-500">
      <div className="border-b border-border pb-6 flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="text-3xl font-bold font-mono tracking-tight text-foreground flex items-center gap-3">
            <BookOpen className="w-8 h-8 text-primary" />
            VULN_CATALOG_
          </h1>
          <p className="text-muted-foreground mt-2 font-mono">Reference database of all active scanning modules and signatures.</p>
        </div>
        <div className="relative">
          <Search className="w-4 h-4 text-muted-foreground absolute left-3 top-1/2 transform -translate-y-1/2" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search signatures..."
            className="pl-9 pr-4 py-2 bg-card border border-border rounded-md font-mono text-sm focus:outline-none focus:border-primary focus:ring-1 focus:ring-primary w-full sm:w-64 transition-all"
          />
        </div>
      </div>

      {isLoading ? (
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6">
          {[1,2,3,4,5,6].map(i => (
            <div key={i} className="h-48 bg-card rounded-md border border-border animate-pulse"></div>
          ))}
        </div>
      ) : (
        <div className="space-y-12">
          {categories.map(category => {
            const catTypes = filteredTypes?.filter(t => t.category === category);
            if (!catTypes || catTypes.length === 0) return null;

            return (
              <div key={category} className="space-y-4">
                <h2 className="text-lg font-mono text-muted-foreground border-b border-border pb-2 flex items-center gap-2 uppercase">
                  <ShieldAlert className="w-4 h-4 text-primary" /> 
                  [{category}]
                </h2>
                <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6">
                  {catTypes.map(type => (
                    <div key={type.checkType} className="bg-card border border-border rounded-md p-5 flex flex-col shadow-sm hover:border-primary/30 transition-colors group">
                      <div className="flex items-start justify-between mb-4">
                        <SeverityBadge severity={type.severity} />
                        <span className="text-xs font-mono text-muted-foreground bg-secondary px-2 py-1 rounded-sm">{type.checkType}</span>
                      </div>
                      <h3 className="font-mono font-bold text-foreground mb-2 group-hover:text-primary transition-colors">{type.name}</h3>
                      <p className="text-sm text-muted-foreground mb-4 flex-1 line-clamp-3 leading-relaxed">
                        {type.description}
                      </p>
                    </div>
                  ))}
                </div>
              </div>
            );
          })}
          
          {filteredTypes?.length === 0 && (
            <div className="text-center py-16 text-muted-foreground font-mono">
              <div className="bg-secondary/30 inline-block p-4 rounded-full mb-4">
                <Search className="w-8 h-8 opacity-50" />
              </div>
              <p>NO_SIGNATURES_MATCHING_QUERY</p>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
