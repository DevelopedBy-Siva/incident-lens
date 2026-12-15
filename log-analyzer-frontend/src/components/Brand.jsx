import React from "react";
import { Link } from "react-router-dom";
import { Search } from "lucide-react";

function Brand({ to = "/incidents", className = "", hideTextBelowMd = false }) {
  return (
    <Link to={to} className={`flex items-center gap-2.5 ${className}`}>
      <span className="flex h-10 w-10 items-center justify-center rounded-xl border border-google-border bg-google-surface shadow-sm">
        <Search size={20} className="text-google-green" strokeWidth={1.7} />
      </span>
      <span
        className={`${hideTextBelowMd ? "hidden md:inline " : ""}text-lg font-medium tracking-[-0.045em] text-white`}
      >
        Incident<span className="text-google-muted">Lens</span>
      </span>
    </Link>
  );
}

export default Brand;
