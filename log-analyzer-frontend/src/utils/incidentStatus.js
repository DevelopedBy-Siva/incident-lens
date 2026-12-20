export const incidentSeverityPalette = {
  P1: {
    label: "Critical",
    dot: "bg-red-400",
    text: "text-red-300",
    badge: "border-red-400/20 bg-red-400/10 text-red-300",
  },
  P2: {
    label: "High",
    dot: "bg-orange-400",
    text: "text-orange-300",
    badge: "border-orange-400/20 bg-orange-400/10 text-orange-300",
  },
  P3: {
    label: "Medium",
    dot: "bg-amber-400",
    text: "text-amber-200",
    badge: "border-amber-400/20 bg-amber-400/10 text-amber-200",
  },
  P4: {
    label: "Low",
    dot: "bg-neutral-500",
    text: "text-neutral-400",
    badge: "border-neutral-600/40 bg-neutral-700/20 text-neutral-400",
  },
};

export function incidentStatusClass(status) {
  switch (String(status || "").toLowerCase()) {
    case "open":
      return "border-amber-400/20 bg-amber-400/10 text-amber-200";
    case "investigating":
      return "border-sky-400/20 bg-sky-400/10 text-sky-300";
    case "resolved":
    case "closed":
      return "border-emerald-400/20 bg-emerald-400/10 text-emerald-300";
    default:
      return "border-google-border bg-black/40 text-neutral-300";
  }
}
