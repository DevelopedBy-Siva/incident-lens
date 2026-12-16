export function formatLocalDateTime(value) {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "—";
  return new Intl.DateTimeFormat(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "numeric",
    minute: "2-digit",
    timeZoneName: "short",
  }).format(date);
}

export function formatMetricValue(value, unit) {
  if (value === null || value === undefined || value === "") return null;
  const number = typeof value === "number" ? value : Number(value);
  if (!Number.isFinite(number)) return String(value);
  const formatted = new Intl.NumberFormat(undefined, {
    minimumFractionDigits: unit === "seconds" || unit === "s" ? 2 : 0,
    maximumFractionDigits: 2,
  }).format(number);
  const suffix = ({ seconds: "s", second: "s", s: "s", milliseconds: "ms", ms: "ms", percent: "%", "%": "%" })[String(unit || "").toLowerCase()];
  return suffix ? `${formatted}${suffix}` : formatted;
}

export function isSafeHttpUrl(value) {
  if (!value) return false;
  try {
    const url = new URL(value, window.location.origin);
    return url.protocol === "http:" || url.protocol === "https:";
  } catch {
    return false;
  }
}
