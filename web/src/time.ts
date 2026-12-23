const STEPS: [Intl.RelativeTimeFormatUnit, number][] = [
  ["day", 86_400],
  ["hour", 3_600],
  ["minute", 60],
];
const format = new Intl.RelativeTimeFormat("en", { numeric: "auto" });

/** "3 hours ago"; an unreadable time is shown as it came. */
export function timeAgo(iso: string, now = Date.now()): string {
  const s = (Date.parse(iso) - now) / 1000;
  if (Number.isNaN(s)) return iso;
  for (const [unit, size] of STEPS) {
    if (Math.abs(s) >= size) return format.format(Math.trunc(s / size), unit);
  }
  return "just now";
}
