export function shortId(value: string): string {
  return `${value.slice(0, 8)}…${value.slice(-6)}`;
}

export function formatCount(value: number): string {
  return new Intl.NumberFormat().format(value);
}

export function formatRate(value: number | null): string {
  return value === null
    ? 'No rate'
    : `${value.toLocaleString(undefined, { maximumFractionDigits: 2 })}/s`;
}

export function formatDuration(seconds: number | null): string {
  if (seconds === null) return 'No estimate';
  if (seconds < 60) return `${seconds}s`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ${seconds % 60}s`;
  const hours = Math.floor(seconds / 3600);
  const minutes = Math.floor((seconds % 3600) / 60);
  return `${hours}h ${minutes}m`;
}

export function formatTime(seconds: number): string {
  return new Intl.DateTimeFormat(undefined, {
    dateStyle: 'medium',
    timeStyle: 'medium'
  }).format(new Date(seconds * 1000));
}

export function titleCase(value: string): string {
  return value.replaceAll('_', ' ').replace(/\b\w/g, (letter) => letter.toUpperCase());
}
