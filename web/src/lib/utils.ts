import { clsx, type ClassValue } from 'clsx';
import { twMerge } from 'tailwind-merge';

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

export function formatBytes(bytes: number): string {
  if (bytes === 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  const i = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  const val = bytes / Math.pow(1024, i);
  return `${val.toFixed(i === 0 ? 0 : 2)} ${units[i]}`;
}

export function bytesToGB(bytes: number): number {
  if (!bytes || bytes <= 0) return 0;
  return Number((bytes / (1024 * 1024 * 1024)).toFixed(2));
}

export function gbToBytes(gb: number): number {
  if (!gb || gb <= 0) return 0;
  return Math.round(gb * 1024 * 1024 * 1024);
}

const PURE_NUMBER_RE = /^-?[0-9]+(\.[0-9]+)?$/;

export function sanitizeCSVCell(val: string): string {
  if (!val) return '';
  if (PURE_NUMBER_RE.test(val)) return val;
  const first = val.charCodeAt(0);
  if (
    val[0] === '=' ||
    val[0] === '+' ||
    val[0] === '-' ||
    val[0] === '@' ||
    first === 0x09 ||
    first === 0x0d
  ) {
    return `'${val}`;
  }
  const trimmed = val.replace(/^[\x00-\x20]+/, '');
  if (trimmed.length > 0 && (trimmed[0] === '=' || trimmed[0] === '+' || trimmed[0] === '-' || trimmed[0] === '@')) {
    return `'${val}`;
  }
  return val;
}
