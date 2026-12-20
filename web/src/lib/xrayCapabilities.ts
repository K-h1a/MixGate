import type { InboundProtocol } from '../types';
import type { SelectOption } from '../components/ui/Select';
import type { Lang } from '../i18n/translations';

export type SecurityMode = 'none' | 'tls' | 'reality';
export type AmneziaMode = 'recommended' | 'stealth' | 'custom';

export interface AmneziaParams {
  jc: number;
  jmin: number;
  jmax: number;
  s1: number;
  s2: number;
  h1: number;
  h2: number;
  h3: number;
  h4: number;
}

export const REALITY_TARGET_PRESETS: SelectOption[] = [
  { value: 'www.microsoft.com:443', label: 'www.microsoft.com:443', description: 'Microsoft TLS 1.3 H2' },
  { value: 'dl.google.com:443', label: 'dl.google.com:443', description: 'Google Downloads H2' },
  { value: 'www.apple.com:443', label: 'www.apple.com:443', description: 'Apple CDN TLS 1.3' },
  { value: 'swdist.apple.com:443', label: 'swdist.apple.com:443', description: 'Apple Software Dist' },
  { value: 'yahoo.com:443', label: 'yahoo.com:443', description: 'Yahoo TLS 1.3 H2' },
  { value: 'cdn.cloudflare.com:443', label: 'cdn.cloudflare.com:443', description: 'Cloudflare CDN' },
  { value: 'aws.amazon.com:443', label: 'aws.amazon.com:443', description: 'AWS Edge TLS 1.3' },
  { value: 'www.samsung.com:443', label: 'www.samsung.com:443', description: 'Samsung Global H2' },
  { value: 'www.oracle.com:443', label: 'www.oracle.com:443', description: 'Oracle Cloud H2' },
  { value: 'www.intel.com:443', label: 'www.intel.com:443', description: 'Intel Edge TLS 1.3' },
  { value: 'www.nvidia.com:443', label: 'www.nvidia.com:443', description: 'NVIDIA Global H2' },
  { value: 'updates.cdn-apple.com:443', label: 'updates.cdn-apple.com:443', description: 'Apple Updates CDN' },
];

export function normalizeTransport(transport: string): string {
  const t = transport.trim().toLowerCase();
  if (!t || t === 'tcp') return 'raw';
  return t;
}

export function canEnableReality(protocol: InboundProtocol, transport: string): boolean {
  if (protocol !== 'vless' && protocol !== 'trojan') {
    return false;
  }
  const net = normalizeTransport(transport);
  return net === 'raw' || net === 'xhttp' || net === 'grpc';
}

export function canEnableTls(protocol: InboundProtocol, transport: string): boolean {
  if (protocol === 'hysteria2') {
    return true;
  }
  if (!['vless', 'vmess', 'trojan', 'shadowsocks', 'http'].includes(protocol)) {
    return false;
  }
  const net = normalizeTransport(transport);
  return net === 'raw' || net === 'xhttp' || net === 'ws' || net === 'grpc' || net === 'httpupgrade';
}

export function canUseRawHeader(transport: string, security: string): boolean {
  return normalizeTransport(transport) === 'raw' && security.trim().toLowerCase() !== 'reality';
}

export function canUseFlow(protocol: InboundProtocol, transport: string, security: string): boolean {
  const net = normalizeTransport(transport);
  const sec = security.trim().toLowerCase();
  return protocol === 'vless' && net === 'raw' && (sec === 'tls' || sec === 'reality');
}

export function canAcceptProxyProtocol(transport: string): boolean {
  const net = normalizeTransport(transport);
  return net === 'raw' || net === 'ws' || net === 'httpupgrade';
}

export function getAvailableSecurityModes(protocol: InboundProtocol, transport: string): SecurityMode[] {
  if (protocol === 'hysteria2') {
    return ['tls'];
  }
  const modes: SecurityMode[] = ['none'];
  if (canEnableTls(protocol, transport)) {
    modes.push('tls');
  }
  if (canEnableReality(protocol, transport)) {
    modes.push('reality');
  }
  return modes;
}

export function reconcileSecurity(
  protocol: InboundProtocol,
  transport: string,
  current: SecurityMode,
): { security: SecurityMode; changed: boolean } {
  const allowed = getAvailableSecurityModes(protocol, transport);
  if (allowed.includes(current)) {
    return { security: current, changed: false };
  }
  if (current === 'reality') {
    const fallback: SecurityMode = allowed.includes('tls') ? 'tls' : 'none';
    return { security: fallback, changed: true };
  }
  return { security: allowed[0] ?? 'none', changed: true };
}

export function extractHostFromTarget(target: string): string {
  const trimmed = target.trim();
  if (!trimmed) return '';
  const idx = trimmed.lastIndexOf(':');
  if (idx > 0) {
    return trimmed.slice(0, idx).replace(/^\[|\]$/g, '');
  }
  return trimmed;
}

export function generateRandomShortId(byteLength = 4): string {
  const clamped = Math.min(8, Math.max(1, byteLength));
  const buf = new Uint8Array(clamped);
  window.crypto.getRandomValues(buf);
  return Array.from(buf)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function randomInt(min: number, max: number): number {
  const range = max - min + 1;
  const buf = new Uint32Array(1);
  window.crypto.getRandomValues(buf);
  return min + (buf[0] % range);
}

function generateDistinctHeaders(): [number, number, number, number] {
  const set = new Set<number>();
  while (set.size < 4) {
    set.add(randomInt(100000, 2147480000));
  }
  const arr = Array.from(set);
  return [arr[0], arr[1], arr[2], arr[3]];
}

export function generateAmneziaPreset(mode: 'recommended' | 'stealth' | 'random'): AmneziaParams {
  const [h1, h2, h3, h4] = generateDistinctHeaders();
  if (mode === 'recommended') {
    return { jc: 5, jmin: 8, jmax: 80, s1: 30, s2: 60, h1, h2, h3, h4 };
  }
  if (mode === 'stealth') {
    const s1 = randomInt(40, 110);
    let s2 = randomInt(40, 140);
    if (s1 + 56 === s2) s2 += 12;
    return { jc: 8, jmin: 20, jmax: 160, s1, s2, h1, h2, h3, h4 };
  }
  const jc = randomInt(4, 12);
  const jmin = randomInt(8, 40);
  const jmax = randomInt(jmin + 32, 200);
  const s1 = randomInt(15, 130);
  let s2 = randomInt(15, 150);
  if (s1 + 56 === s2) s2 += 14;
  return { jc, jmin, jmax, s1, s2, h1, h2, h3, h4 };
}

export function validateAmneziaParams(p: AmneziaParams, lang: Lang): string[] {
  const errs: string[] = [];
  const message = (fa: string, en: string, ru: string, zh: string) =>
    lang === 'fa' ? fa : lang === 'ru' ? ru : lang === 'zh' ? zh : en;
  if (!Number.isInteger(p.jc) || p.jc < 1 || p.jc > 128) {
    errs.push(message(
      'تعداد پکت‌های فیک (Jc) باید عددی بین ۱ تا ۱۲۸ باشد.',
      'Jc (Junk Packet Count) must be between 1 and 128.',
      'Количество фиктивных пакетов (Jc) должно быть от 1 до 128.',
      'Jc（填充数据包数量）必须介于 1 到 128 之间。',
    ));
  }
  if (!Number.isInteger(p.jmin) || !Number.isInteger(p.jmax) || p.jmin < 0 || p.jmin >= p.jmax || p.jmax > 1280) {
    errs.push(message(
      'حداقل سایز (Jmin) باید کمتر از حداکثر سایز (Jmax) و حداکثر ۱۲۸۰ بایت باشد.',
      'Jmin must be strictly less than Jmax, and Jmax must be ≤ 1280 B.',
      'Минимальный размер (Jmin) должен быть меньше максимального (Jmax), не более 1280 байт.',
      '最小大小 (Jmin) 必须小于最大大小 (Jmax)，且最大值不得超过 1280 字节。',
    ));
  }
  if (!Number.isInteger(p.s1) || !Number.isInteger(p.s2) || p.s1 < 0 || p.s2 < 0 || p.s1 > 1132 || p.s2 > 1188) {
    errs.push(message(
      'مقادیر پدینگ S1 و S2 خارج از محدوده مجاز هستند.',
      'S1 and S2 padding sizes are out of valid range.',
      'Размеры заполнения S1 и S2 выходят за допустимые пределы.',
      'S1 和 S2 填充大小超出有效范围。',
    ));
  }
  if (p.s1 + 56 === p.s2) {
    errs.push(message(
      'قانون اجباری: مقدار S1 + 56 نباید برابر با S2 باشد.',
      'Constraint violated: S1 + 56 must not equal S2.',
      'Нарушено ограничение: S1 + 56 не должно равняться S2.',
      '不符合约束：S1 + 56 不得等于 S2。',
    ));
  }
  const headers = [p.h1, p.h2, p.h3, p.h4];
  const validRange = headers.every((h) => Number.isInteger(h) && h >= 5 && h <= 2147483647);
  if (!validRange) {
    errs.push(message(
      'هدرهای H1 تا H4 باید عددی بین ۵ تا ۲۱۴۷۴۸۳۶۴۷ باشند.',
      'Header IDs H1–H4 must be integers between 5 and 2147483647.',
      'Идентификаторы заголовков H1–H4 должны быть целыми числами от 5 до 2147483647.',
      'H1–H4 标头 ID 必须是 5 到 2147483647 之间的整数。',
    ));
  } else if (new Set(headers).size !== 4) {
    errs.push(message(
      'هدرهای H1، H2، H3 و H4 باید کاملاً غیرتکراری و یکتا باشند.',
      'Header IDs H1, H2, H3, and H4 must all be strictly distinct.',
      'Идентификаторы H1, H2, H3 и H4 должны быть уникальными.',
      'H1、H2、H3 和 H4 标头 ID 必须互不相同。',
    ));
  }
  return errs;
}
