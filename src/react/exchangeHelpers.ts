import type { ReactNode } from 'react';
import { parsePublicKeyExchangeInput } from '../core/exchangeUrl.js';
import type {
  ChmExchangeHostAdapter,
  HostTrustedKey,
  VerifiedPublicKeyImport,
} from '../core/types.js';
import type { ChmExchangeLocale, DeepPartialMessages } from '../i18n/index.js';

export type ExchangeTab = 'share' | 'receive' | 'trusted';
export type ReceiveInputMode = 'paste' | 'qr-image' | 'camera' | 'json-file';

export interface ChmExchangeTheme {
  panelBg?: string;
  cardBg?: string;
  inputBg?: string;
  border?: string;
  borderStrong?: string;
  text?: string;
  textMuted?: string;
  accent?: string;
  sky?: string;
  emerald?: string;
  amber?: string;
  rose?: string;
  radiusLg?: string;
  radiusMd?: string;
  fontMono?: string;
}

export interface ChmExchangeViewProps {
  adapter: ChmExchangeHostAdapter;
  exchangeBaseUrl?: string;
  locale?: ChmExchangeLocale;
  messages?: DeepPartialMessages;
  theme?: ChmExchangeTheme;
  className?: string;
  initialTab?: ExchangeTab;
  initialIdentityId?: string;
  initialInspectInput?: string;
  emptyIdentitiesAction?: ReactNode;
  onTrustChanged?: (trustedKeys: HostTrustedKey[]) => void;
}

export function downloadBlob(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

export function safeFileSlug(value: string | undefined, fallback: string): string {
  const cleaned = (value ?? '')
    .replace(/[^a-zA-Z0-9_-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .toLowerCase();
  return cleaned || fallback;
}

export function extractHashKeyFragment(): string | null {
  if (typeof window === 'undefined') return null;
  const hash = window.location.hash;
  if (!hash || !hash.includes('key=')) return null;
  return hash;
}

export function tryInspectInitial(raw: string | null): {
  inspected: VerifiedPublicKeyImport | null;
  error: string | null;
} {
  if (!raw) return { inspected: null, error: null };
  try {
    return { inspected: parsePublicKeyExchangeInput(raw), error: null };
  } catch (err) {
    return {
      inspected: null,
      error: err instanceof Error ? err.message : 'Invalid public-key exchange input',
    };
  }
}
