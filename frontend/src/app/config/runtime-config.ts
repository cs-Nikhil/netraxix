import { environment } from '../../environments/environment';

declare global {
  interface Window {
    __NETRAXIS_CONFIG__?: {
      apiBaseUrl?: string;
      apiHostLabel?: string;
    };
  }
}

function normalizeBaseUrl(raw: string): string {
  return raw.trim().replace(/\/+$/, '');
}

export function getApiBaseUrl(): string {
  if (typeof window !== 'undefined' && window.__NETRAXIS_CONFIG__?.apiBaseUrl) {
    return normalizeBaseUrl(window.__NETRAXIS_CONFIG__.apiBaseUrl);
  }
  return normalizeBaseUrl(environment.apiBaseUrl);
}

export function getApiHostLabel(): string {
  if (typeof window !== 'undefined' && window.__NETRAXIS_CONFIG__?.apiHostLabel) {
    return window.__NETRAXIS_CONFIG__.apiHostLabel;
  }
  const baseUrl = getApiBaseUrl();
  if (baseUrl.startsWith('/')) {
    return environment.apiHostLabel;
  }
  try {
    return new URL(baseUrl).host;
  } catch {
    return environment.apiHostLabel;
  }
}
