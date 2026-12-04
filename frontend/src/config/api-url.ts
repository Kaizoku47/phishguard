/** Explicit development and production API base URL resolution. */

export const DEV_API_BASE_URL = 'http://127.0.0.1:8000';

const LOOPBACK_HOSTS = new Set(['::1', '::', '0.0.0.0']);

export function isLoopbackHost(hostname: string): boolean {
  const host = hostname.toLowerCase().replace(/^\[/, '').replace(/\]$/, '');
  if (/^localhost\.?$/.test(host)) return true;
  if (LOOPBACK_HOSTS.has(host)) return true;
  // WHATWG URL normalises IPv4-mapped IPv6 loopback to ::ffff:7f00:x.
  return host.startsWith('127.') || host.startsWith('::ffff:127.') || host.startsWith('::ffff:7f00:');
}

export function validateProductionApiUrl(raw: string | undefined): string {
  if (typeof raw !== 'string' || raw.trim() === '') {
    throw new Error('VITE_API_BASE_URL is required for a production build');
  }
  if (raw.includes('*')) {
    throw new Error('VITE_API_BASE_URL must not contain a wildcard');
  }
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new Error('VITE_API_BASE_URL must be an absolute URL');
  }
  if (url.protocol !== 'https:') {
    throw new Error('VITE_API_BASE_URL must use https in production');
  }
  if (url.username || url.password) {
    throw new Error('VITE_API_BASE_URL must not contain credentials');
  }
  if (isLoopbackHost(url.hostname)) {
    throw new Error('VITE_API_BASE_URL must not use localhost or a loopback address in production');
  }
  if (url.search || url.hash) {
    throw new Error('VITE_API_BASE_URL must not contain a query string or fragment');
  }
  return raw.replace(/\/+$/, '');
}

export function resolveApiBaseUrl(raw: string | undefined, isProduction: boolean): string {
  if (isProduction) return validateProductionApiUrl(raw);
  const value = typeof raw === 'string' && raw.trim() !== '' ? raw : DEV_API_BASE_URL;
  return value.replace(/\/+$/, '');
}

export function originOf(apiBaseUrl: string): string {
  return new URL(apiBaseUrl).origin;
}
