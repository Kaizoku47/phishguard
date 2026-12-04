import { originOf, validateProductionApiUrl } from './api-url';

function reportOnlyCsp(connectSources: string): string {
  return [
    "default-src 'self'",
    "script-src 'self'",
    "style-src 'self'",
    "font-src 'self' data:",
    "img-src 'self' data:",
    `connect-src ${connectSources}`,
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
    "frame-src 'none'",
    "worker-src 'none'",
  ].join('; ');
}

/** Local development only: Vite HMR websocket and the loopback API. */
export const DEV_CSP = reportOnlyCsp("'self' http://127.0.0.1:8000 ws://127.0.0.1:5173");

export function buildProductionCsp(rawApiBaseUrl: string | undefined): string {
  const origin = originOf(validateProductionApiUrl(rawApiBaseUrl));
  return reportOnlyCsp(`'self' ${origin}`);
}
