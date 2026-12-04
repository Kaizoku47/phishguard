import { defineConfig, loadEnv } from 'vite';
import react from '@vitejs/plugin-react';
import { resolveApiBaseUrl } from './src/config/api-url';
import { buildProductionCsp, DEV_CSP } from './src/config/csp';

const PERMISSIONS_POLICY = [
  'accelerometer=()',
  'autoplay=()',
  'camera=()',
  'clipboard-read=()',
  'clipboard-write=(self)',
  'encrypted-media=()',
  'fullscreen=(self)',
  'geolocation=()',
  'gyroscope=()',
  'magnetometer=()',
  'microphone=()',
  'payment=()',
  'usb=()',
].join(', ');

function securityHeaders(csp: string): Record<string, string> {
  return {
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'strict-origin-when-cross-origin',
    'X-Frame-Options': 'DENY',
    'Permissions-Policy': PERMISSIONS_POLICY,
    'Content-Security-Policy-Report-Only': csp,
  };
}

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), 'VITE_');
  const isProduction = mode === 'production';

  // Fail fast at config load: production never inherits a loopback API or CSP.
  const apiBaseUrl = resolveApiBaseUrl(env.VITE_API_BASE_URL, isProduction);
  const csp = isProduction ? buildProductionCsp(apiBaseUrl) : DEV_CSP;
  const headers = securityHeaders(csp);

  return {
    plugins: [react()],
    server: {
      port: 5173,
      host: '127.0.0.1',
      headers,
    },
    preview: {
      port: 4173,
      host: '127.0.0.1',
      headers,
    },
  };
});
