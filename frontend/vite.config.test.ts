// @vitest-environment node
import { afterEach, describe, expect, it } from 'vitest';
import config from './vite.config';

type Headers = Record<string, string>;
type ResolvedConfig = {
  server?: { headers?: Headers };
  preview?: { headers?: Headers };
};

const PROD_URL = 'https://phishguard.example.invalid';
const original = process.env.VITE_API_BASE_URL;

afterEach(() => {
  if (original === undefined) delete process.env.VITE_API_BASE_URL;
  else process.env.VITE_API_BASE_URL = original;
});

function headerSets(mode: string): Headers[] {
  const resolved = config({ mode, command: mode === 'production' ? 'build' : 'serve' }) as ResolvedConfig;
  return [resolved.server?.headers ?? {}, resolved.preview?.headers ?? {}];
}

function allHeaderSets(): Headers[] {
  process.env.VITE_API_BASE_URL = PROD_URL;
  return [...headerSets('development'), ...headerSets('production')];
}

describe('Vite security headers', () => {
  it('applies nosniff and referrer policy in dev and production', () => {
    for (const headers of allHeaderSets()) {
      expect(headers['X-Content-Type-Options']).toBe('nosniff');
      expect(headers['Referrer-Policy']).toBe('strict-origin-when-cross-origin');
    }
  });

  it('applies frame protection in dev and production', () => {
    for (const headers of allHeaderSets()) {
      expect(headers['X-Frame-Options']).toBe('DENY');
      expect(headers['Content-Security-Policy-Report-Only']).toContain("frame-ancestors 'none'");
    }
  });

  it('applies a restrictive permissions policy', () => {
    for (const headers of allHeaderSets()) {
      const policy = headers['Permissions-Policy'] ?? '';
      expect(policy).toContain('camera=()');
      expect(policy).toContain('microphone=()');
      expect(policy).toContain('geolocation=()');
      expect(policy).toContain('clipboard-write=(self)');
    }
  });

  it('uses report-only CSP with required directives and no broad exceptions', () => {
    for (const headers of allHeaderSets()) {
      const csp = headers['Content-Security-Policy-Report-Only'] ?? '';
      for (const directive of [
        'default-src',
        'script-src',
        'style-src',
        'font-src',
        'img-src',
        'connect-src',
        'object-src',
        'base-uri',
        'form-action',
        'frame-ancestors',
      ]) {
        expect(csp).toContain(directive);
      }
      expect(csp).not.toContain("'unsafe-inline'");
      expect(csp).not.toContain("'unsafe-eval'");
      expect(csp).not.toContain('*');
    }
  });

  it('keeps dev sources out of production headers', () => {
    process.env.VITE_API_BASE_URL = PROD_URL;
    for (const headers of headerSets('production')) {
      const csp = headers['Content-Security-Policy-Report-Only'] ?? '';
      expect(csp).toContain(`connect-src 'self' ${PROD_URL}`);
      expect(csp).not.toContain('127.0.0.1');
      expect(csp).not.toContain('localhost');
      expect(csp).not.toContain('ws://');
    }
  });

  it('does not emit HSTS or enforcing CSP', () => {
    for (const headers of allHeaderSets()) {
      expect(headers['Strict-Transport-Security']).toBeUndefined();
      expect(headers['Content-Security-Policy']).toBeUndefined();
    }
  });
});
