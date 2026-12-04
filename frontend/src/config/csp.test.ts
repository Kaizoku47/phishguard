// @vitest-environment node
import { describe, expect, it } from 'vitest';
import { buildProductionCsp, DEV_CSP } from './csp';

const PROD = 'https://api.phishguard.example.invalid';

const DIRECTIVES = [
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
];

describe('CSP separation', () => {
  it('keeps development-only sources in the development CSP', () => {
    expect(DEV_CSP).toContain('http://127.0.0.1:8000');
    expect(DEV_CSP).toContain('ws://127.0.0.1:5173');
  });

  it('excludes development-only sources from the production CSP', () => {
    const csp = buildProductionCsp(PROD);
    expect(csp).not.toContain('127.0.0.1');
    expect(csp).not.toContain('localhost');
    expect(csp).not.toContain('ws://');
    expect(csp).not.toContain('http://');
    expect(csp).toContain(`connect-src 'self' ${PROD}`);
  });

  it('rejects insecure or wildcard production API origins', () => {
    expect(() => buildProductionCsp('http://api.phishguard.example.invalid')).toThrow(/https/);
    expect(() => buildProductionCsp('https://127.0.0.1')).toThrow(/loopback/);
    expect(() => buildProductionCsp('*')).toThrow();
    expect(() => buildProductionCsp(undefined)).toThrow(/required/);
  });

  it('preserves restrictive directives and frame protection', () => {
    for (const csp of [DEV_CSP, buildProductionCsp(PROD)]) {
      for (const directive of DIRECTIVES) expect(csp).toContain(directive);
      expect(csp).toContain("object-src 'none'");
      expect(csp).toContain("frame-ancestors 'none'");
      expect(csp).not.toContain("'unsafe-inline'");
      expect(csp).not.toContain("'unsafe-eval'");
      expect(csp).not.toContain('*');
    }
  });

  it('allow-lists no third-party font or analytics domains', () => {
    for (const csp of [DEV_CSP, buildProductionCsp(PROD)]) {
      expect(csp).not.toContain('fonts.googleapis.com');
      expect(csp).not.toContain('fonts.gstatic.com');
      expect(csp).not.toContain('google-analytics');
      expect(csp).not.toContain('doubleclick');
    }
  });
});
