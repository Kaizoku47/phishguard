// @vitest-environment node
import { describe, expect, it } from 'vitest';
import {
  DEV_API_BASE_URL,
  isLoopbackHost,
  resolveApiBaseUrl,
  validateProductionApiUrl,
} from './api-url';

const PROD = 'https://api.phishguard.example.invalid';

describe('production API URL validation', () => {
  it('accepts a valid https URL', () => {
    expect(validateProductionApiUrl(PROD)).toBe(PROD);
  });

  it('keeps an explicit https port and strips trailing slashes', () => {
    expect(validateProductionApiUrl(`${PROD}:8443///`)).toBe(`${PROD}:8443`);
  });

  it('rejects missing configuration', () => {
    expect(() => validateProductionApiUrl(undefined)).toThrow(/required/);
    expect(() => validateProductionApiUrl('   ')).toThrow(/required/);
  });

  it('rejects plain http', () => {
    expect(() => validateProductionApiUrl('http://api.phishguard.example.invalid')).toThrow(
      /https/,
    );
  });

  it('rejects localhost and loopback addresses', () => {
    for (const value of [
      'https://localhost',
      'https://localhost:8000',
      'https://127.0.0.1:8000',
      'https://127.42.1.9',
      'https://[::1]:8000',
      'https://0.0.0.0',
      'https://[::ffff:127.0.0.1]',
    ]) {
      expect(() => validateProductionApiUrl(value), value).toThrow(/loopback|localhost/);
    }
  });

  it('detects loopback hostnames', () => {
    expect(isLoopbackHost('LOCALHOST.')).toBe(true);
    expect(isLoopbackHost('[::1]')).toBe(true);
    expect(isLoopbackHost('127.1.2.3')).toBe(true);
    expect(isLoopbackHost('api.phishguard.example.invalid')).toBe(false);
  });

  it('rejects embedded credentials', () => {
    expect(() => validateProductionApiUrl('https://user:pass@api.phishguard.example.invalid')).toThrow(
      /credentials/,
    );
  });

  it('rejects malformed and wildcard values', () => {
    for (const value of ['not-a-url', '*', 'https://*', 'https://']) {
      expect(() => validateProductionApiUrl(value), value).toThrow();
    }
  });

  it('rejects query strings and fragments', () => {
    expect(() => validateProductionApiUrl(`${PROD}?x=1`)).toThrow(/query/);
    expect(() => validateProductionApiUrl(`${PROD}#frag`)).toThrow(/fragment/);
  });
});

describe('development API URL resolution', () => {
  it('uses the local default when unset', () => {
    expect(resolveApiBaseUrl(undefined, false)).toBe(DEV_API_BASE_URL);
  });

  it('honours an explicit local override', () => {
    expect(resolveApiBaseUrl('http://127.0.0.1:8000/', false)).toBe(DEV_API_BASE_URL);
  });
});
