import { describe, expect, it } from 'vitest';
import { safeApiMessage } from './api-messages';
import type { ApiErrorKind } from '../api/client';

describe('safe API error messages', () => {
  const cases: Array<[number, ApiErrorKind, RegExp]> = [
    [400, 'validation', /Request could not be processed/i],
    [401, 'auth', /local service rejected the request/i],
    [403, 'auth', /Access denied/i],
    [404, 'not-found', /No evidence record was found/i],
    [409, 'not-analyzed', /Analysis has not been performed yet/i],
    [413, 'validation', /exceeds the permitted size/i],
    [422, 'validation', /Request data is invalid/i],
    [429, 'server', /Too many requests/i],
    [500, 'server', /Internal server error/i],
    [502, 'server', /Service temporarily unavailable/i],
    [503, 'server', /Service temporarily unavailable/i],
    [504, 'server', /Service temporarily unavailable/i],
    [418, 'server', /request could not be completed/i],
  ];

  it.each(cases)('maps status %i to an approved message', (status, kind, expected) => {
    expect(safeApiMessage(status, kind)).toMatch(expected);
  });

  it('uses a generic safe message for network failures', () => {
    expect(safeApiMessage(null, 'network')).toMatch(/Network error/i);
  });

  it('never includes raw backend detail in mapped messages', () => {
    const all = [null, 400, 401, 403, 404, 409, 413, 422, 429, 500, 502, 503, 504, 418].map(
      (status) => safeApiMessage(status, 'server'),
    );
    for (const message of all) {
      expect(message).not.toMatch(/\/etc\/|stack trace|SECRET|password|token=/i);
    }
  });
});
