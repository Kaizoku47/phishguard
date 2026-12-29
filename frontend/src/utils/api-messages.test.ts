import { describe, expect, it } from 'vitest';
import { safeApiMessage } from './api-messages';
import type { ApiErrorKind } from '../api/client';

describe('safe API error messages', () => {
  const cases: Array<[number, ApiErrorKind, RegExp]> = [
    [400, 'validation', /request could not be processed/i],
    [401, 'auth', /local service rejected the request/i],
    [403, 'auth', /local service denied the request/i],
    [404, 'not-found', /No evidence record was found/i],
    [409, 'not-analyzed', /Analysis has not been performed yet/i],
    [413, 'validation', /file is too large/i],
    [422, 'validation', /Some details are not valid/i],
    [429, 'server', /Too many requests/i],
    [500, 'server', /Something went wrong on the server/i],
    [502, 'server', /service is not available right now/i],
    [503, 'server', /service is not available right now/i],
    [504, 'server', /service is not available right now/i],
    [418, 'server', /request could not be completed/i],
  ];

  it.each(cases)('maps status %i to an approved message', (status, kind, expected) => {
    expect(safeApiMessage(status, kind)).toMatch(expected);
  });

  it('uses a generic safe message for network failures', () => {
    expect(safeApiMessage(null, 'network')).toMatch(/Cannot reach the local service/i);
  });

  it('keeps a curated mailbox login sentence but drops other server text', () => {
    expect(
      safeApiMessage(400, 'validation', 'The mail server rejected that address and password.'),
    ).toBe('The mail server rejected that address and password.');
    expect(safeApiMessage(500, 'server', 'SQL connection failed at /var/lib/db')).not.toContain(
      '/var/lib/db',
    );
  });

  it('does not use technical wording in mapped messages', () => {
    const all = [null, 400, 401, 403, 404, 409, 413, 422, 429, 500, 502, 503, 504, 418].map(
      (status) => safeApiMessage(status, 'server'),
    );
    for (const message of all) {
      expect(message).not.toMatch(/UUID|HTTP|API|stack trace/i);
    }
  });

  it('keeps a curated pre-start guard sentence', () => {
    expect(
      safeApiMessage(
        503,
        'server',
        'The investigation did not start. OTX is rate limited. Try again later.',
      ),
    ).toBe('The investigation did not start. OTX is rate limited. Try again later.');
    expect(
      safeApiMessage(503, 'server', 'The investigation did not start. Evil detail.'),
    ).toBe('The service is not available right now. Try again shortly.');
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
