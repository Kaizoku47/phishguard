import { describe, expect, it } from 'vitest';
import { DEFAULT_ROUTE, parseHash, routeHref, ROUTES } from './route';

describe('route parsing', () => {
  it('defaults to the landing page for an empty hash', () => {
    expect(parseHash('')).toBe('home');
    expect(parseHash('#')).toBe('home');
    expect(parseHash('#/')).toBe('home');
  });

  it('maps each known path to its route', () => {
    expect(parseHash('#/upload')).toBe('upload');
    expect(parseHash('#/mailbox')).toBe('mailbox');
    expect(parseHash('#/website')).toBe('website');
    expect(parseHash('#/settings')).toBe('settings');
    expect(parseHash('#/home')).toBe('home');
  });

  it('tolerates case, missing slash and a trailing slash', () => {
    expect(parseHash('#mailbox')).toBe('mailbox');
    expect(parseHash('#/Mailbox/')).toBe('mailbox');
    expect(parseHash('  #/MAILBOX  ')).toBe('mailbox');
  });

  it('falls back instead of throwing on an unknown route', () => {
    expect(parseHash('#/unknown')).toBe(DEFAULT_ROUTE);
    expect(parseHash('#/../../etc/passwd')).toBe(DEFAULT_ROUTE);
  });

  it('every route has a distinct href', () => {
    const hrefs = ROUTES.map(routeHref);
    expect(new Set(hrefs).size).toBe(hrefs.length);
    expect(hrefs.every((href) => href.startsWith('#/'))).toBe(true);
  });
});
