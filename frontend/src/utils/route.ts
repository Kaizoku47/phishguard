/**
 * Minimal hash router.
 *
 * The application is a local single-page tool with two views, so a routing
 * library would be more surface than the problem deserves. A hash route has two
 * useful properties here: it needs no server rewrite rules, and a reload keeps
 * the operator on the page they were using.
 */

export type Route = 'home' | 'upload' | 'mailbox' | 'website' | 'settings';

/** The landing page is what a first visit shows. */
export const DEFAULT_ROUTE: Route = 'home';

export const ROUTES: Route[] = ['home', 'upload', 'mailbox', 'website', 'settings'];

const PATHS: Record<Route, string> = {
  home: '#/',
  upload: '#/upload',
  mailbox: '#/mailbox',
  website: '#/website',
  settings: '#/settings',
};

/** Map a raw `location.hash` value to a known route. Unknown hashes fall back. */
export function parseHash(hash: string): Route {
  const cleaned = hash.trim().replace(/^#\/?/, '').replace(/\/+$/, '').toLowerCase();
  if (cleaned === '') {
    return DEFAULT_ROUTE;
  }
  const match = ROUTES.find((route) => route === cleaned);
  return match ?? DEFAULT_ROUTE;
}

/** The href for a route, used so links work without JavaScript handlers. */
export function routeHref(route: Route): string {
  return PATHS[route];
}
