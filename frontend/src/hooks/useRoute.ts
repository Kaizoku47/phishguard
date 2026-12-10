import { useEffect, useState } from 'react';
import { DEFAULT_ROUTE, parseHash, routeHref, type Route } from '../utils/route';

/**
 * Current route plus a navigate function.
 *
 * `hashchange` is the single source of truth: navigate writes the hash, the
 * listener updates state, so back/forward and a manual edit behave identically.
 */
export function useRoute(): [Route, (route: Route) => void] {
  const [route, setRoute] = useState<Route>(() =>
    typeof window === 'undefined' ? DEFAULT_ROUTE : parseHash(window.location.hash),
  );

  useEffect(() => {
    const onHashChange = () => setRoute(parseHash(window.location.hash));
    window.addEventListener('hashchange', onHashChange);
    return () => window.removeEventListener('hashchange', onHashChange);
  }, []);

  function navigate(next: Route) {
    const href = routeHref(next);
    if (window.location.hash !== href) {
      window.location.hash = href;
    }
    setRoute(next);
  }

  return [route, navigate];
}
