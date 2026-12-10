/**
 * Test-environment shims for APIs jsdom does not implement.
 *
 * `matchMedia` is the only one needed today: the shell uses it to switch the
 * hamburger between the desktop collapse and the mobile overlay. Without it,
 * every App test throws on mount. `scrollIntoView` exists in real browsers
 * (the shell scrolls the report into view after an investigation) but not in
 * jsdom; App.tsx calls it unguarded, and the resulting unhandled rejection
 * fails CI even when every assertion passes.
 */

type MediaQueryListener = (event: MediaQueryListEvent) => void;

if (typeof window !== 'undefined' && typeof window.matchMedia !== 'function') {
  window.matchMedia = (query: string): MediaQueryList => {
    const listeners = new Set<MediaQueryListener>();
    const list: MediaQueryList = {
      matches: false,
      media: query,
      onchange: null,
      addEventListener: (_type: string, listener: EventListenerOrEventListenerObject) => {
        if (typeof listener === 'function') listeners.add(listener as MediaQueryListener);
      },
      removeEventListener: (_type: string, listener: EventListenerOrEventListenerObject) => {
        if (typeof listener === 'function') listeners.delete(listener as MediaQueryListener);
      },
      addListener: (listener: MediaQueryListener) => listeners.add(listener),
      removeListener: (listener: MediaQueryListener) => listeners.delete(listener),
      dispatchEvent: () => true,
    };
    return list;
  };
}

export {};

if (typeof window !== 'undefined' && typeof Element !== 'undefined') {
  if (typeof Element.prototype.scrollIntoView !== 'function') {
    Element.prototype.scrollIntoView = () => {};
  }
}
