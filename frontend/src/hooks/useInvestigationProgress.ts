import { useEffect, useState } from 'react';
import { fetchInvestigationStage } from '../api/client';
import type { InvestigationStage } from '../api/types';

/**
 * Poll the active investigation stage for one upload or message.
 *
 * Progress is best effort: a failed read never changes the report state. The
 * timer stops when the key clears or the view unmounts.
 */
export function useInvestigationProgress(key: string | null): InvestigationStage | null {
  const [stage, setStage] = useState<InvestigationStage | null>(null);

  useEffect(() => {
    if (!key) {
      setStage(null);
      return;
    }
    setStage(null);
    const active = new AbortController();
    let stopped = false;
    let timer: number | undefined;

    const poll = async () => {
      if (stopped) return;
      try {
        const next = await fetchInvestigationStage(key, active.signal);
        if (!stopped && next) setStage(next);
      } catch {
        // Best effort only; the main request owns success and error states.
      }
      if (!stopped) {
        timer = window.setTimeout(() => void poll(), 350);
      }
    };

    void poll();
    return () => {
      stopped = true;
      active.abort();
      if (timer !== undefined) window.clearTimeout(timer);
    };
  }, [key]);

  return stage;
}
