import { useCallback, useEffect, useRef, useState } from 'react';
import { fetchInvestigation, toApiError, type ApiError } from '../api/client';
import type { InvestigationBundle } from '../api/types';

export type ReportState =
  | { status: 'idle' }
  | { status: 'validated'; uuid: string }
  | { status: 'loading'; uuid: string }
  | { status: 'loaded'; uuid: string; bundle: InvestigationBundle }
  | { status: 'error'; uuid: string; error: ApiError };

export interface InvestigationController {
  state: ReportState;
  load: (uuid: string) => Promise<void>;
  cancel: () => void;
  reset: () => void;
}

export function useInvestigationReport(): InvestigationController {
  const [state, setState] = useState<ReportState>({ status: 'idle' });
  const controller = useRef<AbortController | null>(null);

  const cancel = useCallback(() => {
    controller.current?.abort();
    controller.current = null;
    setState({ status: 'idle' });
  }, []);

  const reset = useCallback(() => {
    cancel();
    setState({ status: 'idle' });
  }, [cancel]);

  const load = useCallback(
    async (uuid: string) => {
      cancel();
      const active = new AbortController();
      controller.current = active;
      setState({ status: 'loading', uuid });
      try {
        const bundle = await fetchInvestigation(uuid, active.signal);
        if (active.signal.aborted) return;
        setState({ status: 'loaded', uuid, bundle });
      } catch (error) {
        if (active.signal.aborted || (error instanceof DOMException && error.name === 'AbortError')) {
          return;
        }
        setState({ status: 'error', uuid, error: toApiError(error) });
      } finally {
        if (controller.current === active) controller.current = null;
      }
    },
    [cancel],
  );

  useEffect(() => cancel, [cancel]);

  return { state, load, cancel, reset };
}
