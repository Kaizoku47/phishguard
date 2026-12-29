import { useCallback, useEffect, useRef, useState } from 'react';
import {
  analyzeEmail,
  fetchInvestigation,
  fetchInvestigationStage,
  toApiError,
  type ApiError,
} from '../api/client';
import { isInvestigationStage, type InvestigationBundle, type InvestigationStage } from '../api/types';

export type ReportState =
  | { status: 'idle' }
  | { status: 'validated'; uuid: string }
  | { status: 'loading'; uuid: string; stage?: InvestigationStage }
  | { status: 'loaded'; uuid: string; bundle: InvestigationBundle }
  | { status: 'error'; uuid: string; error: ApiError };

export interface InvestigationController {
  state: ReportState;
  /** Read the stored report for a message that was already investigated. */
  load: (uuid: string) => Promise<void>;
  /** Investigate a message first, then read its report. */
  investigate: (uuid: string) => Promise<void>;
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

  const run = useCallback(
    async (uuid: string, mode: 'load' | 'investigate') => {
      cancel();
      const active = new AbortController();
      controller.current = active;
      const initialStage: InvestigationStage = mode === 'investigate' ? 'preflight' : 'report';
      setState({ status: 'loading', uuid, stage: initialStage });
      let polling = mode === 'investigate';
      let timer: number | undefined;
      const stopPolling = () => {
        polling = false;
        if (timer !== undefined) window.clearTimeout(timer);
      };
      const pollStage = async () => {
        if (!polling || active.signal.aborted) return;
        try {
          const next = await fetchInvestigationStage(uuid, active.signal);
          if (polling && isInvestigationStage(next)) {
            setState((previous) =>
              previous.status === 'loading' && previous.uuid === uuid
                ? { ...previous, stage: next }
                : previous,
            );
          }
        } catch {
          // Stage text is best effort and never changes the result state.
        }
        if (polling && !active.signal.aborted) {
          timer = window.setTimeout(() => void pollStage(), 350);
        }
      };
      try {
        let bundle: InvestigationBundle;
        if (mode === 'investigate') {
          void pollStage();
          await analyzeEmail(uuid, active.signal);
          stopPolling();
          if (active.signal.aborted) return;
          setState((previous) =>
            previous.status === 'loading' && previous.uuid === uuid
              ? { ...previous, stage: 'report' }
              : previous,
          );
          bundle = await fetchInvestigation(uuid, active.signal);
        } else {
          bundle = await fetchInvestigation(uuid, active.signal);
        }
        if (active.signal.aborted) return;
        setState({ status: 'loaded', uuid, bundle });
      } catch (error) {
        if (active.signal.aborted || (error instanceof DOMException && error.name === 'AbortError')) {
          return;
        }
        setState({ status: 'error', uuid, error: toApiError(error) });
      } finally {
        stopPolling();
        if (controller.current === active) controller.current = null;
      }
    },
    [cancel],
  );

  const load = useCallback((uuid: string) => run(uuid, 'load'), [run]);
  const investigate = useCallback((uuid: string) => run(uuid, 'investigate'), [run]);

  useEffect(() => cancel, [cancel]);

  return { state, load, investigate, cancel, reset };
}
