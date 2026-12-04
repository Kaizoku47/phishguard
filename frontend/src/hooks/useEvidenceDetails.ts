import { useEffect, useState } from 'react';
import { fetchEmailStatus } from '../api/client';
import type { EmailStatus } from '../api/types';

interface EvidenceDetailsState {
  uuid: string;
  value: EmailStatus | null;
  loading: boolean;
}

const EMPTY: EvidenceDetailsState = { uuid: '', value: null, loading: false };

/**
 * Bind evidence status and digest to the exact requested UUID.
 * A response is only exposed when its UUID still matches the current request.
 */
export function useEvidenceDetails(uuid: string) {
  const [state, setState] = useState<EvidenceDetailsState>(EMPTY);

  useEffect(() => {
    if (!uuid) {
      setState(EMPTY);
      return;
    }
    const controller = new AbortController();
    setState({ uuid, value: null, loading: true });
    fetchEmailStatus(uuid, controller.signal)
      .then((value) => {
        if (controller.signal.aborted) return;
        setState((current) =>
          current.uuid === uuid ? { uuid, value, loading: false } : current,
        );
      })
      .catch(() => {
        if (controller.signal.aborted) return;
        setState((current) =>
          current.uuid === uuid ? { uuid, value: null, loading: false } : current,
        );
      });
    return () => controller.abort();
  }, [uuid]);

  const current = state.uuid === uuid;
  return {
    status: current ? state.value?.status ?? null : null,
    sha256: current ? state.value?.sha256 ?? null : null,
    loading: current ? state.loading : false,
  };
}
