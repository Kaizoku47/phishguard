import { useEffect, useState } from 'react';
import { fetchIntegrity, toApiError } from '../../api/client';
import type { IntegrityStatus } from '../../api/types';
import { safeApiMessage } from '../../utils/api-messages';
import ErrorMessage from '../ErrorMessage';

type IntegrityState =
  | { status: 'loading' }
  | { status: 'loaded'; value: IntegrityStatus }
  | { status: 'error'; message: string };

function statusLabel(value: IntegrityStatus): { label: string; tone: string } {
  if (!value.evidence_present) return { label: 'Verification unavailable — evidence file not present', tone: 'waiting' };
  if (value.verified === true) return { label: 'Verified', tone: 'ready' };
  if (value.verified === false) return { label: 'Verification failed', tone: 'error' };
  return { label: 'Not verified', tone: 'waiting' };
}

export default function EvidenceIntegritySection({
  uuid,
  sha256,
}: {
  uuid: string;
  sha256?: string | null;
}) {
  const [state, setState] = useState<IntegrityState>({ status: 'loading' });

  useEffect(() => {
    const controller = new AbortController();
    let active = true;
    setState({ status: 'loading' });
    fetchIntegrity(uuid, controller.signal)
      .then((value) => {
        if (active) setState({ status: 'loaded', value });
      })
      .catch((error: unknown) => {
        if (!active || controller.signal.aborted) return;
        if (error instanceof DOMException && error.name === 'AbortError') return;
        const apiError = toApiError(error);
        // toApiError never exposes raw detail; the client logs it already.
        setState({ status: 'error', message: safeApiMessage(apiError.status, apiError.kind) });
      });
    return () => {
      active = false;
      controller.abort();
    };
  }, [uuid]);

  const label = state.status === 'loaded' ? statusLabel(state.value) : null;

  return (
    <section
      className="report-page-section"
      id="report-section-evidence"
      aria-labelledby="report-section-evidence-title"
      data-implemented="true"
    >
      <div className="surface-head">
        <div>
          <h3 className="surface-title" id="report-section-evidence-title">Evidence & Integrity</h3>
          <p className="surface-sub">Stored evidence identity and digest verification.</p>
        </div>
      </div>

      <dl className="report-field-grid">
        <div className="report-field"><dt>Evidence UUID</dt><dd><code>{uuid}</code></dd></div>
        <div className="report-field"><dt>SHA-256 fingerprint</dt><dd>{sha256 ? <code>{sha256}</code> : 'Digest unavailable for this evidence UUID'}</dd></div>
        <div className="report-field"><dt>Verification status</dt><dd>{label ? <span className={`status-chip status-chip--${label.tone}`}>{label.label}</span> : state.status === 'loading' ? 'Retrieving integrity status…' : 'Verification unavailable'}</dd></div>
        <div className="report-field"><dt>Verification timestamp</dt><dd>Not returned by the integrity endpoint</dd></div>
      </dl>

      {state.status === 'error' && (
        <ErrorMessage title="Integrity status unavailable" message={state.message} />
      )}

      <p className="panel-note">
        A stored SHA-256 proves byte-level consistency only. It does not prove the email is authentic or harmless. Internal storage paths are never displayed.
      </p>
    </section>
  );
}
