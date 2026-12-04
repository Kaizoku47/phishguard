import { useEffect, useState, type FormEvent } from 'react';
import { AlertTriangle, CheckCircle2, LoaderCircle, Search } from 'lucide-react';
import { isValidUuid, normalizeUuid } from '../../utils/validation';

interface InvestigationLookupProps {
  loading: boolean;
  resetKey: number;
  onLoad: (uuid: string) => void;
}

export default function InvestigationLookup({
  loading,
  resetKey,
  onLoad,
}: InvestigationLookupProps) {
  const [value, setValue] = useState('');
  const [error, setError] = useState('');
  const [note, setNote] = useState('');

  useEffect(() => {
    setValue('');
    setError('');
    setNote('');
  }, [resetKey]);

  function validate(): string | null {
    const uuid = normalizeUuid(value);
    if (!isValidUuid(uuid)) {
      setError('Enter a valid UUID in the form 8-4-4-4-12 hexadecimal characters.');
      setNote('');
      return null;
    }
    setError('');
    return uuid;
  }

  function handleValidate() {
    const uuid = validate();
    if (uuid) setNote('Format valid. Use “Load report” to retrieve the stored investigation.');
  }

  function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (loading) return;
    const uuid = validate();
    if (!uuid) return;
    setNote('');
    onLoad(uuid);
  }

  return (
    <form className="manual-uuid-form" onSubmit={handleSubmit}>
      <label className="field-label" htmlFor="manual-uuid">
        Manual investigation UUID
      </label>
      <div className="input-shell">
        <input
          id="manual-uuid"
          className="input"
          value={value}
          onChange={(event) => {
            setValue(event.target.value);
            setError('');
            setNote('');
          }}
          placeholder="00000000-0000-4000-8000-000000000000"
          aria-invalid={error.length > 0}
          aria-describedby="manual-uuid-hint"
          spellCheck={false}
        />
        <button type="button" className="btn btn--ghost" onClick={handleValidate} disabled={loading}>
          Validate reference
        </button>
        <button
          type="submit"
          className="btn btn--primary"
          disabled={!value.trim() || loading}
        >
          {loading ? <LoaderCircle aria-hidden="true" size={15} /> : <Search aria-hidden="true" size={15} />}
          {loading ? 'Loading…' : 'Load report'}
        </button>
      </div>
      <p className="field-hint" id="manual-uuid-hint">
        Enter an existing evidence UUID. The value is held in memory only; no history is stored.
      </p>
      {error && (
        <div className="feedback feedback--error" role="alert">
          <AlertTriangle aria-hidden="true" size={16} />
          <div><strong>Invalid UUID</strong><p>{error}</p></div>
        </div>
      )}
      {note && (
        <div className="feedback feedback--success" role="status" aria-live="polite">
          <CheckCircle2 aria-hidden="true" size={16} />
          <div><strong>Reference format valid</strong><p>{note}</p></div>
        </div>
      )}
    </form>
  );
}
