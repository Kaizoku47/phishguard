import { useEffect, useRef, useState, type FormEvent } from 'react';
import { createPortal } from 'react-dom';
import { CheckCircle2, LoaderCircle, PlugZap, X } from 'lucide-react';
import { ApiError, probeAIProvider, saveAIProvider } from '../../api/client';
import type { AIApiMode, AIModel, AIProviderState, SettingsView } from '../../api/types';
import ErrorMessage from '../ErrorMessage';
import { logTechnicalError } from '../../utils/api-messages';

const API_MODE_LABELS: Record<AIApiMode, string> = {
  auto: 'Auto-detect',
  openai: 'OpenAI chat completions',
  claude: 'Claude messages',
};

function modeLabel(mode: 'openai' | 'claude'): string {
  return mode === 'claude' ? 'Claude messages' : 'OpenAI chat completions';
}

export interface AIProviderModalProps {
  open: boolean;
  /** The provider being edited, or null when adding a new one. */
  provider: AIProviderState | null;
  onClose: () => void;
  onSaved: (view: SettingsView) => void;
}

interface ProbeInput {
  baseUrl: string;
  apiMode: AIApiMode;
  needsKey: boolean;
  apiKey: string;
}

/**
 * Add or edit one AI provider in a dialog.
 *
 * The provider list stays short and readable; the form only appears when the
 * operator is changing something. The edit and add paths share this one form.
 */
export default function AIProviderModal({
  open,
  provider,
  onClose,
  onSaved,
}: AIProviderModalProps) {
  const [aiName, setAiName] = useState('');
  const [aiBaseUrl, setAiBaseUrl] = useState('');
  const [aiMode, setAiMode] = useState<AIApiMode>('auto');
  const [aiContext, setAiContext] = useState('');
  const [aiModel, setAiModel] = useState('');
  const [aiNeedsKey, setAiNeedsKey] = useState(false);
  const [aiKey, setAiKey] = useState('');
  const [models, setModels] = useState<AIModel[] | null>(null);
  const [resolvedMode, setResolvedMode] = useState<'openai' | 'claude' | null>(null);
  const [probeBusy, setProbeBusy] = useState(false);
  const [probeOk, setProbeOk] = useState(false);
  const [probeError, setProbeError] = useState('');
  const [aiBusy, setAiBusy] = useState(false);
  const [aiError, setAiError] = useState('');

  const dialogRef = useRef<HTMLDivElement>(null);
  const firstFieldRef = useRef<HTMLInputElement>(null);
  const probeControllerRef = useRef<AbortController | null>(null);
  // Read the provider once when the dialog opens. Depending on the object
  // identity would reset the form while the operator is typing.
  const providerRef = useRef(provider);
  providerRef.current = provider;

  useEffect(() => {
    if (!open) return;
    const current = providerRef.current;
    setAiName(current?.name ?? '');
    setAiBaseUrl(current?.base_url ?? '');
    setAiMode(current?.api_mode ?? 'auto');
    setAiContext(current?.context_tokens ? String(current.context_tokens) : '');
    setAiModel(current?.model ?? '');
    // A saved key shows the field so the operator can replace it; leave it
    // blank to keep the stored key. Such a provider always needs a key, so
    // the operator does not get a checkbox to turn that off.
    setAiNeedsKey(current ? current.needs_api_key || current.key.configured : false);
    setAiKey('');
    setModels(null);
    setResolvedMode(null);
    setProbeBusy(false);
    setProbeOk(false);
    setProbeError('');
    setAiError('');
    firstFieldRef.current?.focus();
    // Editing a provider whose connection details are complete should show the
    // model list at once, without a click. A saved key stays on the server, so
    // pass an empty key here and let provider_id name it.
    if (
      current &&
      current.base_url.trim() &&
      (!current.needs_api_key || current.key.configured)
    ) {
      startProbe({
        baseUrl: current.base_url,
        apiMode: current.api_mode,
        needsKey: current.needs_api_key || current.key.configured,
        apiKey: '',
      });
    }
    return () => {
      probeControllerRef.current?.abort();
      probeControllerRef.current = null;
    };
  }, [open]);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        event.stopPropagation();
        onClose();
        return;
      }
      if (event.key !== 'Tab') return;
      // Keep focus inside the dialog: a modal that leaks focus to the page
      // behind it is not a modal.
      const focusable = dialogRef.current?.querySelectorAll<HTMLElement>(
        'a[href], button:not([disabled]), input:not([disabled]), select, textarea, [tabindex]:not([tabindex="-1"])',
      );
      if (!focusable || focusable.length === 0) return;
      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
    };
    document.addEventListener('keydown', onKeyDown, true);
    return () => document.removeEventListener('keydown', onKeyDown, true);
  }, [open, onClose]);

  function startProbe(input?: ProbeInput): void {
    probeControllerRef.current?.abort();
    const controller = new AbortController();
    probeControllerRef.current = controller;
    void runProbe(input, controller.signal);
  }

  async function runProbe(input?: ProbeInput, signal?: AbortSignal): Promise<void> {
    const baseUrl = (input?.baseUrl ?? aiBaseUrl).trim();
    const apiMode = input?.apiMode ?? aiMode;
    const needsKey = input?.needsKey ?? aiNeedsKey;
    const apiKey = input?.apiKey ?? aiKey;
    const activeProvider = providerRef.current;
    if (!baseUrl) {
      setModels(null);
      setResolvedMode(null);
      setProbeOk(false);
      setProbeError('Add the base URL to check the provider.');
      return;
    }
    if (needsKey && !apiKey.trim() && !activeProvider?.key.configured) {
      setModels(null);
      setResolvedMode(null);
      setProbeOk(false);
      setProbeError('Add the API key to check the provider.');
      return;
    }
    setProbeBusy(true);
    setProbeOk(false);
    setProbeError('');
    try {
      const result = await probeAIProvider(
        {
          base_url: baseUrl,
          api_mode: apiMode,
          api_key: needsKey ? apiKey.trim() || undefined : '',
          ...(activeProvider ? { provider_id: activeProvider.id } : {}),
        },
        signal,
      );
      if (signal?.aborted) return;
      setModels(result.models);
      setResolvedMode(result.api_mode);
      // The check passed only when it returned a usable model list.
      setProbeOk(result.models.length > 0);
    } catch (cause) {
      if (signal?.aborted) return;
      if (cause instanceof DOMException && cause.name === 'AbortError') return;
      const message =
        cause instanceof ApiError
          ? cause.message
          : 'The provider could not be checked. Try again.';
      if (!(cause instanceof ApiError)) logTechnicalError('AI provider probe failed', cause);
      setModels(null);
      setResolvedMode(null);
      setProbeOk(false);
      setProbeError(message);
    } finally {
      if (!signal?.aborted) setProbeBusy(false);
    }
  }

  function clearProbe(): void {
    probeControllerRef.current?.abort();
    probeControllerRef.current = null;
    setProbeBusy(false);
    setProbeOk(false);
    setModels(null);
    setResolvedMode(null);
    setProbeError('');
  }

  async function saveAI(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    if (aiBusy) return;
    const name = aiName.trim();
    const baseUrl = aiBaseUrl.trim();
    const model = aiModel.trim();
    if (!name || !baseUrl || !model) return;
    const contextText = aiContext.trim();
    const contextTokens = contextText ? Number(contextText) : null;
    if (contextTokens !== null && (!Number.isInteger(contextTokens) || contextTokens < 1)) {
      setAiError('Context tokens must be a positive whole number.');
      return;
    }
    setAiBusy(true);
    setAiError('');
    try {
      const updated = await saveAIProvider({
        ...(provider ? { id: provider.id } : {}),
        name,
        base_url: baseUrl,
        api_mode: aiMode,
        model,
        context_tokens: contextTokens,
        needs_api_key: aiNeedsKey,
        ...(aiNeedsKey && aiKey.trim() ? { api_key: aiKey.trim() } : {}),
      });
      onSaved(updated);
    } catch (cause) {
      const message =
        cause instanceof ApiError
          ? cause.message
          : 'The AI provider could not be saved. Try again.';
      if (!(cause instanceof ApiError)) logTechnicalError('AI provider save failed', cause);
      setAiError(message);
    } finally {
      setAiBusy(false);
    }
  }

  if (!open) return null;

  const selectedModel = models?.find((item) => item.id === aiModel) ?? null;
  const detectedContext = selectedModel?.context_tokens ?? null;
  const keyConfigured = Boolean(provider?.key.configured);

  return createPortal(
    <div
      className="modal-scrim"
      role="presentation"
      onMouseDown={(event) => {
        if (event.target === event.currentTarget && !aiBusy) onClose();
      }}
    >
      <div
        className="modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby="ai-provider-modal-title"
        ref={dialogRef}
      >
        <div className="modal-head">
          <h2 className="modal-title" id="ai-provider-modal-title">
            {provider ? 'Edit provider' : 'Add provider'}
          </h2>
          <button
            type="button"
            className="icon-button"
            onClick={onClose}
            disabled={aiBusy}
            aria-label="Close"
          >
            <X aria-hidden="true" size={16} />
          </button>
        </div>

        <form className="modal-body" onSubmit={(event) => void saveAI(event)}>
          {aiError && <ErrorMessage title="AI provider not saved" message={aiError} />}

          <div className="modal-fields">
            <div className="modal-field">
              <label className="field-label" htmlFor="settings-ai-name">
                Provider name
              </label>
              <input
                id="settings-ai-name"
                ref={firstFieldRef}
                className="settings-input"
                type="text"
                autoComplete="off"
                placeholder="For example asAi"
                value={aiName}
                disabled={aiBusy}
                onChange={(event) => setAiName(event.target.value)}
              />
            </div>

            <div className="modal-field">
              <label className="field-label" htmlFor="settings-ai-mode">
                Chat completions
              </label>
              <select
                id="settings-ai-mode"
                className="settings-input settings-select"
                value={aiMode}
                disabled={aiBusy}
                onChange={(event) => {
                  setAiMode(event.target.value as AIApiMode);
                  clearProbe();
                }}
              >
                <option value="auto">{API_MODE_LABELS.auto}</option>
                <option value="openai">{API_MODE_LABELS.openai}</option>
                <option value="claude">{API_MODE_LABELS.claude}</option>
              </select>
              {aiMode === 'auto' && resolvedMode && (
                <p className="settings-desc">Detected: {modeLabel(resolvedMode)}.</p>
              )}
            </div>

            <div className="modal-field modal-field--wide">
              <label className="field-label" htmlFor="settings-ai-base-url">
                Base URL
              </label>
              <input
                id="settings-ai-base-url"
                className="settings-input"
                type="url"
                autoComplete="off"
                spellCheck={false}
                placeholder="https://api.example.com/v1"
                value={aiBaseUrl}
                disabled={aiBusy}
                onChange={(event) => {
                  setAiBaseUrl(event.target.value);
                  clearProbe();
                }}
              />
            </div>

            <div className="modal-field">
              <label className="field-label" htmlFor="settings-ai-context">
                Context tokens (optional)
              </label>
              <input
                id="settings-ai-context"
                className="settings-input"
                type="number"
                min={1}
                inputMode="numeric"
                placeholder={
                  detectedContext
                    ? `Auto (${detectedContext})`
                    : provider?.context_tokens
                      ? String(provider.context_tokens)
                      : 'Auto'
                }
                value={aiContext}
                disabled={aiBusy}
                onChange={(event) => setAiContext(event.target.value)}
              />
              <p className="settings-desc">
                Leave blank to use the value from the provider.
                {detectedContext ? ` Detected: ${detectedContext}.` : ''}
              </p>
            </div>

            {!keyConfigured && (
              <div className="modal-field modal-field--wide">
                <label className="settings-check">
                  <input
                    type="checkbox"
                    checked={aiNeedsKey}
                    disabled={aiBusy}
                    onChange={(event) => {
                      setAiNeedsKey(event.target.checked);
                      clearProbe();
                    }}
                  />
                  Needs API keys
                </label>
              </div>
            )}

            {aiNeedsKey && (
              <div className="modal-field modal-field--wide">
                <label className="field-label" htmlFor="settings-ai-key">
                  API key
                </label>
                <input
                  id="settings-ai-key"
                  className="settings-input"
                  type="password"
                  autoComplete="off"
                  spellCheck={false}
                  placeholder={
                    provider?.key.configured && provider.key.masked
                      ? `Saved: ${provider.key.masked}`
                      : 'Paste key'
                  }
                  value={aiKey}
                  disabled={aiBusy}
                  onChange={(event) => {
                    setAiKey(event.target.value);
                    clearProbe();
                  }}
                />
                {provider?.key.configured && (
                  <p className="settings-desc">A key is saved. Leave this blank to keep it.</p>
                )}
              </div>
            )}

            <div className="modal-field modal-field--wide">
              <label className="field-label" htmlFor="settings-ai-model">
                Default model
              </label>
              {models !== null && models.length > 0 ? (
                <select
                  id="settings-ai-model"
                  className="settings-input settings-select"
                  value={aiModel}
                  disabled={aiBusy}
                  onChange={(event) => setAiModel(event.target.value)}
                >
                  <option value="">Select a model</option>
                  {aiModel && !models.some((item) => item.id === aiModel) && (
                    <option value={aiModel}>{aiModel}</option>
                  )}
                  {models.map((item) => (
                    <option key={item.id} value={item.id}>
                      {item.id}
                    </option>
                  ))}
                </select>
              ) : (
                <>
                  <button
                    type="button"
                    id="settings-ai-model"
                    className="settings-input settings-select settings-model-trigger"
                    disabled={aiBusy || probeBusy}
                    aria-describedby="settings-ai-model-hint"
                    onClick={() => startProbe()}
                  >
                    {probeBusy
                      ? 'Checking…'
                      : aiModel
                        ? `Current model: ${aiModel}`
                        : 'Click to load models'}
                  </button>
                  <p className="settings-desc" id="settings-ai-model-hint">
                    {aiModel
                      ? 'Click to check the connection and load the model list.'
                      : 'Click to check the connection and load models.'}
                  </p>
                </>
              )}
            </div>
          </div>

          {probeBusy && (
            <p className="settings-desc" role="status">
              <LoaderCircle className="spin" aria-hidden="true" size={14} /> Checking provider…
            </p>
          )}
          {probeOk && !probeBusy && (
            <p className="settings-probe-ok" role="status">
              <CheckCircle2 aria-hidden="true" size={14} /> Connection successful.
            </p>
          )}
          {probeError && <ErrorMessage title="Provider not checked" message={probeError} />}
          {models !== null && models.length === 0 && (
            <ErrorMessage
              title="Provider not checked"
              message="The provider returned no models."
            />
          )}

          <div className="modal-actions">
            <button
              type="button"
              className="btn btn--ghost"
              disabled={aiBusy || probeBusy}
              onClick={() => startProbe()}
            >
              {probeBusy ? (
                <LoaderCircle className="spin" aria-hidden="true" size={15} />
              ) : (
                <PlugZap aria-hidden="true" size={15} />
              )}
              {probeBusy ? 'Checking…' : 'Check connection'}
            </button>
            <button
              type="submit"
              className="btn btn--primary"
              disabled={
                aiBusy || probeBusy || !aiName.trim() || !aiBaseUrl.trim() || !aiModel.trim()
              }
            >
              {aiBusy && <LoaderCircle className="spin" aria-hidden="true" size={15} />}
              {aiBusy ? 'Checking and saving…' : 'Save provider'}
            </button>
            <button
              type="button"
              className="btn btn--ghost"
              disabled={aiBusy}
              onClick={onClose}
            >
              Cancel
            </button>
          </div>
        </form>
      </div>
    </div>,
    document.body,
  );
}
