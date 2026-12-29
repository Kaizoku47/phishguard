import { useEffect, useRef, useState } from 'react';
import { Cpu, LoaderCircle } from 'lucide-react';
import {
  ApiError,
  fetchSettings,
  probeAIProvider,
  reorderAIProviders,
  saveAIProvider,
} from '../api/client';
import type { AIModel, AIProviderState } from '../api/types';
import { logTechnicalError } from '../utils/api-messages';
import ErrorMessage from './ErrorMessage';

interface ModelPickerProps {
  /** True while an investigation is running on the page. */
  disabled?: boolean;
}

function providersOf(value: unknown): AIProviderState[] {
  if (!value || typeof value !== 'object') return [];
  const list = (value as { ai_providers?: unknown }).ai_providers;
  return Array.isArray(list) ? (list as AIProviderState[]) : [];
}

/**
 * Pick the active AI provider and model from the intake pages.
 *
 * The saved Settings list is the source of truth: position 1 is active. The
 * provider dropdown shows that list and the model dropdown loads the selected
 * provider's models through the same probe the Settings page uses. Picking a
 * provider makes it active; picking a model saves it as that provider's model.
 * The model dropdown only renders once a provider is selected.
 */
export default function ModelPicker({ disabled = false }: ModelPickerProps) {
  const [providers, setProviders] = useState<AIProviderState[] | null>(null);
  const [loadError, setLoadError] = useState('');
  const [providerId, setProviderId] = useState('');
  const [models, setModels] = useState<AIModel[] | null>(null);
  const [modelsLoading, setModelsLoading] = useState(false);
  const [probeError, setProbeError] = useState('');
  const [pendingModel, setPendingModel] = useState<string | null>(null);
  const [actionError, setActionError] = useState('');
  const [busy, setBusy] = useState(false);
  const probeRef = useRef<AbortController | null>(null);

  useEffect(() => {
    const active = new AbortController();
    setLoadError('');
    fetchSettings(active.signal)
      .then((value) => {
        if (active.signal.aborted) return;
        const list = providersOf(value);
        setProviders(list);
        const first = list[0];
        if (first) {
          setProviderId(first.id);
          loadModels(first);
        }
      })
      .catch((cause: unknown) => {
        if (active.signal.aborted) return;
        if (cause instanceof DOMException && cause.name === 'AbortError') return;
        setProviders([]);
        setLoadError(
          cause instanceof ApiError
            ? cause.message
            : 'The active model could not be loaded. Open Settings to check the AI provider.',
        );
        if (!(cause instanceof ApiError)) logTechnicalError('model picker settings failed', cause);
      });
    return () => active.abort();
    // The mount fetch runs once; loadModels reads no changing state.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => () => probeRef.current?.abort(), []);

  function loadModels(provider: AIProviderState): void {
    probeRef.current?.abort();
    const controller = new AbortController();
    probeRef.current = controller;
    setModels(null);
    setModelsLoading(true);
    setProbeError('');
    probeAIProvider(
      {
        base_url: provider.base_url,
        api_mode: provider.api_mode,
        provider_id: provider.id,
      },
      controller.signal,
    )
      .then((result) => {
        if (controller.signal.aborted) return;
        setModels(Array.isArray(result.models) ? result.models : []);
      })
      .catch((cause: unknown) => {
        if (controller.signal.aborted) return;
        if (cause instanceof DOMException && cause.name === 'AbortError') return;
        setModels([]);
        setProbeError(
          cause instanceof ApiError
            ? cause.message
            : 'The model list could not be loaded. Try again.',
        );
        if (!(cause instanceof ApiError)) logTechnicalError('model list probe failed', cause);
      })
      .finally(() => {
        if (!controller.signal.aborted) setModelsLoading(false);
      });
  }

  const list = providers ?? [];
  const activeProvider = list[0] ?? null;
  const selectedProvider = list.find((item) => item.id === providerId) ?? null;
  const modelIds = selectedProvider
    ? [
        ...(models ?? []).map((item) => item.id),
        ...(selectedProvider.model &&
        !(models ?? []).some((item) => item.id === selectedProvider.model)
          ? [selectedProvider.model]
          : []),
      ]
    : [];

  async function chooseProvider(id: string): Promise<void> {
    if (busy || disabled || !providers) return;
    const provider = providers.find((item) => item.id === id);
    if (!provider || provider.id === providerId) return;
    const currentActive = providers[0] ?? null;
    if (!provider.configured && provider.id !== currentActive?.id) return;
    setProviderId(id);
    setActionError('');
    setPendingModel(null);
    loadModels(provider);
    if (!currentActive || currentActive.id === provider.id) return;
    setBusy(true);
    try {
      const ordered = [
        provider.id,
        ...providers.map((item) => item.id).filter((item) => item !== provider.id),
      ];
      const updated = await reorderAIProviders(ordered);
      setProviders(providersOf(updated));
    } catch (cause) {
      if (cause instanceof ApiError) {
        setActionError(cause.message);
      } else {
        logTechnicalError('active provider change failed', cause);
        setActionError('The provider could not be set as active. Try again.');
      }
      setProviderId(currentActive.id);
      loadModels(currentActive);
    } finally {
      setBusy(false);
    }
  }

  async function chooseModel(modelId: string): Promise<void> {
    if (busy || disabled || !selectedProvider) return;
    if (modelId === selectedProvider.model) return;
    setBusy(true);
    setActionError('');
    setPendingModel(modelId);
    try {
      const modelInfo = models?.find((item) => item.id === modelId) ?? null;
      const saved = await saveAIProvider({
        id: selectedProvider.id,
        name: selectedProvider.name,
        base_url: selectedProvider.base_url,
        api_mode: selectedProvider.api_mode,
        model: modelId,
        context_tokens: modelInfo?.context_tokens ?? selectedProvider.context_tokens,
        needs_api_key: selectedProvider.needs_api_key,
      });
      let updatedList = providersOf(saved);
      // Editing the environment provider creates a new saved provider id.
      const targetId =
        selectedProvider.id === 'default'
          ? (updatedList[0]?.id ?? selectedProvider.id)
          : selectedProvider.id;
      if (
        updatedList.length > 0 &&
        updatedList[0]?.id !== targetId &&
        updatedList.some((item) => item.id === targetId)
      ) {
        const ordered = [
          targetId,
          ...updatedList.map((item) => item.id).filter((item) => item !== targetId),
        ];
        const reordered = await reorderAIProviders(ordered);
        updatedList = providersOf(reordered);
      }
      setProviders(updatedList);
      setProviderId(targetId);
    } catch (cause) {
      if (cause instanceof ApiError) {
        setActionError(cause.message);
      } else {
        logTechnicalError('model change failed', cause);
        setActionError('The model could not be changed. Try again.');
      }
    } finally {
      setPendingModel(null);
      setBusy(false);
    }
  }

  const head = (
    <div className="surface-head">
      <div>
        <h3 className="surface-title" id="model-picker-title">AI model</h3>
        <p className="surface-sub">Active provider · change the model used for investigation</p>
      </div>
      <span className="surface-icon"><Cpu aria-hidden="true" size={17} /></span>
    </div>
  );

  if (providers === null && !loadError) {
    return (
      <section className="surface model-picker" aria-labelledby="model-picker-title">
        {head}
        <p className="model-picker__status" role="status">
          Loading the active model…
        </p>
      </section>
    );
  }

  return (
    <section className="surface model-picker" aria-labelledby="model-picker-title">
      {head}
      <div className="model-picker__body">
        <div className="model-picker__current">
          <span className="meta-label">Active model</span>
          <span className="model-picker__value">
            {activeProvider ? (
              <>
                <strong>{activeProvider.name}</strong>
                {' · '}
                <code>{activeProvider.model}</code>
              </>
            ) : (
              'No AI provider configured.'
            )}
          </span>
        </div>

        {list.length > 0 && (
          <label className="model-picker__field">
            <span className="field-label">Provider</span>
            <div className="field-shell field-shell--plain">
              <select
                className="input"
                value={providerId}
                disabled={disabled || busy}
                aria-label="Provider"
                onChange={(event) => void chooseProvider(event.target.value)}
              >
                {list.map((provider) => (
                  <option
                    key={provider.id}
                    value={provider.id}
                    disabled={!provider.configured && provider.id !== activeProvider?.id}
                  >
                    {provider.name}
                    {provider.id === activeProvider?.id ? ' (active)' : ''}
                    {!provider.configured ? ' (not ready)' : ''}
                  </option>
                ))}
              </select>
            </div>
          </label>
        )}

        {selectedProvider && (
          <label className="model-picker__field">
            <span className="field-label">Model</span>
            <div className="field-shell field-shell--plain">
              <select
                className="input"
                value={pendingModel ?? selectedProvider.model}
                disabled={disabled || busy || modelsLoading}
                aria-label="Model"
                onChange={(event) => void chooseModel(event.target.value)}
              >
                {modelIds.map((id) => (
                  <option key={id} value={id}>
                    {id}
                  </option>
                ))}
              </select>
            </div>
          </label>
        )}

        {modelsLoading && (
          <p className="model-picker__status" role="status">
            <LoaderCircle className="spin" aria-hidden="true" size={13} /> Loading models…
          </p>
        )}
        {busy && pendingModel && (
          <p className="model-picker__status" role="status">
            <LoaderCircle className="spin" aria-hidden="true" size={13} /> Saving the active
            model…
          </p>
        )}
      </div>
      {loadError && (
        <ErrorMessage title="Model picker unavailable" message={loadError} />
      )}
      {probeError && <ErrorMessage title="Model list unavailable" message={probeError} />}
      {actionError && <ErrorMessage title="Model not changed" message={actionError} />}
    </section>
  );
}
