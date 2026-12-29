import { useEffect, useRef, useState, type FormEvent } from 'react';
import { CheckCircle2, KeyRound, LoaderCircle, Plus, Trash2 } from 'lucide-react';
import {
  ApiError,
  connectProviderKey,
  disconnectProviderKey,
  fetchSettings,
  removeAIProvider,
  reorderAIProviders,
} from '../../api/client';
import type { AIProviderState, ProviderKeyName, SettingsView } from '../../api/types';
import ErrorMessage from '../ErrorMessage';
import { logTechnicalError } from '../../utils/api-messages';
import AIProviderModal from './AIProviderModal';

interface KeyCardConfig {
  provider: ProviderKeyName;
  label: string;
  description: string;
}

const KEY_CARDS: KeyCardConfig[] = [
  {
    provider: 'otx',
    label: 'OTX API key',
    description: 'Checks sender domains, links and file hashes against LevelBlue OTX.',
  },
  {
    provider: 'vt',
    label: 'VirusTotal API key',
    description:
      'Checks attachment SHA-256 hashes against VirusTotal. Only the hash is sent, never the file.',
  },
];

function modeLabel(mode: 'openai' | 'claude'): string {
  return mode === 'claude' ? 'Claude messages' : 'OpenAI chat completions';
}

export default function SettingsPage() {
  const [view, setView] = useState<SettingsView | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState('');
  const [notice, setNotice] = useState('');
  const [keyInputs, setKeyInputs] = useState<Record<ProviderKeyName, string>>({
    otx: '',
    vt: '',
  });
  const [keyBusy, setKeyBusy] = useState<ProviderKeyName | null>(null);
  const [keyErrors, setKeyErrors] = useState<Partial<Record<ProviderKeyName, string>>>({});
  const [listBusy, setListBusy] = useState(false);
  const [listError, setListError] = useState('');
  const [modalOpen, setModalOpen] = useState(false);
  const [editingProvider, setEditingProvider] = useState<AIProviderState | null>(null);
  const triggerRef = useRef<HTMLButtonElement | null>(null);

  async function load(signal?: AbortSignal): Promise<void> {
    setLoading(true);
    setLoadError('');
    try {
      const value = await fetchSettings(signal);
      if (signal?.aborted) return;
      setView(value);
    } catch (cause) {
      if (signal?.aborted) return;
      if (cause instanceof ApiError) {
        setLoadError(cause.message);
      } else {
        logTechnicalError('settings fetch failed', cause);
        setLoadError('The settings could not be loaded. Try again.');
      }
    } finally {
      if (!signal?.aborted) setLoading(false);
    }
  }

  useEffect(() => {
    const active = new AbortController();
    void load(active.signal);
    return () => active.abort();
  }, []);

  function openAdd(trigger: HTMLButtonElement): void {
    triggerRef.current = trigger;
    setEditingProvider(null);
    setModalOpen(true);
  }

  function openEdit(provider: AIProviderState, trigger: HTMLButtonElement): void {
    triggerRef.current = trigger;
    setEditingProvider(provider);
    setModalOpen(true);
  }

  function closeModal(): void {
    setModalOpen(false);
    setEditingProvider(null);
    triggerRef.current?.focus();
    triggerRef.current = null;
  }

  function handleSaved(updated: SettingsView): void {
    setView(updated);
    setModalOpen(false);
    setEditingProvider(null);
    setNotice('AI provider saved and checked with the provider.');
    triggerRef.current?.focus();
    triggerRef.current = null;
  }

  async function applyOrder(ids: string[], message: string): Promise<void> {
    if (listBusy || modalOpen) return;
    setListBusy(true);
    setListError('');
    setNotice('');
    try {
      const updated = await reorderAIProviders(ids);
      setView(updated);
      setNotice(message);
    } catch (cause) {
      const messageText =
        cause instanceof ApiError
          ? cause.message
          : 'The provider order could not be saved. Try again.';
      if (!(cause instanceof ApiError)) logTechnicalError('AI provider reorder failed', cause);
      setListError(messageText);
    } finally {
      setListBusy(false);
    }
  }

  async function removeProvider(providerId: string): Promise<void> {
    if (listBusy || modalOpen) return;
    setListBusy(true);
    setListError('');
    setNotice('');
    try {
      const updated = await removeAIProvider(providerId);
      setView(updated);
      setNotice('AI provider removed.');
    } catch (cause) {
      const message =
        cause instanceof ApiError
          ? cause.message
          : 'The AI provider could not be removed. Try again.';
      if (!(cause instanceof ApiError)) logTechnicalError('AI provider remove failed', cause);
      setListError(message);
    } finally {
      setListBusy(false);
    }
  }

  async function connectKey(provider: ProviderKeyName): Promise<void> {
    const apiKey = keyInputs[provider].trim();
    if (!apiKey || keyBusy !== null) return;
    setKeyBusy(provider);
    setKeyErrors((previous) => ({ ...previous, [provider]: undefined }));
    setNotice('');
    try {
      const updated = await connectProviderKey(provider, apiKey);
      setView(updated);
      setKeyInputs((previous) => ({ ...previous, [provider]: '' }));
      setNotice('Key connected and checked with the provider.');
    } catch (cause) {
      const message =
        cause instanceof ApiError
          ? cause.message
          : 'The key could not be connected. Try again.';
      if (!(cause instanceof ApiError)) logTechnicalError('settings key connect failed', cause);
      setKeyErrors((previous) => ({ ...previous, [provider]: message }));
    } finally {
      setKeyBusy(null);
    }
  }

  async function removeKey(provider: ProviderKeyName): Promise<void> {
    if (keyBusy !== null) return;
    setKeyBusy(provider);
    setKeyErrors((previous) => ({ ...previous, [provider]: undefined }));
    setNotice('');
    try {
      const updated = await disconnectProviderKey(provider);
      setView(updated);
      setNotice('Key removed.');
    } catch (cause) {
      const message =
        cause instanceof ApiError
          ? cause.message
          : 'The key could not be removed. Try again.';
      if (!(cause instanceof ApiError)) logTechnicalError('settings key remove failed', cause);
      setKeyErrors((previous) => ({ ...previous, [provider]: message }));
    } finally {
      setKeyBusy(null);
    }
  }

  function submitKey(event: FormEvent<HTMLFormElement>, provider: ProviderKeyName): void {
    event.preventDefault();
    void connectKey(provider);
  }

  const providers = view?.ai_providers ?? [];
  const anyConnected = providers.some((item) => item.configured);

  return (
    <div className="settings-page">
      <header className="settings-head">
        <p className="command-kicker">
          <KeyRound aria-hidden="true" size={15} /> Settings / providers
        </p>
        <h2 className="command-title">Connect provider keys and AI.</h2>
        <p className="command-desc">
          Keys let PHISHGUARD check reputation and registration data. The AI providers run the
          scoring engine and the narrative. Each investigation checks every enabled service
          before it starts.
        </p>
      </header>

      {loading && !view && (
        <p className="settings-loading" role="status">
          Loading settings…
        </p>
      )}

      {loadError && !view && (
        <ErrorMessage title="Settings unavailable" message={loadError} onRetry={() => void load()} />
      )}

      {view && (
        <>
          {notice && (
            <div className="feedback feedback--success" role="status" aria-live="polite">
              <CheckCircle2 aria-hidden="true" size={17} />
              <div>
                <strong>Saved</strong>
                <p>{notice}</p>
              </div>
            </div>
          )}

          <section className="surface settings-section" aria-labelledby="settings-ai-title">
            <div className="surface-head">
              <div>
                <h3 className="surface-title" id="settings-ai-title">
                  AI providers
                </h3>
                <p className="surface-sub">
                  Add one or more chat endpoints. PHISHGUARD tries them from top to bottom, up to
                  3 tries each, and moves to the next provider when one fails.
                </p>
              </div>
              <div className="settings-ai-head-actions">
                <span className={`status-chip status-chip--${anyConnected ? 'ready' : 'neutral'}`}>
                  {anyConnected ? 'Connected' : 'Not connected'}
                </span>
                <button
                  type="button"
                  className="btn btn--primary"
                  disabled={listBusy}
                  onClick={(event) => openAdd(event.currentTarget)}
                >
                  <Plus aria-hidden="true" size={15} /> Add provider
                </button>
              </div>
            </div>

            {listError && <ErrorMessage title="AI providers not changed" message={listError} />}

            {providers.length > 0 && (
              <ol className="settings-provider-list" aria-label="AI providers in order">
                {providers.map((provider, index) => {
                  const ids = providers.map((item) => item.id);
                  const move = (delta: number) => {
                    const next = [...ids];
                    const target = index + delta;
                    if (target < 0 || target >= next.length) return;
                    [next[index], next[target]] = [next[target], next[index]];
                    void applyOrder(next, 'Provider order saved.');
                  };
                  return (
                    <li className="settings-provider-card" key={provider.id}>
                      <div className="settings-provider-head">
                        <div className="settings-provider-name">
                          <strong>{provider.name}</strong>
                          <span className="settings-provider-order">
                            {index === 0 ? 'Active' : `Fallback ${index}`}
                          </span>
                        </div>
                        <span
                          className={`status-chip status-chip--${provider.configured ? 'ready' : 'neutral'}`}
                        >
                          {provider.configured ? 'Connected' : 'Not connected'}
                        </span>
                      </div>
                      <p className="settings-desc">{provider.base_url}</p>
                      <p className="settings-desc">
                        {`Default model: ${provider.model} · ${modeLabel(
                          provider.resolved_api_mode,
                        )}${
                          provider.key.configured && provider.key.masked
                            ? ` · Key ${provider.key.masked}`
                            : ''
                        }`}
                      </p>
                      <div className="settings-provider-actions">
                        {index > 0 && (
                          <button
                            type="button"
                            className="btn btn--ghost"
                            disabled={listBusy || modalOpen}
                            onClick={() =>
                              void applyOrder(
                                [provider.id, ...ids.filter((id) => id !== provider.id)],
                                'Provider is now active.',
                              )
                            }
                          >
                            Make active
                          </button>
                        )}
                        <button
                          type="button"
                          className="btn btn--ghost"
                          aria-label={`Move ${provider.name} up`}
                          disabled={index === 0 || listBusy || modalOpen}
                          onClick={() => move(-1)}
                        >
                          Move up
                        </button>
                        <button
                          type="button"
                          className="btn btn--ghost"
                          aria-label={`Move ${provider.name} down`}
                          disabled={index === providers.length - 1 || listBusy || modalOpen}
                          onClick={() => move(1)}
                        >
                          Move down
                        </button>
                        <button
                          type="button"
                          className="btn btn--ghost"
                          aria-label={`Edit ${provider.name}`}
                          disabled={listBusy || modalOpen}
                          onClick={(event) => openEdit(provider, event.currentTarget)}
                        >
                          Edit
                        </button>
                        {provider.saved && (
                          <button
                            type="button"
                            className="btn btn--ghost"
                            aria-label={`Remove ${provider.name}`}
                            disabled={listBusy || modalOpen}
                            onClick={() => void removeProvider(provider.id)}
                          >
                            {listBusy ? (
                              <LoaderCircle className="spin" aria-hidden="true" size={15} />
                            ) : (
                              <Trash2 aria-hidden="true" size={15} />
                            )}
                            Remove
                          </button>
                        )}
                      </div>
                    </li>
                  );
                })}
              </ol>
            )}
          </section>

          <section className="surface settings-section" aria-labelledby="settings-keys-title">
            <div className="surface-head">
              <div>
                <h3 className="surface-title" id="settings-keys-title">
                  API keys
                </h3>
                <p className="surface-sub">
                  Keys stay on this machine. PHISHGUARD checks each key when you connect it.
                </p>
              </div>
              <span className="surface-icon">
                <KeyRound aria-hidden="true" size={17} />
              </span>
            </div>

            <div className="settings-keys">
              {KEY_CARDS.map((card) => {
                const configured = view.keys[card.provider]?.configured ?? false;
                const busy = keyBusy === card.provider;
                const error = keyErrors[card.provider];
                const inputId = `settings-${card.provider}-key`;
                return (
                  <article className="settings-key-card" key={card.provider}>
                    <div className="settings-key-head">
                      <h4 className="settings-key-title">{card.label}</h4>
                      <span
                        className={`status-chip status-chip--${configured ? 'ready' : 'neutral'}`}
                      >
                        {configured ? 'Connected' : 'Not connected'}
                      </span>
                    </div>
                    <p className="settings-desc">{card.description}</p>
                    {error && <ErrorMessage title="Key not changed" message={error} />}
                    {configured ? (
                      <div className="settings-key-current">
                        <div className="settings-key-value">
                          <span className="settings-key-value-label">Saved key</span>
                          <code className="settings-key-masked">
                            {view.keys[card.provider]?.masked ?? '********'}
                          </code>
                        </div>
                        <div className="settings-key-foot">
                          <p className="settings-desc">Remove to connect a new key.</p>
                          <button
                            type="button"
                            className="btn btn--ghost"
                            aria-label={`Remove ${card.label}`}
                            disabled={keyBusy !== null}
                            onClick={() => void removeKey(card.provider)}
                          >
                            {busy ? (
                              <LoaderCircle className="spin" aria-hidden="true" size={15} />
                            ) : (
                              <Trash2 aria-hidden="true" size={15} />
                            )}
                            {busy ? 'Removing key…' : 'Remove key'}
                          </button>
                        </div>
                      </div>
                    ) : (
                      <form
                        className="settings-key-form"
                        onSubmit={(event) => submitKey(event, card.provider)}
                      >
                        <label className="field-label" htmlFor={inputId}>
                          {card.label}
                        </label>
                        <input
                          id={inputId}
                          className="settings-input"
                          type="password"
                          autoComplete="off"
                          spellCheck={false}
                          placeholder="Paste key"
                          value={keyInputs[card.provider]}
                          disabled={keyBusy !== null}
                          onChange={(event) =>
                            setKeyInputs((previous) => ({
                              ...previous,
                              [card.provider]: event.target.value,
                            }))
                          }
                        />
                        <div className="settings-key-actions">
                          <button
                            type="submit"
                            className="btn btn--primary"
                            aria-label={`Connect ${card.label}`}
                            disabled={keyBusy !== null || !keyInputs[card.provider].trim()}
                          >
                            {busy && <LoaderCircle className="spin" aria-hidden="true" size={15} />}
                            {busy ? 'Checking key…' : 'Connect'}
                          </button>
                        </div>
                      </form>
                    )}
                  </article>
                );
              })}
            </div>
          </section>
        </>
      )}

      <AIProviderModal
        open={modalOpen}
        provider={editingProvider}
        onClose={closeModal}
        onSaved={handleSaved}
      />
    </div>
  );
}
