import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import SettingsPage from './SettingsPage';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

const DEFAULT_PROVIDER = {
  id: 'default',
  name: 'NVIDIA NIM',
  base_url: 'https://integrate.api.nvidia.com/v1',
  api_mode: 'auto',
  resolved_api_mode: 'openai',
  context_tokens: null,
  model: 'nvidia/nemotron-3-ultra-550b-a55b',
  needs_api_key: true,
  key: { configured: false, masked: null },
  configured: false,
  saved: false,
};

const SAVED_PROVIDER = {
  id: 'p1',
  name: 'asAi',
  base_url: 'https://serveras.click/v1',
  api_mode: 'openai',
  resolved_api_mode: 'openai',
  context_tokens: 200000,
  model: 'asai/gpt-6-sol',
  needs_api_key: true,
  key: { configured: true, masked: 'asai****qY' },
  configured: true,
  saved: true,
};

const SECOND_PROVIDER = {
  id: 'p2',
  name: 'Backup',
  base_url: 'https://backup.example/v1',
  api_mode: 'openai',
  resolved_api_mode: 'openai',
  context_tokens: 100000,
  model: 'backup/model',
  needs_api_key: true,
  key: { configured: true, masked: 'back****ey' },
  configured: true,
  saved: true,
};

const BASE_VIEW = {
  keys: {
    otx: { configured: false, masked: null },
    vt: { configured: false, masked: null },
  },
  ai_providers: [DEFAULT_PROVIDER],
};

describe('SettingsPage', () => {
  beforeEach(() => {
    vi.stubGlobal('fetch', vi.fn());
  });

  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it('shows both key cards, the AI provider and no switches', async () => {
    vi.mocked(fetch).mockImplementation(() => Promise.resolve(jsonResponse(BASE_VIEW)));

    render(<SettingsPage />);

    expect(await screen.findByRole('heading', { name: 'OTX API key' })).toBeTruthy();
    expect(screen.getByRole('heading', { name: 'VirusTotal API key' })).toBeTruthy();
    expect(screen.getByRole('heading', { name: 'AI providers' })).toBeTruthy();
    expect(screen.getAllByText('Not connected')).toHaveLength(4);
    expect(screen.queryAllByRole('switch')).toHaveLength(0);
    // The add and edit form lives in a dialog, not on the page.
    expect(screen.queryByRole('dialog')).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: /Add provider/i }));
    expect(screen.getByRole('dialog')).toBeTruthy();
    expect(screen.getByRole('heading', { name: 'Add provider' })).toBeTruthy();
    expect(screen.getByLabelText('Provider name')).toBeTruthy();
    expect(screen.getByLabelText('Base URL')).toBeTruthy();
    expect(screen.getByLabelText('Chat completions')).toBeTruthy();
    // The API key field is hidden until the operator says the provider needs one.
    expect(screen.queryByLabelText('API key')).toBeNull();
  });

  it('shows the API key field after Needs API keys is checked without checking the provider', async () => {
    vi.mocked(fetch).mockImplementation(() => Promise.resolve(jsonResponse(BASE_VIEW)));

    render(<SettingsPage />);
    await screen.findByRole('heading', { name: 'AI providers' });
    fireEvent.click(screen.getByRole('button', { name: /Add provider/i }));
    fireEvent.click(screen.getByLabelText('Needs API keys'));

    expect(await screen.findByLabelText('API key')).toBeTruthy();
    // Only the initial settings load runs. The checkbox does not start a probe.
    await new Promise((resolve) => setTimeout(resolve, 600));
    expect(vi.mocked(fetch)).toHaveBeenCalledTimes(1);
  });

  it('loads models from the provider and saves the selected model', async () => {
    const saved = {
      ...BASE_VIEW,
      ai_providers: [SAVED_PROVIDER],
    };
    vi.mocked(fetch)
      .mockImplementationOnce(() => Promise.resolve(jsonResponse(BASE_VIEW)))
      .mockImplementationOnce(() =>
        Promise.resolve(
          jsonResponse({
            api_mode: 'openai',
            models: [
              { id: 'asai/gpt-6-sol', context_tokens: 200000 },
              { id: 'asai/claude-sonnet-5', context_tokens: 1000000 },
            ],
          }),
        ),
      )
      .mockImplementationOnce(() => Promise.resolve(jsonResponse(saved)));

    render(<SettingsPage />);
    await screen.findByRole('heading', { name: 'AI providers' });
    fireEvent.click(screen.getByRole('button', { name: /Add provider/i }));
    fireEvent.change(screen.getByLabelText('Provider name'), { target: { value: 'asAi' } });
    fireEvent.change(screen.getByLabelText('Base URL'), {
      target: { value: 'https://serveras.click/v1' },
    });
    fireEvent.change(screen.getByLabelText('Chat completions'), {
      target: { value: 'openai' },
    });
    fireEvent.click(screen.getByLabelText('Needs API keys'));
    fireEvent.change(screen.getByLabelText('API key'), { target: { value: 'asai_sk_test' } });
    // Clicking the model field checks the connection and loads the list.
    const trigger = screen.getByLabelText('Default model');
    expect(trigger.tagName).toBe('BUTTON');
    fireEvent.click(trigger);

    const picker = await screen.findByRole('combobox', { name: 'Default model' });
    expect(await screen.findByText('Connection successful.')).toBeTruthy();
    expect(await screen.findByRole('option', { name: 'asai/gpt-6-sol' })).toBeTruthy();
    fireEvent.change(picker, { target: { value: 'asai/gpt-6-sol' } });
    expect(screen.getByText(/Detected: 200000/)).toBeTruthy();
    expect(screen.queryByLabelText('Context tokens (optional)')).toHaveProperty(
      'placeholder',
      'Auto (200000)',
    );

    const probeCall = vi.mocked(fetch).mock.calls[1];
    expect(String(probeCall[0])).toContain('/api/v1/settings/ai/probe');
    expect(JSON.parse(String(probeCall[1]?.body))).toEqual({
      base_url: 'https://serveras.click/v1',
      api_mode: 'openai',
      api_key: 'asai_sk_test',
    });

    fireEvent.click(screen.getByRole('button', { name: /Save provider/i }));
    await waitFor(() =>
      expect(screen.getByText('AI provider saved and checked with the provider.')).toBeTruthy(),
    );
    const saveCall = vi.mocked(fetch).mock.calls[2];
    expect(String(saveCall[0])).toContain('/api/v1/settings/ai');
    expect(saveCall[1]?.method).toBe('PUT');
    expect(JSON.parse(String(saveCall[1]?.body))).toMatchObject({
      name: 'asAi',
      base_url: 'https://serveras.click/v1',
      api_mode: 'openai',
      model: 'asai/gpt-6-sol',
      context_tokens: null,
      needs_api_key: true,
      api_key: 'asai_sk_test',
    });
    expect(await screen.findByText('Active')).toBeTruthy();
    expect(screen.getByText(/Default model: asai\/gpt-6-sol/)).toBeTruthy();
    expect(screen.queryByRole('dialog')).toBeNull();
  });

  it('shows a plain message when the AI endpoint is rejected', async () => {
    vi.mocked(fetch)
      .mockImplementationOnce(() => Promise.resolve(jsonResponse(BASE_VIEW)))
      .mockImplementation(() =>
        Promise.resolve(
          jsonResponse(
            { detail: 'The provider rejected that key. Check the key and try again.' },
            400,
          ),
        ),
      );

    render(<SettingsPage />);
    await screen.findByRole('heading', { name: 'AI providers' });
    fireEvent.click(screen.getByRole('button', { name: /Add provider/i }));
    fireEvent.change(screen.getByLabelText('Base URL'), {
      target: { value: 'https://serveras.click/v1' },
    });
    fireEvent.click(screen.getByLabelText('Needs API keys'));
    fireEvent.change(screen.getByLabelText('API key'), { target: { value: 'wrong-key' } });
    fireEvent.click(screen.getByLabelText('Default model'));

    expect(
      await screen.findByText('The provider rejected that key. Check the key and try again.'),
    ).toBeTruthy();
    expect(screen.queryByRole('combobox', { name: 'Default model' })).toBeNull();
  });

  it('switches the active provider and reorders the list', async () => {
    const two = {
      ...BASE_VIEW,
      ai_providers: [SAVED_PROVIDER, SECOND_PROVIDER],
    };
    const reordered = {
      ...BASE_VIEW,
      ai_providers: [SECOND_PROVIDER, SAVED_PROVIDER],
    };
    vi.mocked(fetch)
      .mockImplementationOnce(() => Promise.resolve(jsonResponse(two)))
      .mockImplementationOnce(() => Promise.resolve(jsonResponse(reordered)));

    render(<SettingsPage />);
    await screen.findByRole('heading', { name: 'AI providers' });
    expect(screen.getByText('Active')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Make active' }));

    await waitFor(() => expect(screen.getByText('Provider is now active.')).toBeTruthy());
    const call = vi.mocked(fetch).mock.calls[1];
    expect(String(call[0])).toContain('/api/v1/settings/ai/order');
    expect(call[1]?.method).toBe('PUT');
    expect(JSON.parse(String(call[1]?.body))).toEqual({ ids: ['p2', 'p1'] });
  });

  it('moves one provider down and removes a saved provider', async () => {
    const two = {
      ...BASE_VIEW,
      ai_providers: [SAVED_PROVIDER, SECOND_PROVIDER],
    };
    vi.mocked(fetch)
      .mockImplementationOnce(() => Promise.resolve(jsonResponse(two)))
      .mockImplementationOnce(() =>
        Promise.resolve(jsonResponse({ ...BASE_VIEW, ai_providers: [SECOND_PROVIDER, SAVED_PROVIDER] })),
      )
      .mockImplementationOnce(() =>
        Promise.resolve(jsonResponse({ ...BASE_VIEW, ai_providers: [SECOND_PROVIDER] })),
      );

    render(<SettingsPage />);
    await screen.findByRole('heading', { name: 'AI providers' });
    fireEvent.click(screen.getByRole('button', { name: 'Move asAi down' }));

    await waitFor(() => expect(screen.getByText('Provider order saved.')).toBeTruthy());
    expect(JSON.parse(String(vi.mocked(fetch).mock.calls[1][1]?.body))).toEqual({
      ids: ['p2', 'p1'],
    });

    fireEvent.click(await screen.findByRole('button', { name: 'Remove asAi' }));
    await waitFor(() => expect(screen.getByText('AI provider removed.')).toBeTruthy());
    const removeCall = vi.mocked(fetch).mock.calls[2];
    expect(String(removeCall[0])).toContain('/api/v1/settings/ai/p1');
    expect(removeCall[1]?.method).toBe('DELETE');
  });

  it('edits a saved provider and keeps its key when the field is blank', async () => {
    const two = {
      ...BASE_VIEW,
      ai_providers: [SAVED_PROVIDER, SECOND_PROVIDER],
    };
    const updated = {
      ...BASE_VIEW,
      ai_providers: [SAVED_PROVIDER, { ...SECOND_PROVIDER, name: 'Backup edited' }],
    };
    vi.mocked(fetch)
      .mockImplementationOnce(() => Promise.resolve(jsonResponse(two)))
      .mockImplementationOnce(() =>
        Promise.resolve(
          jsonResponse({
            api_mode: 'openai',
            models: [
              { id: 'backup/model', context_tokens: 100000 },
              { id: 'backup/model-2', context_tokens: 200000 },
            ],
          }),
        ),
      )
      .mockImplementationOnce(() => Promise.resolve(jsonResponse(updated)));

    render(<SettingsPage />);
    await screen.findByRole('heading', { name: 'AI providers' });
    fireEvent.click(screen.getByRole('button', { name: 'Edit Backup' }));

    expect(screen.getByRole('dialog')).toBeTruthy();
    expect(screen.getByRole('heading', { name: 'Edit provider' })).toBeTruthy();
    expect(screen.getByLabelText('Provider name')).toHaveProperty('value', 'Backup');
    // A saved key hides the checkbox; the key field stays so the key can be replaced.
    expect(screen.queryByLabelText('Needs API keys')).toBeNull();
    expect(screen.getByLabelText('API key')).toHaveProperty('placeholder', 'Saved: back****ey');
    // Opening the edit dialog checks the provider with its saved key at once.
    const picker = await screen.findByRole('combobox', { name: 'Default model' });
    expect(picker).toHaveProperty('value', 'backup/model');
    expect(await screen.findByText('Connection successful.')).toBeTruthy();
    expect(await screen.findByRole('option', { name: 'backup/model-2' })).toBeTruthy();
    const probeCall = vi.mocked(fetch).mock.calls[1];
    expect(String(probeCall[0])).toContain('/api/v1/settings/ai/probe');
    expect(JSON.parse(String(probeCall[1]?.body))).toEqual({
      base_url: 'https://backup.example/v1',
      api_mode: 'openai',
      provider_id: 'p2',
    });

    fireEvent.change(screen.getByLabelText('Provider name'), {
      target: { value: 'Backup edited' },
    });
    fireEvent.click(screen.getByRole('button', { name: /Save provider/i }));

    await waitFor(() =>
      expect(screen.getByText('AI provider saved and checked with the provider.')).toBeTruthy(),
    );
    const call = vi.mocked(fetch).mock.calls[2];
    expect(String(call[0])).toContain('/api/v1/settings/ai');
    expect(JSON.parse(String(call[1]?.body))).toMatchObject({
      id: 'p2',
      name: 'Backup edited',
      base_url: 'https://backup.example/v1',
      model: 'backup/model',
      needs_api_key: true,
    });
    expect(JSON.parse(String(call[1]?.body))).not.toHaveProperty('api_key');
    expect(screen.queryByRole('dialog')).toBeNull();
  });

  it('shows Needs API keys when an edited provider has no saved key', async () => {
    vi.mocked(fetch).mockImplementation(() => Promise.resolve(jsonResponse(BASE_VIEW)));

    render(<SettingsPage />);
    await screen.findByRole('heading', { name: 'AI providers' });
    fireEvent.click(screen.getByRole('button', { name: 'Edit NVIDIA NIM' }));

    expect(screen.getByRole('dialog')).toBeTruthy();
    expect(screen.getByLabelText('Needs API keys')).toHaveProperty('checked', true);
    // No saved key, so opening the dialog does not check the provider.
    expect(vi.mocked(fetch)).toHaveBeenCalledTimes(1);
    fireEvent.click(screen.getByLabelText('Default model'));
    expect(await screen.findByText('Add the API key to check the provider.')).toBeTruthy();
    expect(vi.mocked(fetch)).toHaveBeenCalledTimes(1);
  });

  it('closes the modal with Cancel and Escape', async () => {
    vi.mocked(fetch).mockImplementation(() => Promise.resolve(jsonResponse(BASE_VIEW)));

    render(<SettingsPage />);
    await screen.findByRole('heading', { name: 'AI providers' });
    fireEvent.click(screen.getByRole('button', { name: /Add provider/i }));
    expect(screen.getByRole('dialog')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(screen.queryByRole('dialog')).toBeNull();

    fireEvent.click(screen.getByRole('button', { name: /Add provider/i }));
    expect(screen.getByRole('dialog')).toBeTruthy();
    fireEvent.keyDown(document, { key: 'Escape' });
    expect(screen.queryByRole('dialog')).toBeNull();
  });

  it('connects a key, sends it for checking, and shows it as connected', async () => {
    const connected = {
      ...BASE_VIEW,
      keys: {
        otx: { configured: true, masked: 'abcd********wxyz' },
        vt: { configured: false, masked: null },
      },
    };
    vi.mocked(fetch)
      .mockImplementationOnce(() => Promise.resolve(jsonResponse(BASE_VIEW)))
      .mockImplementationOnce(() => Promise.resolve(jsonResponse(connected)));

    render(<SettingsPage />);
    const input = await screen.findByLabelText('OTX API key');
    fireEvent.change(input, { target: { value: 'new-otx-key' } });
    fireEvent.click(screen.getByRole('button', { name: /Connect OTX API key/i }));

    await waitFor(() => expect(screen.getByText('Connected')).toBeTruthy());
    const call = vi.mocked(fetch).mock.calls[1];
    expect(String(call[0])).toContain('/api/v1/settings/keys/otx');
    expect(call[1]?.method).toBe('POST');
    expect(call[1]?.body).toBe(JSON.stringify({ api_key: 'new-otx-key' }));
    expect(screen.getByText('abcd********wxyz')).toBeTruthy();
    expect(screen.queryByLabelText('OTX API key')).toBeNull();
    expect(screen.getByRole('button', { name: /Remove OTX API key/i })).toBeTruthy();
    expect(screen.getByText(/Remove to connect a new key\./i)).toBeTruthy();
  });

  it('shows a plain message when the provider rejects a key', async () => {
    vi.mocked(fetch)
      .mockImplementationOnce(() => Promise.resolve(jsonResponse(BASE_VIEW)))
      .mockImplementationOnce(() =>
        Promise.resolve(
          jsonResponse(
            { detail: 'The provider rejected that key. Check the key and try again.' },
            400,
          ),
        ),
      );

    render(<SettingsPage />);
    fireEvent.change(await screen.findByLabelText('VirusTotal API key'), {
      target: { value: 'wrong-key' },
    });
    fireEvent.click(screen.getByRole('button', { name: /Connect VirusTotal API key/i }));

    expect(
      await screen.findByText('The provider rejected that key. Check the key and try again.'),
    ).toBeTruthy();
  });

  it('shows the full masked key length', async () => {
    const fullMask = `cff9${'*'.repeat(36)}cf1d`;
    const connected = {
      ...BASE_VIEW,
      keys: {
        otx: { configured: true, masked: fullMask },
        vt: { configured: false, masked: null },
      },
    };
    vi.mocked(fetch).mockImplementation(() => Promise.resolve(jsonResponse(connected)));

    render(<SettingsPage />);
    expect(await screen.findByText(fullMask)).toBeTruthy();
    expect(screen.queryByText('cff9********cf1d')).toBeNull();
  });

  it('removes a connected key', async () => {
    const connected = {
      ...BASE_VIEW,
      keys: {
        otx: { configured: true, masked: 'abcd********wxyz' },
        vt: { configured: false, masked: null },
      },
    };
    vi.mocked(fetch)
      .mockImplementationOnce(() => Promise.resolve(jsonResponse(connected)))
      .mockImplementationOnce(() => Promise.resolve(jsonResponse(BASE_VIEW)));

    render(<SettingsPage />);
    expect(await screen.findByText('abcd********wxyz')).toBeTruthy();
    expect(screen.queryByLabelText('OTX API key')).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: /Remove OTX API key/i }));

    await waitFor(() => expect(screen.getAllByText('Not connected')).toHaveLength(4));
    // The connect form returns only after the old key is gone.
    expect(screen.getByLabelText('OTX API key')).toBeTruthy();
    const call = vi.mocked(fetch).mock.calls[1];
    expect(String(call[0])).toContain('/api/v1/settings/keys/otx');
    expect(call[1]?.method).toBe('DELETE');
  });
});
