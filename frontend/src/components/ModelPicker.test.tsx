import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import ModelPicker from './ModelPicker';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

const PRIMARY = {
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

const BACKUP = {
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

function settingsView(providers: unknown[]) {
  return {
    keys: {
      otx: { configured: false, masked: null },
      vt: { configured: false, masked: null },
    },
    ai_providers: providers,
  };
}

type Handler = (url: string, init?: RequestInit) => Response | Promise<Response>;

function mockFetch(handler: Handler) {
  const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) =>
    handler(String(input), init),
  );
  vi.stubGlobal('fetch', fetchMock);
  return fetchMock;
}

function probeHandler(modelsByProvider: Record<string, string[]>) {
  return (url: string, init?: RequestInit): Response => {
    if (url.includes('/api/v1/settings/ai/probe')) {
      const body = JSON.parse(String(init?.body ?? '{}')) as { provider_id?: string };
      const ids = modelsByProvider[body.provider_id ?? ''] ?? [];
      return jsonResponse({
        api_mode: 'openai',
        models: ids.map((id) => ({ id, context_tokens: null })),
      });
    }
    throw new Error(`unexpected ${url}`);
  };
}

beforeEach(() => {
  vi.stubGlobal('fetch', vi.fn());
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe('ModelPicker', () => {
  it('shows the active model and loads models only after the provider is loaded', async () => {
    let resolveSettings: ((value: Response) => void) | undefined;
    const settingsPromise = new Promise<Response>((resolve) => {
      resolveSettings = resolve;
    });
    const fetchMock = mockFetch((url, init) => {
      if (url.endsWith('/api/v1/settings')) return settingsPromise;
      return probeHandler({ p1: ['asai/gpt-6-mini'] })(url, init);
    });

    render(<ModelPicker />);

    // No provider is chosen yet, so the model dropdown must not be on the page.
    expect(screen.queryByLabelText('Model')).toBeNull();
    expect(screen.getByText(/Loading the active model/)).toBeTruthy();

    resolveSettings?.(jsonResponse(settingsView([PRIMARY, BACKUP])));

    const provider = (await screen.findByLabelText('Provider')) as HTMLSelectElement;
    const model = (await screen.findByLabelText('Model')) as HTMLSelectElement;
    expect(provider.value).toBe('p1');
    expect(model.value).toBe('asai/gpt-6-sol');
    expect(screen.getByText('Active model')).toBeTruthy();
    expect(document.querySelector('.model-picker__value')?.textContent).toContain('asAi');
    expect(document.querySelector('.model-picker__value')?.textContent).toContain(
      'asai/gpt-6-sol',
    );
    await waitFor(() => expect(model.textContent).toContain('asai/gpt-6-mini'));

    const probeCall = fetchMock.mock.calls.find((call) =>
      String(call[0]).includes('/api/v1/settings/ai/probe'),
    );
    expect(probeCall).toBeTruthy();
    const probeBody = JSON.parse(String((probeCall?.[1] as RequestInit | undefined)?.body)) as {
      provider_id: string;
    };
    expect(probeBody.provider_id).toBe('p1');
  });

  it('shows no model dropdown when no provider is available', async () => {
    mockFetch((url) => {
      if (url.endsWith('/api/v1/settings')) {
        return jsonResponse(settingsView([]));
      }
      throw new Error(`unexpected ${url}`);
    });

    render(<ModelPicker />);

    expect(await screen.findByText('No AI provider configured.')).toBeTruthy();
    expect(screen.queryByLabelText('Provider')).toBeNull();
    expect(screen.queryByLabelText('Model')).toBeNull();
  });

  it('loads the selected provider models and makes that provider active', async () => {
    let current = [PRIMARY, BACKUP];
    const fetchMock = mockFetch((url, init) => {
      const probe = probeHandler({
        p1: ['asai/gpt-6-sol'],
        p2: ['backup/model', 'backup/fast'],
      });
      if (url.endsWith('/api/v1/settings')) return jsonResponse(settingsView(current));
      if (url.endsWith('/api/v1/settings/ai/order')) {
        const body = JSON.parse(String(init?.body ?? '{}')) as { ids: string[] };
        const byId = new Map(current.map((item) => [item.id, item]));
        current = body.ids.map((id) => byId.get(id)).filter(Boolean) as typeof current;
        return jsonResponse(settingsView(current));
      }
      return probe(url, init);
    });

    render(<ModelPicker />);
    const provider = (await screen.findByLabelText('Provider')) as HTMLSelectElement;

    fireEvent.change(provider, { target: { value: 'p2' } });

    await waitFor(() => {
      const orderCall = fetchMock.mock.calls.find((call) =>
        String(call[0]).endsWith('/api/v1/settings/ai/order'),
      );
      expect(orderCall).toBeTruthy();
      const body = JSON.parse(
        String((orderCall?.[1] as RequestInit | undefined)?.body),
      ) as { ids: string[] };
      expect(body.ids).toEqual(['p2', 'p1']);
    });
    await waitFor(() => {
      const model = screen.getByLabelText('Model') as HTMLSelectElement;
      expect(model.value).toBe('backup/model');
      expect(model.textContent).toContain('backup/fast');
    });
    expect(document.querySelector('.model-picker__value')?.textContent).toContain('Backup');
    expect(document.querySelector('.model-picker__value')?.textContent).toContain(
      'backup/model',
    );
  });

  it('saves the chosen model as the active model', async () => {
    let savedModel = PRIMARY.model;
    const fetchMock = mockFetch((url, init) => {
      if (url.endsWith('/api/v1/settings')) {
        return jsonResponse(settingsView([{ ...PRIMARY, model: savedModel }, BACKUP]));
      }
      if (url.endsWith('/api/v1/settings/ai')) {
        const body = JSON.parse(String(init?.body ?? '{}')) as {
          id?: string;
          model: string;
        };
        if (body.id === 'p1') savedModel = body.model;
        return jsonResponse(
          settingsView([{ ...PRIMARY, model: savedModel }, BACKUP]),
        );
      }
      return probeHandler({ p1: ['asai/gpt-6-mini', 'asai/gpt-6-sol'] })(url, init);
    });

    render(<ModelPicker />);
    const model = (await screen.findByLabelText('Model')) as HTMLSelectElement;
    await waitFor(() => expect(model.textContent).toContain('asai/gpt-6-mini'));

    fireEvent.change(model, { target: { value: 'asai/gpt-6-mini' } });

    await waitFor(() => {
      expect(document.querySelector('.model-picker__value')?.textContent).toContain(
        'asai/gpt-6-mini',
      );
    });
    const saveCall = fetchMock.mock.calls.find(
      (call) =>
        String(call[0]).endsWith('/api/v1/settings/ai') &&
        (call[1] as RequestInit | undefined)?.method === 'PUT',
    );
    expect(saveCall).toBeTruthy();
    const body = JSON.parse(String((saveCall?.[1] as RequestInit | undefined)?.body)) as {
      id: string;
      model: string;
      needs_api_key: boolean;
    };
    expect(body.id).toBe('p1');
    expect(body.model).toBe('asai/gpt-6-mini');
    // The saved key stays on the server: the request must not carry a key.
    expect('api_key' in body).toBe(false);
  });
});
