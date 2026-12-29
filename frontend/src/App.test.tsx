import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import App, { API_BASE, MAX_UPLOAD_BYTES } from './App';

const UUID = '5f5f3b1a-9f2c-4b7e-8c10-2a6d4e0b71c3';

class MockXHR {
  static instances: MockXHR[] = [];

  upload: {
    onprogress?: (event: { lengthComputable: boolean; loaded: number; total: number }) => void;
    onload?: () => void;
  } = {};

  status = 0;
  responseText = '';
  onload: (() => void) | null = null;
  onerror: (() => void) | null = null;
  onabort: (() => void) | null = null;
  open = vi.fn((_method: string, _url: string) => {});
  setRequestHeader = vi.fn((_name: string, _value: string) => {});
  send = vi.fn((_body: unknown) => {});
  abort = vi.fn(() => {
    this.onabort?.();
  });

  constructor() {
    MockXHR.instances.push(this);
  }
}

function makeEml(name = 'sample.eml', size?: number): File {
  const file = new File(['From: analyst@example.test\r\n\r\nbody'], name, {
    type: name.endsWith('.eml') ? 'message/rfc822' : 'text/plain',
  });
  if (size !== undefined) Object.defineProperty(file, 'size', { value: size });
  return file;
}

// Reports are opened from the mailbox inbox now that the manual UUID lookup is
// gone. A minimal list response plus `openStoredReport` is the equivalent step.
function storedList(id: string) {
  return {
    items: [
      {
        id,
        subject: 'Stored message',
        from_address: 'sender@example.test',
        from_display_name: 'Sender',
        received_at: '2026-11-16T10:25:00Z',
        status: 'analysed',
        source: 'mailbox',
        score: 10,
        risk_band: 'low',
        auth_status: 'verified',
      },
    ],
    total: 1,
    limit: 25,
    offset: 0,
  };
}

async function openStoredReport(): Promise<void> {
  const row = await screen.findByRole('button', { name: 'Open report for Stored message' });
  fireEvent.click(row);
}

function selectFile(container: HTMLElement, file: File): void {
  const input = container.querySelector('input[type=file]') as HTMLInputElement;
  fireEvent.change(input, { target: { files: [file] } });
}

function renderApp() {
  return render(<App />);
}

function startButton(): HTMLButtonElement {
  return screen.getByRole('button', { name: /Start investigation/i }) as HTMLButtonElement;
}

beforeEach(() => {
  // The upload flow is a page of its own now; the landing page is the default.
  window.location.hash = '#/upload';
  localStorage.clear();
  sessionStorage.clear();
  MockXHR.instances = [];
  vi.stubGlobal('XMLHttpRequest', MockXHR);
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe('PHISHGUARD Pass 1.1.1 frontend corrections', () => {
  it('accepts a valid .eml selection', () => {
    const { container } = renderApp();
    selectFile(container, makeEml());

    expect(screen.getByText('sample.eml')).toBeTruthy();
    expect(startButton().disabled).toBe(false);
  });

  it('rejects an invalid extension', () => {
    const { container } = renderApp();
    selectFile(container, makeEml('payload.txt'));

    expect(screen.getByText(/Unsupported file format/)).toBeTruthy();
    expect(screen.queryByText('payload.txt')).toBeNull();
    expect(startButton().disabled).toBe(true);
  });

  it('rejects an oversized file before upload', () => {
    const { container } = renderApp();
    selectFile(container, makeEml('huge.eml', MAX_UPLOAD_BYTES + 1));

    expect(screen.getByText(/exceeds the 10 MiB limit/)).toBeTruthy();
    expect(screen.queryByText('huge.eml')).toBeNull();
    expect(MockXHR.instances.length).toBe(0);
  });

  it('applies the same validation to drag-and-drop', () => {
    const { container } = renderApp();
    const frame = container.querySelector('.upload-frame') as HTMLElement;

    fireEvent.dragOver(frame, { dataTransfer: { files: [] } });
    fireEvent.drop(frame, { dataTransfer: { files: [makeEml('dropped.txt')] } });

    expect(screen.getByText(/Unsupported file format/)).toBeTruthy();
    expect(screen.queryByText('dropped.txt')).toBeNull();
  });

  it('opens directly in the main interface without a login or token field', () => {
    const { container } = renderApp();

    expect(container.querySelector('#api-token')).toBeNull();
    expect(screen.queryByRole('button', { name: /Clear session/i })).toBeNull();
    expect(screen.getByText('Evidence workspace')).toBeTruthy();
    expect(startButton()).toBeTruthy();
  });

  it('never stores investigation state in browser storage', () => {
    const { container } = renderApp();
    selectFile(container, makeEml());
    fireEvent.click(startButton());

    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);
  });

  it('sends the raw File as the XHR request body', () => {
    const { container } = renderApp();
    const file = makeEml();
    selectFile(container, file);
    fireEvent.click(startButton());

    const xhr = MockXHR.instances[0];
    expect(xhr.open).toHaveBeenCalledWith('POST', `${API_BASE}/api/v1/emails`);
    expect(xhr.send).toHaveBeenCalledWith(file);
  });

  it('sets the content type and a progress key header', () => {
    const { container } = renderApp();
    selectFile(container, makeEml());
    fireEvent.click(startButton());

    const xhr = MockXHR.instances[0];
    expect(xhr.setRequestHeader).toHaveBeenCalledTimes(2);
    expect(xhr.setRequestHeader).toHaveBeenCalledWith('Content-Type', 'message/rfc822');
    const progressCall = xhr.setRequestHeader.mock.calls.find(
      (call) => call[0] === 'X-Investigation-Progress',
    );
    expect(progressCall?.[1]).toMatch(
      /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i,
    );
  });

  it('reports real upload progress', () => {
    const { container } = renderApp();
    selectFile(container, makeEml());
    fireEvent.click(startButton());
    const xhr = MockXHR.instances[0];

    act(() => {
      xhr.upload.onprogress?.({ lengthComputable: true, loaded: 25, total: 100 });
    });

    expect(screen.getByRole('progressbar').getAttribute('aria-valuenow')).toBe('25');
  });

  it('shows an HTTP failure with an alert', () => {
    const { container } = renderApp();
    selectFile(container, makeEml());
    fireEvent.click(startButton());
    const xhr = MockXHR.instances[0];
    xhr.status = 401;
    xhr.responseText = JSON.stringify({ detail: 'Authentication required.' });

    act(() => {
      xhr.onload?.();
    });

    expect(screen.getByText(/local service rejected the request/i)).toBeTruthy();
    expect(screen.getByRole('alert')).toBeTruthy();
  });

  it('shows a network failure', () => {
    const { container } = renderApp();
    selectFile(container, makeEml());
    fireEvent.click(startButton());
    const xhr = MockXHR.instances[0];

    act(() => {
      xhr.onerror?.();
    });

    expect(screen.getByText(/Cannot reach the local service/)).toBeTruthy();
  });

  it('shows upload and investigation stages in the report card', async () => {
    let stage = 'preflight';
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input);
        if (url.includes('/api/v1/investigation-progress/')) {
          return { ok: true, status: 200, json: async () => ({ stage }) } as Response;
        }
        if (url.includes('/api/v1/emails?')) {
          return { ok: true, status: 200, json: async () => ({ items: [], total: 0, limit: 25, offset: 0 }) } as Response;
        }
        return { ok: true, status: 200, json: async () => ({}) } as Response;
      }),
    );
    const { container } = renderApp();
    selectFile(container, makeEml());
    fireEvent.click(startButton());
    expect(screen.getByText('Uploading the message…')).toBeTruthy();

    const xhr = MockXHR.instances[0];
    act(() => {
      xhr.upload.onload?.();
    });
    expect(await screen.findByText('Checking connected services…')).toBeTruthy();

    stage = 'intelligence_geo';
    expect(await screen.findByText('Locating the mail server…', {}, { timeout: 1500 })).toBeTruthy();
  });

  it('requests the report automatically after a successful upload', () => {
    const fetchMock = vi.fn(async (_input: RequestInfo | URL) =>
      ({ ok: true, status: 200, json: async () => ({}) }) as Response,
    );
    vi.stubGlobal('fetch', fetchMock);
    const { container } = renderApp();
    selectFile(container, makeEml());
    fireEvent.click(startButton());
    const xhr = MockXHR.instances[0];
    xhr.status = 201;
    xhr.responseText = JSON.stringify({ id: '5f5f3b1a-9f2c-4b7e-8c10-2a6d4e0b71c3', status: 'parsed' });

    act(() => {
      xhr.onload?.();
    });

    // The Evidence reference panel that used to print the UUID is gone, so the
    // observable contract is that the report is fetched for that id.
    expect(screen.getByText(/Upload accepted/)).toBeTruthy();
    expect(
      fetchMock.mock.calls.some((call) =>
        String(call[0]).includes('/emails/5f5f3b1a-9f2c-4b7e-8c10-2a6d4e0b71c3/report'),
      ),
    ).toBe(true);
  });

  it('refreshes the report history after a successful upload', async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes('/api/v1/mailbox/status')) {
        return { ok: true, status: 200, json: async () => ({
          enabled: true, connected: true, host: 'imap.example.com', port: 993,
          user: 'analyst@example.com', folder: 'INBOX', authserv_ids: 'mx.google.com',
          poll_seconds: 60,
        }) } as Response;
      }
      if (url.includes('/api/v1/emails?')) {
        return {
          ok: true,
          status: 200,
          json: async () => ({ items: [], total: 0, limit: 10, offset: 0 }),
        } as Response;
      }
      if (url.includes('/api/v1/mailbox/status')) {
        return { ok: true, status: 200, json: async () => ({
          enabled: true, connected: true, host: 'imap.example.com', port: 993,
          user: 'analyst@example.com', folder: 'INBOX', authserv_ids: 'mx.google.com',
          poll_seconds: 60,
        }) } as Response;
      }
      if (url.endsWith('/report')) {
        // A complete payload: the report card reads `signals.filter`, so an empty
        // object throws after the state settles and Vitest reports it as unhandled.
        return {
          ok: true,
          status: 200,
          json: async () => ({
            email_id: UUID,
            score: 0,
            risk_band: 'low',
            signals: [],
            missing_evidence: [],
            intelligence: { domains: {}, hashes: {}, missing: [] },
            narrative: null,
            narrative_status: 'disabled',
            narrative_reason: null,
            engine_version: '1.0.0',
            created_at: '2026-11-16T10:25:00Z',
          }),
        } as Response;
      }
      throw new Error(`unexpected ${url}`);
    });
    vi.stubGlobal('fetch', fetchMock);
    const listCalls = () =>
      fetchMock.mock.calls.filter((call) => String(call[0]).includes('/api/v1/emails?')).length;
    const { container } = renderApp();
    await waitFor(() => expect(listCalls()).toBe(1));

    selectFile(container, makeEml());
    fireEvent.click(startButton());
    const xhr = MockXHR.instances[0];
    xhr.status = 201;
    xhr.responseText = JSON.stringify({ id: UUID, status: 'parsed' });

    act(() => {
      xhr.onload?.();
    });

    // The upload already stored the message; the list must reload without Refresh.
    await waitFor(() => expect(listCalls()).toBe(2));
  });

  it('resets state and aborts an in-flight request', () => {
    const { container } = renderApp();
    selectFile(container, makeEml());
    fireEvent.click(startButton());
    const xhr = MockXHR.instances[0];

    fireEvent.click(screen.getByRole('button', { name: /Reset/i }));

    expect(xhr.abort).toHaveBeenCalled();
    expect(startButton().disabled).toBe(true);
    expect(screen.queryByRole('progressbar')).toBeNull();
    expect(screen.queryByText('sample.eml')).toBeNull();
  });


  it('loads a stored report from the inbox without a bearer token', async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes('/api/v1/mailbox/status')) {
        return { ok: true, status: 200, json: async () => ({
          enabled: true, connected: true, host: 'imap.example.com', port: 993,
          user: 'analyst@example.com', folder: 'INBOX', authserv_ids: 'mx.google.com',
          poll_seconds: 60,
        }) } as Response;
      }
      if (url.includes('/api/v1/emails?')) {
        return { ok: true, status: 200, json: async () => storedList(UUID) } as Response;
      }
      if (url.includes('/api/v1/mailbox/status')) {
        return { ok: true, status: 200, json: async () => ({
          enabled: true, connected: true, host: 'imap.example.com', port: 993,
          user: 'analyst@example.com', folder: 'INBOX', authserv_ids: 'mx.google.com',
          poll_seconds: 60,
        }) } as Response;
      }
      if (url.endsWith('/analyze')) {
        return { ok: true, status: 202, json: async () => ({ id: UUID }) } as Response;
      }
      if (url.includes('/api/v1/mailbox/status')) {
        return { ok: true, status: 200, json: async () => ({
          enabled: true, connected: true, host: 'imap.example.com', port: 993,
          user: 'analyst@example.com', folder: 'INBOX', authserv_ids: 'mx.google.com',
          poll_seconds: 60,
        }) } as Response;
      }
      if (url.endsWith('/report')) {
        return { ok: true, status: 200, json: async () => ({
          email_id: UUID,
          score: 0,
          risk_band: 'low',
          signals: [],
          missing_evidence: [],
          intelligence: { domains: {}, hashes: {}, missing: [] },
          narrative: null,
          narrative_status: 'disabled',
          narrative_reason: null,
          engine_version: '1.0.0',
          created_at: '2026-11-16T10:25:00Z',
        }) } as Response;
      }
      throw new Error(`unexpected ${url}`);
    });
    window.location.hash = '#/mailbox';
    vi.stubGlobal('fetch', fetchMock);
    renderApp();

    await openStoredReport();

    // The report read follows the analyze POST, so it settles a tick later.
    const reportCall = await waitFor(() => {
      const call = fetchMock.mock.calls.find((c) => String(c[0]).endsWith('/report'));
      expect(call).toBeTruthy();
      return call;
    });
    const init = ((reportCall as unknown[] | undefined)?.[1] ?? {}) as RequestInit;
    expect(init.headers).toEqual({ Accept: 'application/json' });
    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);
  });

  it('aborts an active upload on unmount', () => {
    const { container, unmount } = renderApp();
    selectFile(container, makeEml());
    fireEvent.click(startButton());
    const xhr = MockXHR.instances[0];

    unmount();

    expect(xhr.abort).toHaveBeenCalled();
  });

  it('does not abort a completed upload on unmount', () => {
    const { container, unmount } = renderApp();
    selectFile(container, makeEml());
    fireEvent.click(startButton());
    const xhr = MockXHR.instances[0];
    xhr.status = 201;
    xhr.responseText = JSON.stringify({ id: '5f5f3b1a-9f2c-4b7e-8c10-2a6d4e0b71c3', status: 'parsed' });
    act(() => xhr.onload?.());

    unmount();

    expect(xhr.abort).not.toHaveBeenCalled();
  });

  it('does not show an ordinary failure after intentional cancellation', () => {
    const { container } = renderApp();
    selectFile(container, makeEml());
    fireEvent.click(startButton());
    const xhr = MockXHR.instances[0];

    fireEvent.click(screen.getByRole('button', { name: /Reset/i }));

    expect(xhr.abort).toHaveBeenCalled();
    expect(screen.queryByText(/Request failed|Cannot reach the local service|Something went wrong/i)).toBeNull();
  });

  it('does not update React state after unmount', () => {
    const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    const { container, unmount } = renderApp();
    selectFile(container, makeEml());
    fireEvent.click(startButton());
    const xhr = MockXHR.instances[0];

    unmount();
    act(() => {
      xhr.onload?.();
      xhr.onerror?.();
    });

    expect(errorSpy.mock.calls.join(' ')).not.toMatch(/state update|unmounted component/i);
    errorSpy.mockRestore();
  });

  it('allows a new upload after cancellation', () => {
    const { container } = renderApp();
    selectFile(container, makeEml());
    fireEvent.click(startButton());
    fireEvent.click(screen.getByRole('button', { name: /Reset/i }));

    selectFile(container, makeEml('second.eml'));
    fireEvent.click(startButton());

    expect(MockXHR.instances.length).toBe(2);
    expect(MockXHR.instances[1].open).toHaveBeenCalledWith('POST', `${API_BASE}/api/v1/emails`);
  });

  it('never displays raw backend detail in upload errors', () => {
    const { container } = renderApp();
    selectFile(container, makeEml());
    fireEvent.click(startButton());
    const xhr = MockXHR.instances[0];
    xhr.status = 500;
    xhr.responseText = JSON.stringify({ detail: 'SECRET_DB_PATH /var/lib/phishguard' });

    act(() => xhr.onload?.());

    expect(screen.queryByText(/SECRET_DB_PATH|\/var\/lib\/phishguard/)).toBeNull();
    expect(screen.getByText(/Something went wrong on the server/i)).toBeTruthy();
  });

  it('report retrieval failure does not falsely show completion', async () => {
    const UUID = '5f5f3b1a-9f2c-4b7e-8c10-2a6d4e0b71c3';
    vi.stubGlobal('fetch', vi.fn(async () => ({ ok: false, status: 409, json: async () => ({ detail: 'raw must not show' }) }) as Response));
    const { container } = renderApp();
    selectFile(container, makeEml());
    fireEvent.click(startButton());
    const xhr = MockXHR.instances[0];
    xhr.status = 201;
    xhr.responseText = JSON.stringify({ id: UUID, status: 'parsed', sha256: 'a'.repeat(64), size_bytes: 4 });

    await act(async () => {
      xhr.onload?.();
    });

    expect(await screen.findByText('Upload accepted. Investigation report unavailable.')).toBeTruthy();
    expect(screen.queryByText('Investigation completed. Report ready.')).toBeNull();
    expect(screen.queryByText('raw must not show')).toBeNull();
    expect(screen.getByText(`Evidence ${UUID}`)).toBeTruthy();
  });

  it('prevents duplicate upload submission while a request is in progress', () => {
    const { container } = renderApp();
    selectFile(container, makeEml());
    const button = startButton();
    fireEvent.click(button);
    fireEvent.click(button);

    expect(MockXHR.instances.length).toBe(1);
    expect(button.disabled).toBe(true);
  });

  it('automatically retrieves the persisted report after upload without manual UUID', async () => {
    const UUID = '5f5f3b1a-9f2c-4b7e-8c10-2a6d4e0b71c3';
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes('/api/v1/mailbox/status')) {
        return { ok: true, status: 200, json: async () => ({
          enabled: true, connected: true, host: 'imap.example.com', port: 993,
          user: 'analyst@example.com', folder: 'INBOX', authserv_ids: 'mx.google.com',
          poll_seconds: 60,
        }) } as Response;
      }
      if (url.endsWith('/report')) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            email_id: UUID,
            score: 42,
            risk_band: 'medium',
            signals: [],
            missing_evidence: [],
            intelligence: { domains: {}, hashes: {}, missing: [] },
            narrative: null,
            narrative_status: 'disabled',
            narrative_reason: null,
            engine_version: '1.0.0',
            created_at: '2026-11-30T10:25:00Z',
          }),
        } as Response;
      }
      if (url.endsWith('/attachments')) return { ok: true, status: 200, json: async () => ({ items: [] }) } as Response;
      if (url.endsWith('/metadata')) return { ok: true, status: 200, json: async () => ({ links: [] }) } as Response;
      throw new Error('unexpected');
    });
    vi.stubGlobal('fetch', fetchMock);
    const { container } = renderApp();
    selectFile(container, makeEml());
    fireEvent.click(startButton());
    const xhr = MockXHR.instances[0];
    xhr.status = 201;
    xhr.responseText = JSON.stringify({ id: UUID, status: 'parsed', sha256: 'a'.repeat(64), size_bytes: 4 });

    await act(async () => {
      xhr.onload?.();
    });

    expect(await screen.findByRole('button', { name: 'View Full Report' })).toBeTruthy();
    expect(fetchMock.mock.calls.some((call) => String(call[0]) === `${API_BASE}/api/v1/emails/${UUID}/report`)).toBe(true);
    expect(screen.getAllByText('42').length).toBeGreaterThan(0);
    expect(screen.getByText('Investigation completed. Report ready.')).toBeTruthy();
    expect(screen.queryByText(/Use this UUID in the report lookup/i)).toBeNull();
  });

  it('clicking Browse triggers the native file input', () => {
    const { container } = renderApp();
    const input = container.querySelector('input[type=file]') as HTMLInputElement;
    const clickSpy = vi.spyOn(input, 'click').mockImplementation(() => {});
    fireEvent.click(screen.getByRole('button', { name: 'Choose .eml file' }));
    expect(clickSpy).toHaveBeenCalled();
  });

  it('selecting a valid file shows filename, readable size, ready state and does not upload', () => {
    const { container } = renderApp();
    const input = container.querySelector('input[type=file]') as HTMLInputElement;
    const file = makeEml('PHISH-006-benign-project-meeting.eml', 856);
    selectFile(container, file);
    expect(screen.getByText('PHISH-006-benign-project-meeting.eml')).toBeTruthy();
    expect(screen.getByText('856 B · Ready to investigate')).toBeTruthy();
    expect(screen.getByText('Evidence acquired')).toBeTruthy();
    expect(startButton().disabled).toBe(false);
    expect(MockXHR.instances.length).toBe(0);
    expect(input.value).toBe('');
  });

  it('selecting the same file again works', () => {
    const { container } = renderApp();
    const file = makeEml('same.eml', 856);
    selectFile(container, file);
    selectFile(container, file);
    expect(screen.getByText('same.eml')).toBeTruthy();
    expect(startButton().disabled).toBe(false);
    expect(MockXHR.instances.length).toBe(0);
  });

  it('clear selection removes the file without clearing investigation state', () => {
    const { container } = renderApp();
    selectFile(container, makeEml());
    fireEvent.click(screen.getByRole('button', { name: 'Remove selected file' }));
    expect(screen.queryByText('sample.eml')).toBeNull();
    expect(startButton().disabled).toBe(true);
  });

  it('empty file selection is handled safely without upload', () => {
    const { container } = renderApp();
    const input = container.querySelector('input[type=file]') as HTMLInputElement;
    fireEvent.change(input, { target: { files: [] } });
    expect(screen.getByText('No file selected. Choose a valid .eml file.')).toBeTruthy();
    expect(startButton().disabled).toBe(true);
    expect(MockXHR.instances.length).toBe(0);
  });

  it('invalid extension displays visible error without silent rejection or upload', () => {
    const { container } = renderApp();
    selectFile(container, makeEml('payload.txt'));
    expect(screen.getByText(/Unsupported file format/)).toBeTruthy();
    expect(screen.queryByText('payload.txt')).toBeNull();
    expect(startButton().disabled).toBe(true);
    expect(MockXHR.instances.length).toBe(0);
  });

  it('oversized file follows actual backend limit and shows error', () => {
    const { container } = renderApp();
    selectFile(container, makeEml('huge.eml', MAX_UPLOAD_BYTES + 1));
    expect(screen.getByText(/exceeds the 10 MiB limit/)).toBeTruthy();
    expect(startButton().disabled).toBe(true);
    expect(MockXHR.instances.length).toBe(0);
  });

  it('drag over, enter, leave, and drop share validation and selected state without uploading', () => {
    const { container } = renderApp();
    const frame = container.querySelector('.upload-frame') as HTMLElement;
    const child = container.querySelector('.upload-title') as HTMLElement;
    const file = makeEml('dropped.eml', 856);

    fireEvent.dragEnter(frame, { dataTransfer: { files: [file] } });
    fireEvent.dragOver(frame, { dataTransfer: { files: [file] } });
    expect(frame.className).toContain('is-active');
    fireEvent.dragLeave(frame);
    expect(frame.className).not.toContain('is-active');

    fireEvent.dragEnter(frame, { dataTransfer: { files: [file] } });
    fireEvent.drop(child, { dataTransfer: { files: [file] } });
    expect(screen.getByText('dropped.eml')).toBeTruthy();
    expect(screen.getByText('856 B · Ready to investigate')).toBeTruthy();
    expect(startButton().disabled).toBe(false);
    expect(MockXHR.instances.length).toBe(0);
    expect(frame.className).not.toContain('is-active');
  });

  it('nested elements do not break drop handling', () => {
    const { container } = renderApp();
    const child = container.querySelector('.upload-help') as HTMLElement;
    const file = makeEml('nested.eml', 856);
    fireEvent.dragOver(child, { dataTransfer: { files: [file] } });
    fireEvent.drop(child, { dataTransfer: { files: [file] } });
    expect(screen.getByText('nested.eml')).toBeTruthy();
    expect(MockXHR.instances.length).toBe(0);
  });

  it('dropping invalid file displays error and does not upload', () => {
    const { container } = renderApp();
    const frame = container.querySelector('.upload-frame') as HTMLElement;
    fireEvent.dragOver(frame);
    fireEvent.drop(frame, { dataTransfer: { files: [makeEml('dropped.txt')] } });
    expect(screen.getByText(/Unsupported file format/)).toBeTruthy();
    expect(screen.queryByText('dropped.txt')).toBeNull();
    expect(startButton().disabled).toBe(true);
    expect(MockXHR.instances.length).toBe(0);
  });

  it('start investigation is explicit and issues exactly one upload', () => {
    const { container } = renderApp();
    const file = makeEml();
    selectFile(container, file);
    expect(MockXHR.instances.length).toBe(0);
    fireEvent.click(startButton());
    expect(MockXHR.instances.length).toBe(1);
    expect(MockXHR.instances[0].open).toHaveBeenCalledTimes(1);
    expect(MockXHR.instances[0].send).toHaveBeenCalledTimes(1);
    expect(MockXHR.instances[0].send).toHaveBeenCalledWith(file);
    expect(MockXHR.instances[0].setRequestHeader).toHaveBeenCalledWith('Content-Type', 'message/rfc822');
  });

  it('native picker change reads event.currentTarget.files and passes the actual File', () => {
    const { container } = renderApp();
    const input = container.querySelector('input[type=file]') as HTMLInputElement;
    const file = makeEml('native-picker.eml', 856);
    Object.defineProperty(input, 'files', { value: [file], configurable: true });

    fireEvent.change(input);

    // Actual File captured before reset; shared validation updates state; no upload.
    expect(screen.getByText('native-picker.eml')).toBeTruthy();
    expect(screen.getByText('856 B · Ready to investigate')).toBeTruthy();
    expect(screen.getByText('Evidence acquired')).toBeTruthy();
    expect(startButton().disabled).toBe(false);
    expect(MockXHR.instances.length).toBe(0);
    expect(input.value).toBe('');
  });

  it('native picker reselects the same file after value reset', () => {
    const { container } = renderApp();
    const input = container.querySelector('input[type=file]') as HTMLInputElement;
    const file = makeEml('same-native.eml', 856);
    Object.defineProperty(input, 'files', { value: [file], configurable: true });

    fireEvent.change(input);
    expect(screen.getByText('same-native.eml')).toBeTruthy();
    expect(input.value).toBe('');

    fireEvent.change(input);
    expect(screen.getByText('same-native.eml')).toBeTruthy();
    expect(startButton().disabled).toBe(false);
    expect(MockXHR.instances.length).toBe(0);
  });

  it('native picker invalid file shows visible validation error', () => {
    const { container } = renderApp();
    const input = container.querySelector('input[type=file]') as HTMLInputElement;
    const bad = makeEml('evil.exe', 100);
    Object.defineProperty(input, 'files', { value: [bad], configurable: true });

    fireEvent.change(input);

    expect(screen.getByText(/Unsupported file format/)).toBeTruthy();
    expect(screen.queryByText('evil.exe')).toBeNull();
    expect(startButton().disabled).toBe(true);
    expect(MockXHR.instances.length).toBe(0);
    expect(input.value).toBe('');
  });


  it('opens the full report page and returns to the workspace', async () => {
    const body = {
      email_id: UUID,
      score: 0,
      risk_band: 'low',
      signals: [],
      missing_evidence: [],
      intelligence: { domains: {}, hashes: {}, missing: [] },
      narrative: null,
      narrative_status: 'unavailable',
      narrative_reason: 'investigation pending',
      engine_version: '1.0.0',
      created_at: '2026-11-16T10:25:00Z',
    };
    vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      let json: unknown;
      if (url.includes('/api/v1/mailbox/status')) json = {
        enabled: true, connected: true, host: 'imap.example.com', port: 993,
        user: 'analyst@example.com', folder: 'INBOX', authserv_ids: 'mx.google.com',
        poll_seconds: 60,
      };
      else if (url.includes('/api/v1/emails?')) json = storedList(UUID);
      else if (url.endsWith('/report')) json = body;
      else if (url.endsWith('/attachments')) json = { items: [] };
      else json = { subject: 'Project meeting', from_address: 'analyst@example.test', links: [] };
      return { ok: true, status: 200, json: async () => json } as Response;
    }));
    window.location.hash = '#/mailbox';
    renderApp();
    await openStoredReport();

    const view = await screen.findByRole('button', { name: 'View Full Report' });
    fireEvent.click(view);

    expect(screen.getByRole('heading', { name: 'Full Investigation Report' })).toBeTruthy();
    expect(screen.getByLabelText('Risk score 0 out of 100')).toBeTruthy();
    // The full-report overlay hides the whole workspace shell, so the sidebar's
    // primary navigation goes with it.
    expect(screen.queryByRole('button', { name: /Overview/ })).toBeNull();

    fireEvent.click(screen.getByRole('button', { name: /Back to workspace/ }));
    expect(screen.getByRole('button', { name: /Overview/ })).toBeTruthy();
  });

  it('keeps asking for mail after a folder switch instead of showing an empty list', async () => {
    // The poller collects in the background, so the first fetch after a switch
    // can be empty. The inbox keeps asking for a while, so the operator never
    // has to reload the browser to see the mail arrive.
    const listCalls: string[] = [];
    let folder = 'INBOX';
    vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      let json: unknown;
      if (url.includes('/api/v1/mailbox/status')) json = {
        enabled: true, connected: true, host: 'imap.example.com', port: 993,
        user: 'analyst@example.com', folder, authserv_ids: 'mx.google.com',
        poll_seconds: 60,
      };
      else if (url.includes('/api/v1/mailbox/folders')) {
        json = { folders: ['INBOX', 'Archive'], current: folder, error: null };
      } else if (url.endsWith('/api/v1/mailbox/folder')) {
        folder = (JSON.parse(String(init?.body ?? '{}')) as { folder: string }).folder;
        json = {
          enabled: true, connected: true, host: 'imap.example.com', port: 993,
          user: 'analyst@example.com', folder, authserv_ids: 'mx.google.com',
          poll_seconds: 60,
        };
      } else if (url.includes('/api/v1/emails?')) {
        listCalls.push(url);
        json = storedList(UUID);
      } else json = { items: [] };
      return { ok: true, status: 200, json: async () => json } as Response;
    }));
    window.location.hash = '#/mailbox';
    renderApp();

    const picker = await screen.findByLabelText(/Folder to list/i);
    listCalls.length = 0;

    fireEvent.change(picker, { target: { value: 'Archive' } });

    await waitFor(() =>
      expect(listCalls.some((url) => url.includes('folder=Archive'))).toBe(true),
    );
    // It keeps asking, so the list settles as the mail arrives.
    await waitFor(
      () => {
        expect(listCalls.filter((url) => url.includes('folder=Archive')).length).toBeGreaterThan(1);
      },
      { timeout: 4000 },
    );
  });

  it('keeps the chosen folder when a folder list refresh reports the old one', async () => {
    vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      let json: unknown;
      if (url.includes('/api/v1/mailbox/status')) json = {
        enabled: true, connected: true, host: 'imap.example.com', port: 993,
        user: 'analyst@example.com', folder: 'Archive', authserv_ids: 'mx.google.com',
        poll_seconds: 60,
      };
      else if (url.includes('/api/v1/mailbox/folders')) {
        // A stale poll answer: it still names INBOX as the current folder.
        json = { folders: ['INBOX', 'Archive'], current: 'INBOX', error: null };
      } else if (url.endsWith('/api/v1/mailbox/folder')) {
        json = {
          enabled: true, connected: true, host: 'imap.example.com', port: 993,
          user: 'analyst@example.com', folder: (JSON.parse(String(init?.body ?? '{}')) as { folder: string }).folder,
          authserv_ids: 'mx.google.com', poll_seconds: 60,
        };
      } else if (url.includes('/api/v1/emails?')) json = storedList(UUID);
      else json = { items: [] };
      return { ok: true, status: 200, json: async () => json } as Response;
    }));
    window.location.hash = '#/mailbox';
    renderApp();

    const picker = await screen.findByLabelText(/Folder to list/i);
    fireEvent.change(picker, { target: { value: 'Archive' } });
    await waitFor(() => expect((picker as HTMLSelectElement).value).toBe('Archive'));
    // A later refresh of the folder list must not snap the picker back.
    await new Promise((resolve) => setTimeout(resolve, 100));
    expect((picker as HTMLSelectElement).value).toBe('Archive');
  });

  it('keeps the inbox card on the page and names why collection failed', async () => {
    // A stored mailbox whose collection is failing used to be unmounted
    // entirely, so the operator saw no panel and no reason.
    vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      let json: unknown;
      if (url.includes('/api/v1/mailbox/status')) json = {
        enabled: true, connected: false,
        host: 'imap.example.com', port: 993, user: 'analyst@example.com',
        folder: 'INBOX', authserv_ids: '', poll_seconds: 60,
        failure_reason: 'credentials_malformed',
        failure_detail: 'The stored mailbox credential is damaged or incomplete. Reconnect the mailbox to replace it.',
      };
      else if (url.includes('/api/v1/emails?')) json = { items: [], total: 0, limit: 10, offset: 0 };
      else json = {};
      return { ok: true, status: 200, json: async () => json } as Response;
    }));
    window.location.hash = '#/mailbox';
    renderApp();

    expect(await screen.findByRole('heading', { name: 'Mailbox inbox' })).toBeTruthy();
    expect(screen.getByText(/Mail collection is not working/i)).toBeTruthy();
    // Both surfaces name the cause: the connection card and the inbox panel.
    expect(screen.getAllByText(/damaged or incomplete/i).length).toBeGreaterThanOrEqual(1);
    // Internal reason codes stay in the logs, not on the page.
    expect(screen.queryByText(/credentials_malformed/)).toBeNull();
    // The recovery path is always reachable from the same page.
    expect(screen.getByRole('button', { name: /Connect mailbox/i })).toBeTruthy();
  });

  it('reloads the inbox list after an investigation finishes so the row shows its score', async () => {
    let listCalls = 0;
    let investigated = false;
    vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      let json: unknown;
      if (url.includes('/api/v1/mailbox/status')) json = {
        enabled: true, connected: true, host: 'imap.example.com', port: 993,
        user: 'analyst@example.com', folder: 'INBOX', authserv_ids: 'mx.google.com',
        poll_seconds: 60,
      };
      else if (url.includes('/api/v1/emails?')) {
        listCalls += 1;
        const item = storedList(UUID).items[0];
        json = investigated
          ? storedList(UUID)
          : { ...storedList(UUID), items: [{ ...item, score: null, risk_band: null }] };
      } else if (url.endsWith('/analyze')) {
        investigated = true;
        json = { id: UUID };
      }
      else if (url.endsWith('/report')) json = {
        email_id: UUID, score: 10, risk_band: 'low', signals: [],
        missing_evidence: [], intelligence: { domains: {}, hashes: {}, missing: [] },
        narrative: null, narrative_status: 'disabled', narrative_reason: null,
        engine_version: '1.0.0', created_at: '2026-11-16T10:25:00Z',
      };
      else json = { items: [] };
      return { ok: true, status: 200, json: async () => json } as Response;
    }));
    window.location.hash = '#/mailbox';
    renderApp();

    const button = await screen.findByRole('button', { name: /Investigate Stored message/ });
    expect(screen.getByText('Not investigated', { selector: '.mailbox-inbox__pending' })).toBeTruthy();
    const before = listCalls;

    fireEvent.click(button);

    await waitFor(() => expect(listCalls).toBeGreaterThan(before));
    await waitFor(() => {
      const score = document.querySelector('.mailbox-inbox__score');
      expect(score?.textContent).toBe('10/100');
    });
  });

  it('does not carry an in-flight upload into the connect email page', async () => {
    // Upload progress used to feed the shared report card and the inbox gate,
    // so leaving the upload page mid-investigation showed the upload on the
    // mailbox page and disabled its inbox rows.
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input);
        let json: unknown;
        if (url.includes('/api/v1/mailbox/status')) json = {
          enabled: true, connected: true, host: 'imap.example.com', port: 993,
          user: 'analyst@example.com', folder: 'INBOX', authserv_ids: 'mx.google.com',
          poll_seconds: 60,
        };
        else if (url.includes('/api/v1/mailbox/folders')) json = {
          folders: ['INBOX'], current: 'INBOX', error: null,
        };
        else if (url.includes('/api/v1/emails?')) json = storedList(UUID);
        else if (url.includes('/api/v1/investigation-progress/')) json = { stage: null };
        else json = { items: [], links: [] };
        return { ok: true, status: 200, json: async () => json } as Response;
      }),
    );
    const { container } = renderApp();
    selectFile(container, makeEml());
    fireEvent.click(startButton());
    expect(screen.getByText('Uploading the message…')).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: /Connect email/i }));

    // The mailbox page owns its report area: no upload skeleton or stage text.
    await waitFor(() => expect(screen.getByText('No investigation yet')).toBeTruthy());
    expect(screen.getByText('Opened from the mailbox inbox')).toBeTruthy();
    expect(screen.queryByText('Uploading the message…')).toBeNull();
    expect(screen.queryByText('Investigating')).toBeNull();

    // The mailbox rows stay usable while the upload runs in the background.
    const row = await screen.findByRole('button', { name: /Open report for Stored message/ });
    expect((row as HTMLButtonElement).disabled).toBe(false);
  });

  it('does not present an unconfigured mailbox as a failure', async () => {
    vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      let json: unknown;
      if (url.includes('/api/v1/mailbox/status')) json = {
        enabled: false, connected: false, host: null, port: null, user: null,
        folder: null, authserv_ids: null, poll_seconds: 60,
        failure_reason: 'not_configured',
        failure_detail: 'No mailbox is configured. Connect one to start collecting mail for investigation.',
      };
      else if (url.includes('/api/v1/emails?')) json = { items: [], total: 0, limit: 10, offset: 0 };
      else json = {};
      return { ok: true, status: 200, json: async () => json } as Response;
    }));
    window.location.hash = '#/mailbox';
    renderApp();

    expect(await screen.findByRole('heading', { name: 'Mailbox inbox' })).toBeTruthy();
    // Not an error, just an empty state with the next step.
    expect(screen.getByText(/No mailbox connected/i)).toBeTruthy();
    expect(screen.queryByText(/Mail collection is not working/i)).toBeNull();
  });

});
