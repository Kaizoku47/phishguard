import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { parseContentDispositionFilename, safePdfFilename, triggerPdfDownload } from './pdf-download';

const UUID = '5f5f3b1a-9f2c-4b7e-8c10-2a6d4e0b71c3';

describe('PDF filename safety', () => {
  it('uses a UUID-derived fallback', () => {
    expect(safePdfFilename(UUID)).toBe(`PHISHGUARD-Investigation-${UUID}.pdf`);
    expect(safePdfFilename('not a uuid/../x')).toBe('PHISHGUARD-Investigation-unknown.pdf');
  });

  it('parses a valid safe backend filename', () => {
    expect(parseContentDispositionFilename(`attachment; filename="PHISHGUARD-Investigation-${UUID}.pdf"`, UUID)).toBe(`PHISHGUARD-Investigation-${UUID}.pdf`);
  });

  it('falls back safely for invalid, path, control, traversal, or non-PDF names', () => {
    for (const header of [
      'attachment; filename="../../etc/passwd.pdf"',
      'attachment; filename="foo.exe"',
      'attachment; filename="subject line.pdf"',
      'attachment; filename="a\\r\\nX.pdf"',
      'attachment; filename="..\\foo.pdf"',
      'attachment; filename="C:\\\\temp\\\\x.pdf"',
      'attachment; filename="..pdf"',
    ]) {
      expect(parseContentDispositionFilename(header, UUID)).toBe(`PHISHGUARD-Investigation-${UUID}.pdf`);
    }
  });

  it('falls back when no Content-Disposition filename exists', () => {
    expect(parseContentDispositionFilename(null, UUID)).toBe(`PHISHGUARD-Investigation-${UUID}.pdf`);
  });
});

describe('triggerPdfDownload', () => {
  beforeEach(() => {
    vi.stubGlobal('URL', { ...URL, createObjectURL: vi.fn(() => 'blob:x'), revokeObjectURL: vi.fn() });
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});
  });
  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it('uses a temporary link, safe name, removes it, and revokes later', () => {
    vi.useFakeTimers();
    triggerPdfDownload(new Blob(['%PDF-1.4'], { type: 'application/pdf' }), `PHISHGUARD-Investigation-${UUID}.pdf`);
    expect(HTMLAnchorElement.prototype.click).toHaveBeenCalled();
    expect((URL.createObjectURL as unknown as ReturnType<typeof vi.fn>)).toHaveBeenCalled();
    vi.runAllTimers();
    expect((URL.revokeObjectURL as unknown as ReturnType<typeof vi.fn>)).toHaveBeenCalledWith('blob:x');
    vi.useRealTimers();
  });
});
