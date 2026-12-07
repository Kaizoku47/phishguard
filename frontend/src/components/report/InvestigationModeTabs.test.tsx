import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import InvestigationModeTabs from './InvestigationModeTabs';

describe('InvestigationModeTabs', () => {
  afterEach(() => {
    cleanup();
  });

  it('renders both investigation modes as tabs', () => {
    render(<InvestigationModeTabs mode="upload" onChange={() => {}} />);

    const tabs = screen.getAllByRole('tab');
    expect(tabs.map((tab) => tab.textContent)).toEqual([
      expect.stringContaining('Upload .eml'),
      expect.stringContaining('Connect to email'),
    ]);
  });

  it('marks only the current mode as selected', () => {
    render(<InvestigationModeTabs mode="mailbox" onChange={() => {}} />);

    expect(screen.getByRole('tab', { name: /Upload \.eml/i }).getAttribute('aria-selected')).toBe(
      'false',
    );
    expect(
      screen.getByRole('tab', { name: /Connect to email/i }).getAttribute('aria-selected'),
    ).toBe('true');
  });

  it('reports the chosen mode to the parent', () => {
    const onChange = vi.fn();
    render(<InvestigationModeTabs mode="upload" onChange={onChange} />);

    fireEvent.click(screen.getByRole('tab', { name: /Connect to email/i }));

    expect(onChange).toHaveBeenCalledWith('mailbox');
  });

  it('points each tab at its panel', () => {
    render(<InvestigationModeTabs mode="upload" onChange={() => {}} />);

    expect(
      screen.getByRole('tab', { name: /Upload \.eml/i }).getAttribute('aria-controls'),
    ).toBe('mode-panel-upload');
    expect(
      screen.getByRole('tab', { name: /Connect to email/i }).getAttribute('aria-controls'),
    ).toBe('mode-panel-mailbox');
  });
});
