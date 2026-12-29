import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import ErrorMessage from './ErrorMessage';

afterEach(() => cleanup());

describe('ErrorMessage', () => {
  it('shows a plain title and message as an alert', () => {
    render(<ErrorMessage title="Connection failed" message="Check the details and try again." />);

    const alert = screen.getByRole('alert');
    expect(alert.textContent).toContain('Connection failed');
    expect(alert.textContent).toContain('Check the details and try again.');
  });

  it('shows a retry button when a handler is given', () => {
    const onRetry = vi.fn();
    render(<ErrorMessage title="List unavailable" message="Try again." onRetry={onRetry} />);

    fireEvent.click(screen.getByRole('button', { name: 'Try again' }));
    expect(onRetry).toHaveBeenCalled();
  });

  it('keeps extra content inside the alert', () => {
    render(
      <ErrorMessage title="Report unavailable" message="Try again.">
        <p>Evidence 1234</p>
      </ErrorMessage>,
    );

    expect(screen.getByRole('alert').textContent).toContain('Evidence 1234');
  });
});
