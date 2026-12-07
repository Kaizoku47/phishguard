import { Inbox, UploadCloud } from 'lucide-react';

export type InvestigationMode = 'upload' | 'mailbox';

interface InvestigationModeTabsProps {
  mode: InvestigationMode;
  onChange: (mode: InvestigationMode) => void;
}

const TABS: { id: InvestigationMode; label: string; hint: string; Icon: typeof Inbox }[] = [
  {
    id: 'upload',
    label: 'Upload .eml',
    hint: 'Investigate a file you provide',
    Icon: UploadCloud,
  },
  {
    id: 'mailbox',
    label: 'Connect to email',
    hint: 'Pull messages from a mailbox',
    Icon: Inbox,
  },
];

/**
 * Two ways into the same investigation pipeline. Upload is first because it
 * needs no configuration and always works; the mailbox tab is the optional one.
 */
export default function InvestigationModeTabs({ mode, onChange }: InvestigationModeTabsProps) {
  return (
    <div className="mode-tabs" role="tablist" aria-label="Investigation mode">
      {TABS.map(({ id, label, hint, Icon }) => {
        const selected = mode === id;
        return (
          <button
            key={id}
            type="button"
            role="tab"
            id={`mode-tab-${id}`}
            aria-selected={selected}
            aria-controls={`mode-panel-${id}`}
            className={`mode-tab${selected ? ' is-active' : ''}`}
            onClick={() => onChange(id)}
          >
            <span className="mode-tab__icon">
              <Icon aria-hidden="true" size={16} />
            </span>
            <span className="mode-tab__text">
              <strong>{label}</strong>
              <small>{hint}</small>
            </span>
          </button>
        );
      })}
    </div>
  );
}
