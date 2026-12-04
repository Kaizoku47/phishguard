import { AlertTriangle } from 'lucide-react';
import type { InvestigationBundle } from '../../api/types';
import {
  AttachmentTable,
  ExtractedLinksPanel,
  IntelligencePanel,
  MissingEvidencePanel,
  NarrativePanel,
  ReportHeader,
  RiskScoreCard,
  SignalList,
} from './ReportPanels';

export default function ReportView({ bundle }: { bundle: InvestigationBundle }) {
  const { report, attachments, metadata, warnings } = bundle;
  const links = Array.isArray(metadata.links) ? metadata.links : [];

  return (
    <section className="report-section enter" aria-labelledby="report-title">
      <div className="surface-head">
        <div>
          <h3 className="surface-title" id="report-title">Investigation report</h3>
          <p className="surface-sub">Authoritative deterministic result with supplementary context</p>
        </div>
      </div>

      {warnings.length > 0 && (
        <div className="feedback feedback--error" role="status" aria-live="polite">
          <AlertTriangle aria-hidden="true" size={16} />
          <div>
            <strong>Partial report data</strong>
            <p>{warnings.join(' ')}</p>
          </div>
        </div>
      )}

      <ReportHeader report={report} />
      <RiskScoreCard report={report} />

      <div className="report-grid">
        <div className="report-column">
          <SignalList signals={report.signals || []} />
          <MissingEvidencePanel items={report.missing_evidence || []} />
          <IntelligencePanel intelligence={report.intelligence} />
        </div>
        <div className="report-column">
          <AttachmentTable items={attachments.items || []} />
          <ExtractedLinksPanel links={links} />
          <NarrativePanel report={report} />
        </div>
      </div>
    </section>
  );
}
