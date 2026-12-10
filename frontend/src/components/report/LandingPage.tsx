import { ArrowRight, Inbox, ShieldCheck, UploadCloud } from 'lucide-react';
import NeuralCore from '../NeuralCore';
import type { Route } from '../../utils/route';

interface LandingPageProps {
  onNavigate: (route: Route) => void;
}

/**
 * First page of the application: what PHISHGUARD does and the two ways in.
 *
 * This is the introduction that used to sit on top of the upload page. It lives
 * here alone now, so neither working page repeats it.
 */
export default function LandingPage({ onNavigate }: LandingPageProps) {
  return (
    <>
      <section className="hero-grid enter" aria-labelledby="welcome-title">
        <div className="hero-copy">
          <h2 className="hero-title" id="welcome-title">
            Begin with <em>one message.</em>
          </h2>
          <p className="hero-lede">
            PHISHGUARD analyses a suspicious email without executing it. The message is preserved
            as evidence, parsed safely, scored by a deterministic engine, and explained in plain
            language. Every response is bound to a private investigation UUID; no raw message body,
            attachment bytes or stored paths are returned.
          </p>
          <ul className="step-rail">
            <li className="step"><span className="step-num">01</span> Choose how to bring a message in</li>
            <li className="step"><span className="step-num">02</span> The engine analyses it</li>
            <li className="step"><span className="step-num">03</span> Read the report, export a PDF</li>
          </ul>
        </div>
        <div className="neural-stage">
          <NeuralCore />
          <span className="stage-caption">Brand illustration · not live AI activity</span>
        </div>
      </section>

      <section className="landing-modes enter" aria-labelledby="landing-modes-title">
        <h3 className="surface-title" id="landing-modes-title">Two ways to investigate</h3>
        <p className="surface-sub">
          Both end in the same report. Upload needs no setup; connecting a mailbox lets PHISHGUARD
          collect messages itself, including the receiving server&rsquo;s authentication results.
        </p>

        <div className="landing-mode-grid">
          <button
            type="button"
            className="landing-mode"
            onClick={() => onNavigate('upload')}
          >
            <span className="landing-mode__icon">
              <UploadCloud aria-hidden="true" size={20} />
            </span>
            <span className="landing-mode__body">
              <strong>Upload an .eml file</strong>
              <small>
                You provide the raw message. Nothing is configured, and an uploaded message never
                has its authentication headers trusted.
              </small>
            </span>
            <span className="landing-mode__cta">
              Open <ArrowRight aria-hidden="true" size={14} />
            </span>
          </button>

          <button
            type="button"
            className="landing-mode"
            onClick={() => onNavigate('mailbox')}
          >
            <span className="landing-mode__icon">
              <Inbox aria-hidden="true" size={20} />
            </span>
            <span className="landing-mode__body">
              <strong>Connect an email account</strong>
              <small>
                PHISHGUARD polls a mailbox over IMAPS with an app password. Only mail pulled this
                way can carry verified SPF, DKIM and DMARC results.
              </small>
            </span>
            <span className="landing-mode__cta">
              Open <ArrowRight aria-hidden="true" size={14} />
            </span>
          </button>
        </div>

        <p className="landing-note">
          <ShieldCheck aria-hidden="true" size={14} />
          Nothing is executed, no link is visited, and the verdict stays with the deterministic
          engine.
        </p>
      </section>
    </>
  );
}
