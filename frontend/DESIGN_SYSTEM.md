# PHISHGUARD frontend design system — NEURAL SENTINEL (Pass 1.1)

Skill used: `ui-ux-pro-max` from `.opencode/skills/ui-ux-pro-max`. Already installed; nothing reinstalled. The Pass 1 document was inspected before this update; its security boundaries and anti-patterns are carried forward.

## Workflow executed

Design-system generation:

```text
search.py "AI cyber intelligence command center futuristic dark SOC" --design-system \
  -p "PHISHGUARD NEURAL SENTINEL" -f markdown --variance 6 --motion 5 --density 8
```

Focused searches:

```text
--domain product  "cybersecurity platform"
--domain style    "futuristic dark interface"
--domain chart    "AI threat intelligence dashboard"
--domain typography "geometric sans technical mono"
--domain ux       "loading error success feedback"
--domain icons    "icon button accessible label"
--stack  react    "accessible component state"
```

The matcher returned **AI-Native UI** (violet-led, light-capable) and the product search suggested Cyberpunk UI. Both were adapted: the brief requires dark-only, cyan-primary, restrained violet, and explicitly forbids neon/gaming/HUD clutter. The `dark-mode-oled` guidance was retained for contrast and performance. Chart guidance was reviewed but no chart was added — there is no real telemetry to plot in Pass 1.1.

## Decisions

| Dimension | Decision | Implementation |
|---|---|---|
| Identity | NEURAL SENTINEL — AI cyber intelligence command center, not a sci-fi prop. | `index.html`, sidebar, command header |
| Surfaces | Void `#070B14`, deep `#050811`, surface `#101B2B`, elevated `#15243A`, inset `#0A1322`. Layered gradients, fine borders, no flat white cards. | `src/styles/tokens.css` |
| Brand spectrum | Primary cyan `#42E8E0`, bright cyan `#7FF7F0`, secondary violet `#8877FF`. Cyan leads; violet supports. | `--cyan`, `--violet`, gradients |
| Semantic states | Danger `#FF526B`, warning `#FFBE55`, success `#4DE0A0`, each with soft backgrounds. | `--danger`, `--warning`, `--success` |
| Typography | Space Grotesk for display/headings, IBM Plex Sans for body/UI, IBM Plex Mono for identifiers and labels. System fallbacks keep the app usable offline. | `--font-display`, `--font-body`, `--font-mono` |
| Depth | Fine borders, `--shadow-sm`/`--shadow-md`, restrained cyan/violet glow only on active or primary elements. | tokens + surfaces |
| Atmosphere | Fixed grid mask plus two slow radial glows; GPU-friendly transforms and background-position. | `.ambient-grid`, `.ambient-glow` |
| Signature visual | Decorative SVG neural core: two orbital rings, connected nodes, soft pulse. Explicitly labelled "not live AI activity". | `src/components/NeuralCore.tsx` |
| Motion | 120/200/320/520ms tokens; orbital, grid, glow, pulse, panel entrance, drop-zone and scan-sweep keyframes. `prefers-reduced-motion` disables all continuous motion. | `global.css` |
| Icons | Lucide React SVGs only, consistent outline family; decorative icons `aria-hidden`. No emoji. | `src/App.tsx` |
| Accessibility | Semantic landmarks, visible focus ring, labelled token input, ARIA live/alert feedback, real progressbar, keyboard file alternative, disabled states. | `global.css`, `App.tsx` |

## Component map

- `Sidebar` — new identity mark, command nav, active cyan rail, later-pass items.
- `Topbar` — honest credential/API/busy chips; no fabricated live status.
- `CommandHeader` — product positioning and static engine/scope metadata.
- `HeroGrid` — welcome copy, three-step intake rail, decorative NeuralCore.
- `EvidenceWorkspace` — signature upload frame with corner brackets, drag illumination, real progress, server-wait scan sweep, success/error feedback.
- `InvestigationReference` — UUID display/copy and manual-retrieval empty state.

## Pass 2 additions

- `api/client.ts` — typed, centralised GET requests with no credentials, status-to-error mapping and `AbortSignal` support.
- `hooks/useInvestigationReport.ts` — on-demand report state, cancellation and stale-request isolation; no history or storage.
- `components/report/InvestigationLookup.tsx` — UUID validation, load/cancel/retry entry point.
- `components/report/ReportView.tsx` and `ReportPanels.tsx` — report header, score/risk card, signals, missing evidence, intelligence, attachment metadata, extracted links and narrative panels.
- `components/report/ReportStates.tsx` — loading, error and empty states.

New report styles reuse existing tokens: risk badges use semantic state colours, unevaluated signals use dashed borders, narrative panel uses restrained violet, tables scroll horizontally on narrow screens. No new palette, typography, icon family or animation library.

## Preserved security boundaries

- No token, login or session state exists; no browser storage, logs or URLs.
- Upload still sends the raw `.eml` to `/api/v1/emails` with `Content-Type: message/rfc822` only.
- Real `XMLHttpRequest.upload.onprogress` drives progress; no fabricated values.
- No raw body rendering, no attachment execution, no URL fetching, no fake telemetry, no persistent history.
- No dependency, backend, schema or API change.
