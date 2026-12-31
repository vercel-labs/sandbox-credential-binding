// Adapted from @typebook/json (Apache-2.0)
import { css } from "lit";

/** Host inputs describe a theme; each component owns its internal geometry. */
export const evidenceStyles = css`
  :host {
    display: block;
    min-width: 0;
    color-scheme: var(--typebook-evidence-scheme, light dark);
    --evidence-fg: var(--typebook-evidence-fg, light-dark(#25282d, #ededed));
    --evidence-muted: var(--typebook-evidence-muted, light-dark(#6b6b6b, #a3a3a3));
    --evidence-bg: var(--typebook-evidence-bg, light-dark(#fff, #121212));
    --evidence-surface: var(--typebook-evidence-surface, light-dark(#fafafa, #0a0a0a));
    --evidence-border: var(--typebook-evidence-border, light-dark(#e3e3e3, #303030));
    --evidence-accent: var(--typebook-evidence-accent, light-dark(#006bd6, #529fff));
    --evidence-positive: var(--typebook-evidence-positive, light-dark(#29833d, #60dd7f));
    --evidence-negative: var(--typebook-evidence-negative, light-dark(#cb2930, #f6777b));
    --evidence-radius: var(--typebook-evidence-radius, 6px);
    --evidence-font: var(--typebook-evidence-font, Geist, system-ui, sans-serif);
    --evidence-mono: var(
      --typebook-evidence-mono,
      ui-monospace,
      SFMono-Regular,
      Consolas,
      monospace
    );
    --evidence-type-body: 13px/1.55 var(--evidence-font);
    --evidence-type-interface: 12px/1.6 var(--evidence-font);
    --evidence-type-caption: 11px/1.5 var(--evidence-font);
    --evidence-type-data: 11.5px/1.65 var(--evidence-mono);
    color: var(--evidence-fg);
    font: var(--evidence-type-body);
    text-align: start;
    text-transform: none;
    letter-spacing: normal;
    white-space: normal;
  }

  :host([hidden]) {
    display: none;
  }

  *,
  *::before,
  *::after {
    box-sizing: border-box;
  }
  [hidden] {
    display: none !important;
  }
  button,
  summary {
    touch-action: manipulation;
  }
  button {
    color: var(--evidence-muted);
    background: transparent;
    border: 0;
    border-radius: 3px;
    padding: 3px 6px;
    font: var(--evidence-type-interface);
    white-space: normal;
    cursor: pointer;
  }
  button:hover {
    color: var(--evidence-fg);
    background: var(--evidence-surface);
  }
  :is(button, summary, a):focus-visible {
    outline: 2px solid var(--evidence-accent);
    outline-offset: 2px;
  }
  pre,
  code {
    font-family: var(--evidence-mono);
  }
  p,
  pre {
    margin: 0;
  }
  details {
    min-width: 0;
  }
  summary {
    cursor: pointer;
    color: var(--evidence-muted);
    padding-block: 6px;
    font: inherit;
    list-style: none;
  }
  summary::-webkit-details-marker {
    display: none;
  }
  details > summary::before {
    content: "";
    display: inline-block;
    width: 6px;
    height: 6px;
    border-right: 1.5px solid currentColor;
    border-bottom: 1.5px solid currentColor;
    margin-inline: 3px 11px;
    vertical-align: 2px;
    transform: rotate(-45deg);
  }
  details[open] > summary::before {
    transform: translateY(-2px) rotate(45deg);
  }
  .details-body {
    margin-inline-start: 6px;
    border-inline-start: 1px solid var(--evidence-border);
    padding: 4px 0 8px 18px;
    min-width: 0;
  }
`;
