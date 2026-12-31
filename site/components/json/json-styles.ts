// Adapted from @typebook/json (Apache-2.0)
import { css } from "lit";

export const jsonStyles = css`
  :host {
    display: block;
    min-width: 0;
  }
  .json-content {
    font: var(--evidence-type-data);
    overflow-wrap: anywhere;
  }
  .json-collection > summary {
    display: block;
    list-style: none;
    cursor: pointer;
    color: var(--evidence-muted);
  }
  .json-collection > summary::-webkit-details-marker {
    display: none;
  }
  .json-collection > summary::before {
    content: "";
    width: 6px;
    height: 6px;
    border-right: 1.5px solid currentColor;
    border-bottom: 1.5px solid currentColor;
    transform: rotate(-45deg);
  }
  .json-collection[open] > summary::before {
    transform: rotate(45deg);
  }
  button {
    cursor: pointer;
  }
  button:focus-visible,
  summary:focus-visible {
    outline: 2px solid var(--evidence-accent);
    outline-offset: 2px;
  }
  .json-property:focus {
    outline: 2px solid var(--evidence-accent);
    outline-offset: 2px;
  }
  .json-copy {
    border: 1px solid var(--evidence-border);
    background: var(--evidence-bg);
    border-radius: var(--evidence-radius);
  }
  /* Lossless structured inspection, including measured inline and block string layouts. */
  .json-view {
    font: var(--evidence-type-data);
    border: 1px solid var(--evidence-border);
    border-radius: var(--evidence-radius);
    background: var(--evidence-bg);
    overflow-wrap: anywhere;
  }
  .json-toolbar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 6px 10px;
    border-bottom: 1px solid var(--evidence-border);
    background: var(--evidence-surface);
    font: var(--evidence-type-caption);
    color: var(--evidence-muted);
  }
  .json-content {
    display: block;
    padding: 10px 12px;
    min-width: 0;
  }
  .json-property,
  .json-collection > summary {
    padding: 2px 0;
  }
  .json-collection {
    position: relative;
    overflow: clip;
  }
  .json-collection > summary {
    position: relative;
    padding-inline-start: 20px;
  }
  .json-collection > summary::before {
    position: absolute;
    inset-inline-start: 0;
    top: 9px;
  }
  :is(.json-properties, .json-children):has(> .json-collection:not(.json-inline)) > .json-property {
    margin-inline-start: 20px;
  }
  .json-inline-value {
    position: absolute;
    inset-inline-start: 0;
    width: max-content;
    visibility: hidden;
    pointer-events: none;
    padding-inline-start: 20px;
  }
  .json-inline-value,
  .json-inline-value .json-string {
    white-space: pre;
  }
  .json-inline[open] > .json-inline-value {
    display: block;
    padding-block: 2px;
    padding-inline-start: 0;
    position: static;
    visibility: visible;
    pointer-events: auto;
  }
  :is(.json-properties, .json-children):has(> .json-collection:not(.json-inline))
    > .json-inline[open]
    > .json-inline-value {
    padding-inline-start: 20px;
  }
  .json-inline[open] > summary,
  .json-inline[open] > .json-children {
    display: none;
  }
  .json-summary-preview {
    position: absolute;
    width: max-content;
    white-space: pre;
    visibility: hidden;
    pointer-events: none;
  }
  .json-summary-preview.json-preview-selected {
    position: static;
    visibility: visible;
  }
  .json-collection[open] > summary .json-summary-count,
  .json-collection[open] > summary .json-summary-preview,
  .json-has-preview .json-summary-count {
    display: none;
  }
  .json-children {
    margin-left: 5px;
    border-left: 1px solid var(--evidence-border);
    padding-left: 14px;
  }
  .json-key {
    color: var(--evidence-muted);
  }
  .json-string {
    color: var(--evidence-positive);
    white-space: pre-wrap;
  }
  .json-string-property {
    position: relative;
    display: grid;
    grid-template-columns: fit-content(45%) minmax(0, 1fr);
    column-gap: 8px;
    overflow: clip;
  }
  .json-string-property > .json-key {
    justify-self: start;
  }
  .json-string-literal {
    width: max-content;
    white-space: pre;
  }
  .json-string-actions,
  .json-string-text,
  .json-token {
    display: none;
  }
  .json-string-block > .json-string-literal,
  .json-string-token > .json-string-literal {
    position: absolute;
    visibility: hidden;
    pointer-events: none;
  }
  .json-string-block {
    grid-template-columns: minmax(0, 1fr);
    max-inline-size: 88ch;
    padding-block: 6px;
    row-gap: 4px;
  }
  .json-string-block > .json-string-actions {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
    grid-column: 1 / -1;
    grid-row: 3;
    align-items: center;
  }
  .json-string-block > .json-string-text {
    display: block;
    grid-column: 1 / -1;
    margin: 0;
    padding: 0;
    border: 0;
    border-radius: 0;
    background: none;
    overflow: visible;
    font: inherit;
    white-space: pre-wrap;
    overflow-wrap: anywhere;
    tab-size: 4;
    color: var(--evidence-fg);
  }
  .json-string-block:not(.json-string-index):has(> .json-key:not(:empty))::before {
    content: "";
    grid-column: 1;
    grid-row: 2 / 4;
    margin-inline-start: 5px;
    border-inline-start: 1px solid var(--evidence-border);
    pointer-events: none;
  }
  .json-string-block:not(.json-string-index):has(> .json-key:not(:empty)) > .json-string-text {
    grid-row: 2;
    padding-inline-start: 16px;
  }
  .json-string-block:not(.json-string-index):has(> .json-key:not(:empty)) > .json-string-actions {
    padding-inline-start: 12px;
  }
  .json-string-block.json-string-index {
    grid-template-columns: 3ch minmax(0, 1fr);
  }
  .json-string-block.json-string-index > .json-string-text {
    grid-column: 2;
    grid-row: 1;
  }
  .json-string-block.json-string-index > .json-string-actions {
    grid-column: 2;
    grid-row: 2;
  }
  .json-string-actions button,
  .json-token-reveal {
    border: 0;
    background: none;
    border-radius: 2px;
    color: var(--evidence-muted);
    font: var(--evidence-type-caption);
    padding: 0;
  }
  .json-string-actions button {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    min-width: 24px;
    min-height: 24px;
    padding-inline: 4px;
  }
  .json-string-actions button:hover {
    color: var(--evidence-fg);
    background: var(--evidence-surface);
  }
  .json-string-actions .sr-only {
    position: absolute;
    width: 1px;
    height: 1px;
    padding: 0;
    overflow: hidden;
    clip-path: inset(50%);
    white-space: nowrap;
  }
  .json-string-actions svg {
    width: 14px;
    height: 14px;
  }
  .json-string-token > .json-token {
    display: flex;
    min-width: 0;
    color: var(--evidence-positive);
    white-space: pre;
  }
  .json-token-prefix {
    overflow: hidden;
    text-overflow: ellipsis;
    min-width: 0;
  }
  .json-token-suffix {
    flex: none;
    max-width: 45%;
    overflow: hidden;
  }
  .json-token-reveal {
    align-self: start;
    flex: none;
    margin-left: 6px;
    width: 20px;
  }
  .json-control-character {
    color: var(--evidence-muted);
    background: var(--evidence-surface);
    padding-inline: 3px;
    border-radius: 3px;
    margin-inline: 1px;
    font-size: 10px;
  }

  .json-number,
  .json-boolean,
  .json-null {
    color: var(--evidence-accent);
  }
  .json-copy {
    font: inherit;
    padding: 2px 7px;
    color: var(--evidence-muted);
    white-space: nowrap;
    flex: none;
  }

  .json-string-structure {
    display: none;
  }
  .json-string-type {
    margin-inline-start: 10px;
    color: var(--evidence-muted);
    font: var(--evidence-type-caption);
  }
  .json-string-block[data-string-mode="json"] > .json-string-text {
    display: none;
  }
  .json-string-block[data-string-mode="json"] > .json-string-structure {
    display: block;
    grid-column: 1 / -1;
    grid-row: 2;
    padding-inline-start: 16px;
    min-width: 0;
  }
  .json-string-structure > .json-content {
    padding: 0;
  }
  .json-string-block.json-string-index[data-string-mode="json"] > .json-string-structure {
    grid-column: 2;
    grid-row: 2;
    padding-inline-start: 0;
  }
  .json-string-block.json-string-index[data-string-mode="json"] > .json-string-actions {
    grid-row: 3;
  }
  .json-string-block.json-string-index:has(.json-string-type) {
    grid-template-columns: minmax(0, 1fr);
  }
  .json-string-block.json-string-index:has(.json-string-type) > .json-string-structure,
  .json-string-block.json-string-index:has(.json-string-type) > .json-string-text {
    grid-column: 1;
    grid-row: 2;
    padding-inline-start: 16px;
  }
  .json-string-block.json-string-index:has(.json-string-type) > .json-string-actions {
    grid-column: 1;
    grid-row: 3;
  }
`;
