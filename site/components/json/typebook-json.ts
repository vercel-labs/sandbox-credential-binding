// Adapted from @typebook/json (Apache-2.0)
import {
  LitElement,
  html,
  nothing,
  svg,
  type PropertyDeclarations,
  type PropertyValues,
  type TemplateResult,
} from "lit";
import { classMap } from "lit/directives/class-map.js";
import { repeat } from "lit/directives/repeat.js";
import { jsonStyles } from "./json-styles";
import {
  collectionLabel,
  collectionPreviews,
  inlineParts,
  jsonCopyText,
  nonJsonValueLabel,
  primitiveKind,
  primitiveText,
  readableStringParts,
  stringCanGroup,
} from "./presentation";
import { structuredString } from "./structured-string";
import { evidenceStyles } from "./styles";

type CollectionChoice = { readonly open: boolean; readonly built: boolean };
type StringMode = "json" | "text" | "escaped";
type StringChoice = { readonly full: boolean; readonly mode: StringMode };
type StringLayout = "inline" | "block" | "token";
type CollectionLayout = {
  readonly inline: boolean;
  readonly preview: number;
};

function childPath(path: string, key: string): string {
  return `${path}/k:${encodeURIComponent(key)}`;
}

function actionIcon(kind: "copy" | "copied" | "collapse") {
  const paths = {
    copy: "M9 9h12v12H9zM5 15H3V3h12v2",
    copied: "m5 12 4 4L19 6",
    collapse: "m8 3 4 4 4-4M8 21l4-4 4 4M4 12h16",
  };
  return svg`<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d=${paths[kind]} /></svg>`;
}

/** A reader instance owns its expansion and representation choices, independently of its host. */
export class TypebookJsonElement extends LitElement {
  static override readonly styles = [evidenceStyles, jsonStyles];

  static override readonly properties: PropertyDeclarations = {
    value: { attribute: false },
    label: { attribute: false },
    identity: { attribute: false },
    _collections: { state: true },
    _strings: { state: true },
    _stringLayouts: { state: true },
    _collectionLayouts: { state: true },
    _copyFeedback: { state: true },
  };

  declare value: unknown;
  declare label: string | null;
  declare identity: string | null;

  declare private _collections: ReadonlyMap<string, CollectionChoice>;
  declare private _strings: ReadonlyMap<string, StringChoice>;
  declare private _stringLayouts: ReadonlyMap<string, StringLayout>;
  declare private _collectionLayouts: ReadonlyMap<string, CollectionLayout>;
  declare private _copyFeedback: ReadonlyMap<string, string>;

  #observer: ResizeObserver | undefined;
  #frame = 0;
  #width = -1;
  #notifyDisclosure = false;
  #copyRevision = 0;
  #copyRequests = new Map<string, number>();
  #copyTimers = new Map<string, ReturnType<typeof setTimeout>>();

  constructor() {
    super();
    this.value = undefined;
    this.label = "JSON";
    this.identity = null;
    this._collections = new Map();
    this._strings = new Map();
    this._stringLayouts = new Map();
    this._collectionLayouts = new Map();
    this._copyFeedback = new Map();
  }

  override connectedCallback(): void {
    super.connectedCallback();
    this.#observer ??= new ResizeObserver(([entry]) => {
      if (!entry || entry.contentRect.width === this.#width) return;
      this.#width = entry.contentRect.width;
      this.#scheduleFit();
    });
    this.#observer.observe(this);
    this.#scheduleFit();
    void document.fonts.ready.then(() => {
      if (this.isConnected) this.#scheduleFit();
    });
  }

  override disconnectedCallback(): void {
    super.disconnectedCallback();
    this.#observer?.disconnect();
    cancelAnimationFrame(this.#frame);
    this.#frame = 0;
    this.#clearCopyFeedback();
  }

  override willUpdate(changed: PropertyValues<this>): void {
    if (changed.has("identity")) {
      this._collections = new Map();
      this._strings = new Map();
      this._stringLayouts = new Map();
      this._collectionLayouts = new Map();
    }
    if (changed.has("identity") || changed.has("value")) {
      this.#clearCopyFeedback();
      this.#notifyDisclosure = true;
    }
  }

  override updated(): void {
    this.#scheduleFit();
    if (this.#notifyDisclosure) {
      this.#notifyDisclosure = false;
      this.dispatchEvent(new Event("evidence-toggle", { bubbles: true, composed: true }));
    }
  }

  get hasExpandedDetails(): boolean {
    const rows = this.renderRoot.querySelectorAll<HTMLElement>(
      ".json-collection, .json-string-property",
    );
    return [...rows].some((row) => {
      if (!this.#visibleRow(row)) return false;
      if (row instanceof HTMLDetailsElement)
        return row.open && !row.classList.contains("json-inline");
      const rowPath = row.dataset["path"];
      return rowPath ? this._strings.get(rowPath)?.full === true : false;
    });
  }

  #visibleRow(row: HTMLElement): boolean {
    for (let node = row.parentElement; node; node = node.parentElement) {
      if (node.hidden) return false;
      if (
        node instanceof HTMLDetailsElement &&
        (!node.open || node.classList.contains("json-inline"))
      )
        return false;
      if (
        node.classList.contains("json-string-structure") &&
        node.parentElement?.dataset["stringMode"] !== "json"
      )
        return false;
    }
    return true;
  }

  collapseDetails(): void {
    const collections = new Map(this._collections);
    for (const details of this.renderRoot.querySelectorAll<HTMLDetailsElement>(
      ".json-collection",
    )) {
      const path = details.dataset["path"];
      if (!path) continue;
      collections.set(path, {
        open: false,
        built: collections.get(path)?.built ?? details.open,
      });
    }
    this._collections = collections;
    this._strings = new Map(
      [...this._strings].map(([path, choice]) => [path, { ...choice, full: false }]),
    );
    this.#notifyDisclosure = true;
  }

  override render() {
    const content = html`<div class="json-content">${this.#root(this.value, "$")}</div>`;
    if (this.label === null) return content;
    return html`<div class="json-view">
      <div class="json-toolbar">
        <span class="json-label">${this.label}</span>
        <button type="button" class="json-copy" aria-live="polite" @click=${this.#copyJson}>
          ${this._copyFeedback.get("@document") ?? "Copy JSON"}
        </button>
      </div>
      ${content}
    </div>`;
  }

  #root(value: unknown, path: string): TemplateResult {
    if (value === undefined) return this.#primitive(value);
    const unsupported = nonJsonValueLabel(value);
    if (unsupported !== null) return this.#unsupported(unsupported);
    if (typeof value === "string") return this.#string(value, path, null, false);
    if (value === null || typeof value !== "object") return this.#primitive(value);
    const entries = Object.entries(value);
    if (entries.length === 0) return html`<span class="json-size">${JSON.stringify(value)}</span>`;
    return html`<div class="json-properties">
      ${this.#properties(entries, path, 0, Array.isArray(value), [value])}
    </div>`;
  }

  #unsupported(label: string): TemplateResult {
    return html`<span class="json-unsupported"
      ><span>${label}</span><span class="json-size"> · JSON view unavailable</span></span
    >`;
  }

  #primitive(value: unknown): TemplateResult {
    return html`<span class=${`json-${primitiveKind(value)}`}>${primitiveText(value)}</span>`;
  }

  #properties(
    entries: readonly [string, unknown][],
    path: string,
    depth: number,
    index: boolean,
    ancestors: readonly object[],
  ) {
    return repeat(
      entries,
      ([key]) => key,
      ([key, value]) => {
        const child = childPath(path, key);
        if (value === undefined)
          return html`<div class="json-property">
            <span class="json-key">${key}: </span>${this.#primitive(value)}
          </div>`;
        const unsupported = nonJsonValueLabel(value);
        if (unsupported !== null)
          return html`<div class="json-property">
            <span class="json-key">${key}: </span>${this.#unsupported(unsupported)}
          </div>`;
        if (typeof value === "string") return this.#string(value, child, key, index);
        if (value !== null && typeof value === "object")
          return this.#collection(value, child, depth + 1, key, ancestors);
        return html`<div class="json-property">
          <span class="json-key">${key}: </span>${this.#primitive(value)}
        </div>`;
      },
    );
  }

  #collection(
    value: object,
    path: string,
    depth: number,
    key: string,
    ancestors: readonly object[],
  ): TemplateResult {
    if (ancestors.includes(value))
      return html`<div class="json-property">
        <span class="json-key">${key}: </span>${this.#unsupported("Circular reference")}
      </div>`;
    const entries = Object.entries(value);
    if (entries.length === 0)
      return html`<div class="json-property">
        <span class="json-key">${key}: </span
        ><span class="json-size">${JSON.stringify(value)}</span>
      </div>`;

    const inline = inlineParts(value);
    const initial = inline !== null || depth < 2;
    const choice = this._collections.get(path) ?? {
      open: initial,
      built: initial,
    };
    const layout = this._collectionLayouts.get(path) ?? {
      inline: false,
      preview: -1,
    };
    const previews = collectionPreviews(value);
    return html`<details
      class=${classMap({
        "json-collection": true,
        "json-inline": choice.open && layout.inline,
      })}
      data-path=${path}
      .open=${choice.open}
      @toggle=${(event: Event) => this.#toggleCollection(event, path, choice)}
    >
      <summary class=${classMap({ "json-has-preview": layout.preview >= 0 })}>
        <span class="json-expanded-label"
          ><span class="json-key">${key}: </span
          ><span class="json-size json-summary-count">${collectionLabel(value)}</span
          >${previews.map(
            (preview, index) =>
              html`<span
                class=${classMap({
                  "json-summary-preview": true,
                  "json-preview-selected": layout.preview === index,
                })}
                aria-hidden=${String(layout.preview !== index)}
                >${preview}</span
              >`,
          )}</span
        >
      </summary>
      ${
        inline === null
          ? nothing
          : html`<span class="json-inline-value" aria-hidden=${String(!layout.inline)}
              ><span class="json-key">${key}: </span>${inline.map(
                (part) => html`<span class=${`json-${part.kind}`}>${part.text}</span>`,
              )}</span
            >`
      }
      <div class="json-children">
        ${
          choice.built
            ? this.#properties(entries, path, depth, Array.isArray(value), [...ancestors, value])
            : nothing
        }
      </div>
    </details>`;
  }

  #toggleCollection(event: Event, path: string, prior: CollectionChoice): void {
    const target = event.currentTarget as HTMLDetailsElement;
    const next = { open: target.open, built: prior.built || target.open };
    if (next.open === prior.open && next.built === prior.built) return;
    this.#notifyDisclosure = true;
    this._collections = new Map(this._collections).set(path, next);
  }

  #string(value: string, path: string, key: string | null, index: boolean): TemplateResult {
    const parsed = structuredString(value);
    let initialMode: StringMode = "text";
    if (parsed !== null) initialMode = "json";
    const choice = this._strings.get(path) ?? {
      full: false,
      mode: initialMode,
    };
    let mode = choice.mode;
    if (mode === "json" && parsed === null) mode = "text";
    const token = parsed === null && !/[\s\p{Cc}]/u.test(value);
    let layout = this._stringLayouts.get(path) ?? "inline";
    if (parsed !== null || choice.full || (!token && !stringCanGroup(value))) layout = "block";
    const block = layout === "block";
    const literal = JSON.stringify(value);
    const suffixSize = Math.min(24, Math.floor(literal.length / 3));
    const feedback = this._copyFeedback.get(path);
    let copyIcon: "copy" | "copied" = "copy";
    if (feedback === "String copied") copyIcon = "copied";

    return html`<div
      class=${classMap({
        "json-property": true,
        "json-string-property": true,
        "json-string-index": index,
        "json-string-block": block,
        "json-string-token": layout === "token",
      })}
      data-path=${path}
      data-string-mode=${mode}
      data-token=${String(token)}
      data-groupable=${String(stringCanGroup(value))}
      data-structured=${String(parsed !== null)}
      tabindex="-1"
    >
      <span class="json-key"
        >${key === null ? nothing : key + ":"}${
          parsed === null ? nothing : html`<span class="json-string-type">JSON string</span>`
        }</span
      >
      <span class="json-string json-string-literal" aria-hidden=${String(layout !== "inline")}
        >${token || stringCanGroup(value) ? literal : nothing}</span
      >
      <div class="json-string-actions" role="group" aria-label="String display">
        ${
          block
            ? html`<button
                  type="button"
                  aria-label="Copy string"
                  title="Copy string"
                  @click=${() => this.#copyString(path, value)}
                >
                  ${actionIcon(copyIcon)}
                </button>
                ${
                  token
                    ? html`<button
                        type="button"
                        aria-label="Collapse string"
                        title="Collapse string"
                        @click=${(event: MouseEvent) => this.#setFull(event, path, choice, false)}
                      >
                        ${actionIcon("collapse")}
                      </button>`
                    : nothing
                }
                ${
                  parsed === null
                    ? nothing
                    : html`<button
                        type="button"
                        @click=${() => this.#setMode(path, choice, mode === "json" ? "text" : "json")}
                      >
                        ${mode === "json" ? "Show original text" : "Show as JSON"}
                      </button>`
                }
                ${
                  /["\\\p{Cc}\u2028\u2029]/u.test(value)
                    ? html`<button
                        type="button"
                        ?hidden=${mode === "json"}
                        @click=${() =>
                          this.#setMode(path, choice, mode === "escaped" ? "text" : "escaped")}
                      >
                        ${mode === "escaped" ? "Show text" : "Show escapes"}
                      </button>`
                    : nothing
                }
                <span class="sr-only" role="status">${feedback ?? ""}</span>`
            : nothing
        }
      </div>
      <pre class="json-string-text">${block ? this.#stringText(value, mode) : nothing}</pre>
      <div class="json-string-structure">
        ${block && parsed !== null ? this.#root(parsed, path + "/parsed") : nothing}
      </div>
      ${
        layout === "token"
          ? html`<span class="json-token" title=${value}
              ><span class="json-token-prefix">${literal.slice(0, -suffixSize)}</span
              ><span class="json-token-suffix">${literal.slice(-suffixSize)}</span
              ><button
                type="button"
                class="json-token-reveal"
                aria-label="Show full string"
                title="Show full string"
                @click=${(event: MouseEvent) => this.#setFull(event, path, choice, true)}
              >
                ↗
              </button></span
            >`
          : nothing
      }
    </div>`;
  }

  #stringText(value: string, mode: StringMode) {
    if (mode === "escaped") return JSON.stringify(value);
    return readableStringParts(value).map((part) => {
      if (part.kind === "text") return part.text;
      return html`<span
        class="json-control-character"
        title=${`Control character ${JSON.stringify(part.original)}`}
        >${part.text}</span
      >`;
    });
  }

  #setMode(path: string, choice: StringChoice, mode: StringMode): void {
    this._strings = new Map(this._strings).set(path, { ...choice, mode });
  }

  async #setFull(
    event: MouseEvent,
    path: string,
    choice: StringChoice,
    full: boolean,
  ): Promise<void> {
    const origin = event.currentTarget;
    this.#notifyDisclosure = true;
    this._strings = new Map(this._strings).set(path, { ...choice, full });
    // Update the layout before moving focus out of the disappearing action.
    if (full) this._stringLayouts = new Map(this._stringLayouts).set(path, "block");
    else this._stringLayouts = new Map(this._stringLayouts).set(path, "token");
    await this.updateComplete;
    this.#fit();
    await this.updateComplete;
    const focused = this.shadowRoot?.activeElement;
    if (focused !== origin && focused !== null) return;
    if (document.activeElement !== this && document.activeElement !== document.body) return;
    const row = this.#stringRow(path);
    if (!row) return;
    const target = full
      ? row.querySelector<HTMLElement>('[aria-label="Copy string"]')
      : row.querySelector<HTMLElement>(".json-token-reveal");
    const nextFocus = target ?? row;
    nextFocus.focus();
  }

  #stringRow(path: string): HTMLElement | undefined {
    return [...this.renderRoot.querySelectorAll<HTMLElement>(".json-string-property")].find(
      (row) => row.dataset["path"] === path,
    );
  }

  #copyJson = (): void => {
    const value = jsonCopyText(this.value);
    if (value === null) {
      this._copyFeedback = new Map(this._copyFeedback).set(
        "@document",
        "JSON copy unavailable: contains non-JSON values",
      );
      return;
    }
    void this.#copy("@document", value, "Copied");
  };

  #copyString(path: string, value: string): void {
    void this.#copy(path, value, "String copied");
  }

  async #copy(path: string, value: string, success: string): Promise<void> {
    const revision = ++this.#copyRevision;
    this.#copyRequests.set(path, revision);
    clearTimeout(this.#copyTimers.get(path));
    let feedback = success;
    try {
      await navigator.clipboard.writeText(value);
    } catch {
      feedback = "Copy unavailable";
    }
    if (!this.isConnected || this.#copyRequests.get(path) !== revision) return;
    this._copyFeedback = new Map(this._copyFeedback).set(path, feedback);
    this.#copyTimers.set(
      path,
      setTimeout(() => {
        const next = new Map(this._copyFeedback);
        next.delete(path);
        this._copyFeedback = next;
        this.#copyTimers.delete(path);
      }, 2000),
    );
  }

  #clearCopyFeedback(): void {
    for (const timer of this.#copyTimers.values()) clearTimeout(timer);
    this.#copyTimers.clear();
    this.#copyRequests.clear();
    if (this._copyFeedback.size > 0) this._copyFeedback = new Map();
  }

  #scheduleFit(): void {
    if (!this.isConnected || this.#frame !== 0) return;
    this.#frame = requestAnimationFrame(() => {
      this.#frame = 0;
      this.#fit();
    });
  }

  #fit(): void {
    const strings = new Map(this._stringLayouts);
    let stringsChanged = false;
    for (const row of this.renderRoot.querySelectorAll<HTMLElement>(".json-string-property")) {
      if (row.getClientRects().length === 0 || row.clientWidth === 0) continue;
      const path = row.dataset["path"];
      const key = row.querySelector<HTMLElement>(":scope > .json-key");
      const literal = row.querySelector<HTMLElement>(":scope > .json-string-literal");
      if (!path || !key || !literal) continue;
      const available = row.clientWidth - key.getBoundingClientRect().width - 8;
      const fits = literal.getBoundingClientRect().width <= available;
      const token = row.dataset["token"] === "true";
      const block =
        row.dataset["structured"] === "true" ||
        this._strings.get(path)?.full === true ||
        (!token && (row.dataset["groupable"] !== "true" || !fits));
      let layout: StringLayout = "inline";
      if (block) layout = "block";
      else if (token && !fits) layout = "token";
      if (strings.get(path) !== layout) {
        strings.set(path, layout);
        stringsChanged = true;
      }
    }

    const collections = new Map(this._collectionLayouts);
    let collectionsChanged = false;
    for (const group of this.renderRoot.querySelectorAll<HTMLDetailsElement>(".json-collection")) {
      if (group.getClientRects().length === 0 || group.clientWidth === 0) continue;
      const path = group.dataset["path"];
      const summary = group.querySelector<HTMLElement>(":scope > summary");
      if (!path || !summary) continue;
      const candidate = group.querySelector<HTMLElement>(":scope > .json-inline-value");
      let preview = -1;
      let inline = false;
      if (group.open) {
        const expandedStrings = [
          ...group.querySelectorAll<HTMLElement>(".json-string-property"),
        ].some((row) => {
          const rowPath = row.dataset["path"];
          const layout = rowPath ? strings.get(rowPath) : undefined;
          return layout === "block" || layout === "token";
        });
        inline =
          candidate !== null &&
          !expandedStrings &&
          group.querySelector(".json-collection:not([open])") === null &&
          candidate.getBoundingClientRect().width <= group.clientWidth;
      } else {
        const key = summary.querySelector<HTMLElement>(".json-expanded-label > .json-key");
        const available = summary.clientWidth - 20 - (key?.getBoundingClientRect().width ?? 0);
        preview = [...summary.querySelectorAll<HTMLElement>(".json-summary-preview")].findIndex(
          (item) => item.getBoundingClientRect().width <= available,
        );
      }
      const prior = collections.get(path);
      if (prior?.inline !== inline || prior.preview !== preview) {
        collections.set(path, { inline, preview });
        collectionsChanged = true;
      }
    }

    if (stringsChanged) this._stringLayouts = strings;
    if (collectionsChanged) {
      this.#notifyDisclosure = true;
      this._collectionLayouts = collections;
    }
  }
}

export function registerTypebookJson(): void {
  if (typeof customElements !== "undefined" && !customElements.get("typebook-json")) {
    customElements.define("typebook-json", TypebookJsonElement);
  }
}
