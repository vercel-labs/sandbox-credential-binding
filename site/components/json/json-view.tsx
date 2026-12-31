"use client";

import { type CSSProperties, useEffect, useRef, useState } from "react";

interface TypebookJsonHost extends HTMLElement {
  value: unknown;
  label: string | null;
  identity: string | null;
}

const geistJsonTheme = {
  "--typebook-evidence-fg": "var(--ds-gray-1000)",
  "--typebook-evidence-muted": "var(--ds-gray-900)",
  "--typebook-evidence-bg": "var(--ds-background-100)",
  "--typebook-evidence-surface": "var(--ds-background-200)",
  "--typebook-evidence-border": "var(--ds-gray-alpha-300)",
  "--typebook-evidence-accent": "var(--ds-blue-900)",
  "--typebook-evidence-positive": "var(--ds-green-900)",
  "--typebook-evidence-negative": "var(--ds-red-900)",
  "--typebook-evidence-radius": "0px",
  "--typebook-evidence-font": "var(--font-geist-sans), system-ui, sans-serif",
  "--typebook-evidence-mono": "var(--font-geist-mono), ui-monospace, monospace",
} as CSSProperties;

interface JsonViewProps {
  value: unknown;
  label?: string | null;
  identity?: string | null;
  className?: string;
}

export const JsonView = ({ value, label = null, identity = null, className }: JsonViewProps) => {
  const hostRef = useRef<HTMLDivElement>(null);
  const elementRef = useRef<TypebookJsonHost | null>(null);
  const latestProps = useRef({ value, label, identity });
  const [ready, setReady] = useState(false);

  useEffect(() => {
    latestProps.current = { value, label, identity };
    const el = elementRef.current;
    if (!el) return;
    el.label = label;
    el.identity = identity;
    el.value = value;
  }, [value, label, identity]);

  useEffect(() => {
    let active = true;
    void import("./typebook-json").then(({ registerTypebookJson }) => {
      if (!active) return;
      registerTypebookJson();
      const container = hostRef.current;
      if (!container) return;
      let el = elementRef.current;
      if (!el) {
        el = document.createElement("typebook-json") as TypebookJsonHost;
        elementRef.current = el;
        container.replaceChildren(el);
      }
      el.label = latestProps.current.label;
      el.identity = latestProps.current.identity;
      el.value = latestProps.current.value;
      setReady(true);
    });
    return () => {
      active = false;
    };
  }, []);

  return (
    <div className={className} style={geistJsonTheme}>
      {!ready ? (
        <pre className="scb-no-scrollbar m-0 overflow-x-auto border border-gray-alpha-300 bg-background-100 p-3 font-mono text-[11px] leading-5 whitespace-pre text-gray-1000">
          <code>{JSON.stringify(value, null, 2)}</code>
        </pre>
      ) : null}
      <div className={ready ? "min-w-0" : "hidden"} ref={hostRef} />
    </div>
  );
};
