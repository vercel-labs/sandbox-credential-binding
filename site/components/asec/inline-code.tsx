import type { ReactNode } from "react";

/** Inline code styled to match Geistdocs prose code chips. */
export const Code = ({ children }: { children: ReactNode }) => (
  <code className="rounded-[4px] border border-gray-alpha-300 bg-background-200 px-1 py-px font-mono text-[0.875em] whitespace-nowrap text-gray-1000">
    {children}
  </code>
);

/** Compact inline monospace for dense diagram and table copy. */
export const Mono = ({ children }: { children: ReactNode }) => (
  <code className="rounded-[2px] bg-gray-alpha-200/80 px-1 py-px font-mono text-[0.9em] whitespace-nowrap text-gray-1000">
    {children}
  </code>
);
