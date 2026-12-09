import type { ReactNode } from "react";

// An illustration in a docs page, lit like the homepage's product windows.
export const Figure = ({ caption, children }: { caption?: string; children: ReactNode }) => (
  <figure className="not-prose my-10">
    <div className="@container overflow-hidden rounded-xl border border-gray-alpha-400 bg-background-200 text-base leading-normal bg-[radial-gradient(60%_60%_at_50%_40%,var(--color-gray-alpha-200),transparent)] p-4 sm:p-8">
      {children}
    </div>
    {caption && (
      <figcaption className="mt-3 text-pretty text-sm text-gray-900">{caption}</figcaption>
    )}
  </figure>
);
