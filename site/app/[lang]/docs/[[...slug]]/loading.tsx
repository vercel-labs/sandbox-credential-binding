import { DocsPage } from "fumadocs-ui/layouts/docs/page";

export default function Loading() {
  return (
    <DocsPage tableOfContent={{ enabled: false }}>
      {/* oxlint-disable-next-line jsx-a11y/prefer-tag-over-role -- This live region contains block-level skeletons, which are not valid children of output. */}
      <div role="status">
        <span className="sr-only">Loading documentation…</span>
        <div aria-hidden="true" className="space-y-6 motion-safe:animate-pulse">
          <div className="h-10 w-2/3 rounded bg-gray-200" />
          <div className="h-5 w-3/4 rounded bg-gray-200" />
          <div className="space-y-3 pt-8">
            <div className="h-5 w-full rounded bg-gray-200" />
            <div className="h-5 w-full rounded bg-gray-200" />
            <div className="h-5 w-4/5 rounded bg-gray-200" />
          </div>
        </div>
      </div>
    </DocsPage>
  );
}
