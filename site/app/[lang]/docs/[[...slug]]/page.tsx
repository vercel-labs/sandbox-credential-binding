import { MobileDocsBar } from "@vercel/geistdocs/mobile-docs-bar";
import { createDocsPage } from "@vercel/geistdocs/pages/docs";
import { getMDXComponents } from "@/components/geistdocs/mdx-components";
import { config } from "@/lib/geistdocs/config";
import { geistdocsSource, getPageImage } from "@/lib/geistdocs/source";
import { versionedOgImage } from "@/lib/og-version";

const docsPage = createDocsPage({
  config,
  mdx: ({ link }) => getMDXComponents({ a: link }),
  metadata: ({ metadata, page }) => {
    // Match the title the OG route draws so the version tracks card content.
    const title = page.data.title ?? config.title;
    const image = versionedOgImage(getPageImage(page).url, title);

    return {
      ...metadata,
      openGraph: {
        ...metadata.openGraph,
        images: [{ url: image, width: 1200, height: 630, alt: title }],
      },
      twitter: {
        card: "summary_large_image",
        title,
        description: page.data.description,
        images: [image],
      },
    };
  },
  openGraph: {
    images: true,
  },
  source: geistdocsSource,
  tableOfContentPopover: {
    enabled: false,
  },
  renderTop: ({ data }) => <MobileDocsBar toc={data.toc} />,
});

export default docsPage.Page;
export const generateStaticParams = docsPage.generateStaticParams;
export const generateMetadata = docsPage.generateMetadata;
