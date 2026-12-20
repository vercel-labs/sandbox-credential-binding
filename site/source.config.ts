import {
  defineGeistdocsSourceConfig,
  geistdocsFrontmatterSchema,
  geistdocsMetaSchema,
  resolveGeistdocsRemarkPlugins,
} from "@vercel/geistdocs/source-config";
import { remarkSteps } from "fumadocs-core/mdx-plugins";
import { defineDocs } from "fumadocs-mdx/config";

// Skip Fumadocs tutorial stepper transformation on RFC pages so numbered
// `## 1. ...` sections keep full reading width and numbered TOC entries.
const remarkStepsOutsideRfcs = () => {
  const inner = remarkSteps();
  return (...args: Parameters<typeof inner>) => {
    const file = args[1];
    const filePath = typeof file?.path === "string" ? file.path.replace(/\\/g, "/") : "";
    if (filePath.includes("/content/docs/rfcs/")) {
      return;
    }
    return inner(...args);
  };
};

// You can customise Zod schemas for frontmatter and `meta.json` here
// see https://fumadocs.dev/docs/mdx/collections
export const docs = defineDocs({
  dir: "content/docs",
  docs: {
    schema: geistdocsFrontmatterSchema,
    postprocess: {
      includeProcessedMarkdown: true,
    },
  },
  meta: {
    schema: geistdocsMetaSchema,
  },
});

const baseConfig = defineGeistdocsSourceConfig();

export default {
  ...baseConfig,
  mdxOptions: {
    ...baseConfig.mdxOptions,
    remarkPlugins: (defaults: Parameters<typeof resolveGeistdocsRemarkPlugins>[0]) =>
      resolveGeistdocsRemarkPlugins(defaults).map((entry) =>
        entry === remarkSteps ? remarkStepsOutsideRfcs : entry,
      ),
  },
};
