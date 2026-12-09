import { defineConfig } from "@vercel/geistdocs/config";
import {
  agent,
  ai,
  basePath,
  github,
  Logo,
  nav,
  navbarBrand,
  siteId,
  title,
  translations,
} from "@/geistdocs";
import { isSiteUrlConfigured, siteUrl } from "./site-url";

export const config = defineConfig({
  title,
  agent,
  defaultLanguage: "en",
  navbarVariant: "oss",
  navbarActiveProduct: "scb",
  navbarBrand,
  language: { enabled: false },
  feedback: { enabled: false },
  logo: <Logo />,
  github,
  nav,
  basePath,
  siteId,
  siteUrl: isSiteUrlConfigured ? siteUrl.toString() : undefined,
  translations,
  content: [{ id: "docs", label: "Docs", dir: "content/docs", route: "/docs" }],
  ai: {
    ...ai,
  },
});
