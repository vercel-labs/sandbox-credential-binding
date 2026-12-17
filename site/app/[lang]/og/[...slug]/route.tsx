import type { NextRequest } from "next/server";
import { renderLabsOg } from "@/app/og/labs-og";
import { config } from "@/lib/geistdocs/config";
import { i18n } from "@/lib/geistdocs/i18n";
import { getPageImage, source } from "@/lib/geistdocs/source";

const product = "SCB";

export const GET = async (
  _request: NextRequest,
  { params }: RouteContext<"/[lang]/og/[...slug]">,
) => {
  const { slug, lang } = await params;
  if (!i18n.languages.includes(lang) || slug.at(-1) !== "image.png") {
    return new Response("Not found", { status: 404 });
  }
  const page = source.getPage(slug.slice(0, -1), lang);

  if (!page) {
    return new Response("Not found", { status: 404 });
  }

  return renderLabsOg({ product, title: page.data.title ?? config.title });
};

export const generateStaticParams = async ({ params }: RouteContext<"/[lang]/og/[...slug]">) => {
  const { lang } = await params;

  return source.getPages(lang).map((page) => ({
    lang: page.locale,
    slug: getPageImage(page).segments,
  }));
};
