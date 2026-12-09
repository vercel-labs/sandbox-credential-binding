import { renderLabsOg } from "@/app/og/labs-og";
import { i18n } from "@/lib/geistdocs/i18n";
import { HOME_OG_TITLE } from "@/lib/page-titles";

const product = "SCB";

export const GET = () => renderLabsOg({ product, title: HOME_OG_TITLE });

export const generateStaticParams = () => i18n.languages.map((lang) => ({ lang }));
