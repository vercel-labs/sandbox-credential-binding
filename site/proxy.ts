import { createProxy } from "@vercel/geistdocs/proxy";
import type { NextFetchEvent, NextRequest } from "next/server";
import { NextResponse } from "next/server";
import { config as geistdocsConfig } from "@/lib/geistdocs/config";

const geistdocsProxy = createProxy({
  config: geistdocsConfig,
});

export const config = {
  matcher: [
    "/((?!api(?:/|$)|_next/static|_next/image|favicon.ico|icon\\.png$|sitemap.xml|robots.txt).*)",
  ],
};

// This documentation site defines no Server Actions of its own and disables
// Geistdocs feedback (`feedback: { enabled: false }`). Block Next.js Server
// Action POSTs defensively so bundled upstream actions cannot be invoked.
export default function proxy(request: NextRequest, event: NextFetchEvent) {
  if (request.method === "POST" && request.headers.has("next-action")) {
    return new NextResponse("Method Not Allowed", { status: 405 });
  }
  return geistdocsProxy(request, event);
}
