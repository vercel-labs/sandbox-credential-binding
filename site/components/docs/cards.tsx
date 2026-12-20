import { ArrowRight } from "lucide-react";
import Link from "next/link";
import type { ReactNode } from "react";

export const Cards = ({ children }: { children: ReactNode }) => (
  <div className="not-prose my-8 grid border-t border-l border-gray-alpha-400 sm:grid-cols-2">
    {children}
  </div>
);

export const Card = ({
  href,
  title,
  children,
}: {
  href: string;
  title: string;
  children: ReactNode;
}) => (
  <Link
    className="group flex flex-col border-r border-b border-gray-alpha-400 bg-background-100 p-5 transition-colors hover:bg-gray-alpha-100"
    href={href}
    prefetch={true}
  >
    <span className="flex items-start justify-between gap-3 text-sm font-semibold text-gray-1000">
      {title}
      <ArrowRight className="mt-0.5 size-4 shrink-0 text-gray-900 transition-transform group-hover:translate-x-0.5 group-hover:text-gray-1000" />
    </span>
    <span className="mt-1.5 text-pretty text-sm leading-5 text-gray-900">{children}</span>
  </Link>
);
