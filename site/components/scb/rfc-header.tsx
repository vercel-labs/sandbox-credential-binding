import { ArrowUpRight } from "lucide-react";
import Link from "next/link";

export interface RfcMetaSegment {
  text: string;
  code?: boolean;
  href?: string;
}

export interface RfcMetaField {
  label: string;
  segments: RfcMetaSegment[];
}

export interface RfcHeaderProps {
  number: string;
  stageNumber?: number;
  stageLabel: string;
  sourceUrl: string;
  sourceLabel: string;
  fields: RfcMetaField[];
}

const STAGE_DOT_CLASS: Record<number, string> = {
  0: "bg-gray-600",
  1: "bg-amber-600 dark:bg-amber-400",
  2: "bg-blue-600 dark:bg-blue-400",
  3: "bg-teal-600 dark:bg-teal-400",
  4: "bg-green-600 dark:bg-green-400",
};

const CODE_PILL_BASE =
  "rounded border border-gray-alpha-300 bg-background-200 px-1.5 py-0.5 font-mono text-xs leading-5 text-gray-1000";

const renderSegment = (segment: RfcMetaSegment, key: string) => {
  if (!segment.href) {
    if (segment.code) {
      return (
        <code className={CODE_PILL_BASE} key={key}>
          {segment.text}
        </code>
      );
    }
    return <span key={key}>{segment.text}</span>;
  }

  const isInternal = segment.href.startsWith("/");

  if (segment.code) {
    const linkClass = `inline-flex items-center gap-1 ${CODE_PILL_BASE} transition-colors hover:border-gray-alpha-600 hover:bg-gray-alpha-100`;
    if (isInternal) {
      return (
        <Link className={linkClass} href={segment.href} key={key}>
          {segment.text}
        </Link>
      );
    }
    return (
      <a
        className={linkClass}
        href={segment.href}
        key={key}
        rel="noopener noreferrer"
        target="_blank"
      >
        {segment.text}
        <ArrowUpRight className="size-3 text-gray-900" />
      </a>
    );
  }

  const textLinkClass =
    "underline decoration-gray-alpha-400 underline-offset-4 transition-colors hover:text-gray-1000 hover:decoration-gray-1000";

  if (isInternal) {
    return (
      <Link className={textLinkClass} href={segment.href} key={key}>
        {segment.text}
      </Link>
    );
  }

  return (
    <a
      className={`inline-flex items-baseline gap-0.5 ${textLinkClass}`}
      href={segment.href}
      key={key}
      rel="noopener noreferrer"
      target="_blank"
    >
      {segment.text}
      <ArrowUpRight className="size-3 self-center text-gray-900" />
    </a>
  );
};

const fieldTextLength = (field: RfcMetaField): number =>
  field.segments.reduce((sum, seg) => sum + seg.text.length, 0);

const wantsFullWidth = (field: RfcMetaField): boolean =>
  field.label.toLowerCase() === "related" || fieldTextLength(field) > 48;

interface LaidOutField {
  field: RfcMetaField;
  row: number;
  col: number;
  fullWidth: boolean;
}

const layoutFields = (fields: RfcMetaField[]): LaidOutField[] => {
  const rows: RfcMetaField[][] = [];

  for (const field of fields) {
    const isFull = wantsFullWidth(field);
    const lastRow = rows.at(-1);
    if (isFull || !lastRow || lastRow.length === 2 || wantsFullWidth(lastRow[0])) {
      rows.push([field]);
    } else {
      lastRow.push(field);
    }
  }

  return rows.flatMap((rowFields, row) =>
    rowFields.map((field, col) => ({
      col,
      field,
      fullWidth: rowFields.length === 1,
      row,
    })),
  );
};

export const RfcHeader = ({
  number,
  stageNumber,
  stageLabel,
  sourceUrl,
  sourceLabel,
  fields,
}: RfcHeaderProps) => {
  const dotClass =
    (stageNumber !== undefined ? STAGE_DOT_CLASS[stageNumber] : undefined) ?? "bg-gray-700";
  const laidOutFields = layoutFields(fields);

  return (
    <div
      className="not-prose mt-2 mb-8 border border-gray-alpha-400 bg-background-100 sm:mt-4"
      data-rfc-header=""
    >
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-gray-alpha-200 px-4 py-2.5">
        <div className="flex flex-wrap items-center gap-2.5">
          <span className="font-mono text-xs font-semibold tracking-wider text-gray-900 uppercase">
            RFC {number}
          </span>
          <span className="inline-flex items-center gap-1.5 rounded-full border border-gray-alpha-300 bg-background-200 px-2.5 py-0.5 text-xs font-medium text-gray-1000">
            <span aria-hidden="true" className={`size-1.5 rounded-full ${dotClass}`} />
            {stageLabel}
          </span>
        </div>
        <a
          className="inline-flex items-center gap-1 font-mono text-xs text-gray-900 transition-colors hover:text-gray-1000"
          href={sourceUrl}
          rel="noopener noreferrer"
          target="_blank"
        >
          {sourceLabel}
          <ArrowUpRight className="size-3.5" />
        </a>
      </div>

      {laidOutFields.length > 0 && (
        <dl className="grid divide-y divide-gray-alpha-200 sm:grid-cols-2 sm:divide-y-0">
          {laidOutFields.map(({ col, field, fullWidth, row }) => (
            <div
              className={[
                "flex flex-col gap-1 px-4 py-2.5",
                row > 0 ? "sm:border-t sm:border-gray-alpha-200" : "",
                col === 1 ? "sm:border-l sm:border-gray-alpha-200" : "",
                fullWidth ? "sm:col-span-2" : "",
              ]
                .filter(Boolean)
                .join(" ")}
              key={field.label}
            >
              <dt className="font-mono text-[11px] font-medium tracking-wider text-gray-900 uppercase">
                {field.label}
              </dt>
              <dd className="text-sm leading-6 text-gray-1000 [&_code]:whitespace-normal [&_code]:break-words">
                {field.segments.map((segment, segIndex) =>
                  renderSegment(segment, `${field.label}-${segIndex}`),
                )}
              </dd>
            </div>
          ))}
        </dl>
      )}
    </div>
  );
};
