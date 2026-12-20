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

const renderSegment = (segment: RfcMetaSegment, key: string) => {
  const content = segment.code ? (
    <code className="rounded bg-gray-alpha-200 px-1 py-0.5 font-mono text-[0.8125rem] text-gray-1000">
      {segment.text}
    </code>
  ) : (
    segment.text
  );

  if (!segment.href) {
    return <span key={key}>{content}</span>;
  }

  if (segment.href.startsWith("/")) {
    return (
      <Link
        className="underline decoration-gray-alpha-400 underline-offset-4 transition-colors hover:text-gray-1000 hover:decoration-gray-1000"
        href={segment.href}
        key={key}
      >
        {content}
      </Link>
    );
  }

  return (
    <a
      className="inline-flex items-baseline gap-0.5 underline decoration-gray-alpha-400 underline-offset-4 transition-colors hover:text-gray-1000 hover:decoration-gray-1000"
      href={segment.href}
      key={key}
      rel="noopener noreferrer"
      target="_blank"
    >
      {content}
    </a>
  );
};

const FULL_WIDTH_LABELS = new Set(["target api", "related"]);

interface LaidOutField {
  field: RfcMetaField;
  row: number;
  col: number;
  fullWidth: boolean;
}

const layoutFields = (fields: RfcMetaField[]): LaidOutField[] => {
  const rows: RfcMetaField[][] = [];

  for (const field of fields) {
    const wantsFull = FULL_WIDTH_LABELS.has(field.label.toLowerCase());
    const lastRow = rows.at(-1);
    if (
      wantsFull ||
      !lastRow ||
      lastRow.length === 2 ||
      FULL_WIDTH_LABELS.has(lastRow[0].label.toLowerCase())
    ) {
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
      className="not-prose my-6 border border-gray-alpha-400 bg-background-100"
      data-rfc-header=""
    >
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-gray-alpha-400 px-4 py-3">
        <div className="flex flex-wrap items-center gap-2.5">
          <span className="font-mono text-xs font-semibold tracking-wider text-gray-900 uppercase">
            RFC {number}
          </span>
          <span className="inline-flex items-center gap-1.5 rounded-full border border-gray-alpha-400 bg-background-200 px-2.5 py-0.5 text-xs font-medium text-gray-1000">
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
        <dl className="grid divide-y divide-gray-alpha-400 sm:grid-cols-2 sm:divide-y-0">
          {laidOutFields.map(({ col, field, fullWidth, row }) => (
            <div
              className={[
                "flex flex-col gap-1 px-4 py-3",
                row > 0 ? "sm:border-t sm:border-gray-alpha-400" : "",
                col === 1 ? "sm:border-l sm:border-gray-alpha-400" : "",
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
