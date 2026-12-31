import { X } from "lucide-react";
import type { ReactNode } from "react";
import { Code } from "./inline-code";

const failures: readonly { id: string; text: ReactNode }[] = [
  {
    id: "secrets",
    text: "Guest commands can read credentials directly from the environment.",
  },
  {
    id: "quoting",
    text: (
      <>
        Double quotes silently expand <Code>$VAR</Code> and run backticks with <Code>exit 0</Code>.
      </>
    ),
  },
  {
    id: "pipefail",
    text: (
      <>
        <Code>set -o pipefail</Code> breaks ordinary <Code>cmd | head</Code> pipelines with{" "}
        <Code>SIGPIPE</Code>.
      </>
    ),
  },
  {
    id: "truncation",
    text: "Tail-only truncation drops leading compiler and test errors.",
  },
  {
    id: "orphans",
    text: "Single-PID kills leave background grandchildren holding pipes open.",
  },
  {
    id: "timeouts",
    text: (
      <>
        Models pass millisecond values to a seconds-based <Code>timeout</Code> field.
      </>
    ),
  },
];

export const RawShellFailures = () => (
  <ul className="not-prose @container my-5 grid list-none grid-cols-1 gap-x-6 gap-y-2.5 border-y border-gray-alpha-300 py-3.5 pl-0 @[540px]:grid-cols-2">
    {failures.map((item) => (
      <li className="flex items-start gap-2.5 text-sm leading-5.5" key={item.id}>
        <span className="flex h-5.5 shrink-0 items-center">
          <X aria-hidden="true" className="size-3.5 text-red-900" />
        </span>
        <span className="text-pretty text-gray-900">{item.text}</span>
      </li>
    ))}
  </ul>
);
