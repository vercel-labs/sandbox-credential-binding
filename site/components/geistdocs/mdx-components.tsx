import { createMdxComponents } from "@vercel/geistdocs/mdx";
import type { MDXComponents } from "mdx/types";
import { type ComponentPropsWithoutRef, Fragment } from "react";
import { AsecConformanceExplorer } from "@/components/asec/asec-conformance-explorer";
import { AsecLayersDiagram } from "@/components/asec/asec-layers-diagram";
import { AsecShellInspector } from "@/components/asec/asec-shell-inspector";
import { AsecSystemBoundariesDiagram } from "@/components/asec/asec-system-boundaries-diagram";
import { BashTurnAnatomy } from "@/components/asec/bash-turn-anatomy";
import { ModelViewTerminal } from "@/components/asec/model-view-terminal";
import { RawShellFailures } from "@/components/asec/raw-shell-failures";
import { ShellApproachSpectrum } from "@/components/asec/shell-approach-spectrum";
import { Card, Cards } from "@/components/docs/cards";
import { Figure } from "@/components/docs/figure";
import { ConformanceExplorer } from "@/components/scb/conformance-explorer";
import { GrantLifecycleDiagram } from "@/components/scb/grant-lifecycle-diagram";
import { ProblemDiagram } from "@/components/scb/problem-diagram";
import { RfcHeader } from "@/components/scb/rfc-header";
import { RuntimeTopologiesDiagram } from "@/components/scb/runtime-topologies-diagram";
import { SelectiveTlsDiagram } from "@/components/scb/selective-tls-diagram";
import { StackCutaway } from "@/components/scb/stack-cutaway";
import { SystemBoundariesDiagram } from "@/components/scb/system-boundaries-diagram";
import { WireInspector } from "@/components/scb/wire-inspector";

// Insert semantic break opportunities after underscores in long snake_case
// inline code tokens so tight 5-column technical tables wrap cleanly at `_`
// without copy-paste artifacts or mid-word character splits.
const InlineCode = ({ children, ...props }: ComponentPropsWithoutRef<"code">) => {
  if (
    typeof children === "string" &&
    !children.includes("\n") &&
    children.includes("_") &&
    children.length >= 18
  ) {
    const parts = children.split("_");
    return (
      <code {...props}>
        {parts.map((part, index) => (
          <Fragment key={`${part}-${index}`}>
            {part}
            {index < parts.length - 1 ? (
              <>
                _<wbr />
              </>
            ) : null}
          </Fragment>
        ))}
      </code>
    );
  }
  return <code {...props}>{children}</code>;
};

export const getMDXComponents = (components?: MDXComponents): MDXComponents =>
  createMdxComponents({
    AsecConformanceExplorer,
    AsecLayersDiagram,
    AsecShellInspector,
    AsecSystemBoundariesDiagram,
    BashTurnAnatomy,
    Card,
    Cards,
    ConformanceExplorer,
    Figure,
    GrantLifecycleDiagram,
    ModelViewTerminal,
    ProblemDiagram,
    RawShellFailures,
    RfcHeader,
    RuntimeTopologiesDiagram,
    SelectiveTlsDiagram,
    ShellApproachSpectrum,
    StackCutaway,
    SystemBoundariesDiagram,
    WireInspector,
    code: InlineCode,
    ...components,
  });
