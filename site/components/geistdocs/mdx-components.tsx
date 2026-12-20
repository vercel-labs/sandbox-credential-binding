import { createMdxComponents } from "@vercel/geistdocs/mdx";
import type { MDXComponents } from "mdx/types";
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

export const getMDXComponents = (components?: MDXComponents): MDXComponents =>
  createMdxComponents({
    Card,
    Cards,
    ConformanceExplorer,
    Figure,
    GrantLifecycleDiagram,
    ProblemDiagram,
    RfcHeader,
    RuntimeTopologiesDiagram,
    SelectiveTlsDiagram,
    StackCutaway,
    SystemBoundariesDiagram,
    WireInspector,
    ...components,
  });
