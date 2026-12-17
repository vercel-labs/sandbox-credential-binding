// Explicit SCB v0.1 conformance degradation catalog for @vercel/sandbox@5.1.0
// NetworkPolicy lowering, calibrated to live wire verification findings.
//
// Severity and confidentiality are kept distinct:
//   - severity: "high" for real capability/confinement gaps (keep-alive expiry,
//     revocation, rotation, path canonicalization, persistent/fork secret residency)
//   - severity: "warning" for missing SCB error signals or wire-casing fidelity
//     where secret confidentiality is preserved by construction

import {
  asciiCompare,
  type NormalizedGrant,
  type NormalizedTombstone,
} from "./normalize.ts";
import type { LoweredDegradation, LoweredDegradationCode } from "./types.ts";

type DegradationBucket = {
  conformanceId: string;
  code: LoweredDegradationCode;
  severity: "warning" | "high";
  confidentiality: "preserved" | "degraded";
  grantIds: Set<string>;
  message: string;
};

function record(
  map: Map<string, DegradationBucket>,
  entry: {
    conformanceId: string;
    code: LoweredDegradationCode;
    severity: "warning" | "high";
    confidentiality: "preserved" | "degraded";
    grantId: string;
    message: string;
  },
): void {
  const key = `${entry.conformanceId}::${entry.code}`;
  const existing = map.get(key);
  if (existing) {
    existing.grantIds.add(entry.grantId);
    return;
  }
  map.set(key, {
    conformanceId: entry.conformanceId,
    code: entry.code,
    severity: entry.severity,
    confidentiality: entry.confidentiality,
    grantIds: new Set([entry.grantId]),
    message: entry.message,
  });
}

/**
 * Computes the deterministic degradation report for a batch of lowered grants
 * on `@vercel/sandbox@5.1.0`, sorted by `(conformanceId, code)` with sorted `grantIds`.
 */
export function collectDegradations(
  grants: readonly NormalizedGrant[],
  tombstones: readonly NormalizedTombstone[] = [],
  hasOuterPathDenyRules: boolean = false,
): LoweredDegradation[] {
  const map = new Map<string, DegradationBucket>();

  for (const grant of grants) {
    const grantId = grant.grantId;

    // Universal declarative NetworkPolicy degradations.
    record(map, {
      conformanceId: "SCB-07",
      code: "sni_host_non_scb_error",
      severity: "warning",
      confidentiality: "preserved",
      grantId,
      message:
        "Live @vercel/sandbox@5.1.0 probes confirmed the proxy blocks SNI vs. HTTP Host/:authority mismatches on both HTTP/1.1 and HTTP/2 with plain-text 403 (0 bytes forwarded upstream), but does not return the structured JSON scb_authority_mismatch body.",
    });

    if (grant.expiresAt !== null) {
      record(map, {
        conformanceId: "SCB-08",
        code: "ttl_expiry_timer_based",
        severity: "high",
        confidentiality: "degraded",
        grantId,
        message:
          "TTL cutoff relies on control-plane reconciliation calling sandbox.update({ networkPolicy }); updates apply to new connections only and do not expire already-open HTTP/1.1 or HTTP/2 connections. Rely on upstream token TTL or sandbox.stop() for hard cutoff.",
      });
    }

    record(map, {
      conformanceId: "SCB-09",
      code: "revocation_policy_rewrite",
      severity: "high",
      confidentiality: "degraded",
      grantId,
      message:
        "sandbox.update({ networkPolicy }) does not close or re-evaluate open HTTP/1.1 or HTTP/2 connections; revoking a compromised grant requires sandbox.stop() or revoking the token upstream.",
    });

    record(map, {
      conformanceId: "SCB-10",
      code: "rotation_policy_rewrite",
      severity: "high",
      confidentiality: "degraded",
      grantId,
      message:
        "In-place secret rotation via sandbox.update({ networkPolicy }) applies to new connections only; already-open HTTP/1.1 and HTTP/2 connections continue injecting the previous secret until closed.",
    });

    if (!grant.expired) {
      record(map, {
        conformanceId: "SCB-7.4",
        code: "persistent_fork_secret_residency",
        severity: "high",
        confidentiality: "degraded",
        grantId,
        message:
          "Lowered secrets reside in Vercel-held persistent sandbox networkPolicy configuration and are copied by Sandbox.fork() unless overridden at fork creation; sandbox.update() also writes running-session and next-session config non-atomically.",
      });
    }

    // Placeholder-mode (match-headers) degradations.
    if (grant.mode === "placeholder") {
      const hasAuthorizationPlacement = grant.bindings.some((b) =>
        b.slots.some((s) => s.placementKind === "authorization"),
      );
      if (hasAuthorizationPlacement) {
        record(map, {
          conformanceId: "SCB-01",
          code: "scheme_casing_normalized",
          severity: "warning",
          confidentiality: "preserved",
          grantId,
          message:
            "Static transform.headers matches scheme case-insensitively but normalizes outbound Authorization scheme casing (e.g. lowercase bearer becomes Bearer) rather than echoing client casing.",
        });
      }

      record(map, {
        conformanceId: "SCB-04",
        code: "cross_host_misbound_no_403",
        severity: "warning",
        confidentiality: "preserved",
        grantId,
        message:
          "Secret confinement is preserved by construction (cross-host placeholder replay never triggers substitution), but 403 scb_placeholder_misbound is not emitted; route through a forwardURL polyfill or native scb.core for loud 403 rejection.",
      });

      record(map, {
        conformanceId: "SCB-05",
        code: "wrong_slot_misbound_no_403",
        severity: "warning",
        confidentiality: "preserved",
        grantId,
        message:
          "Secret confinement is preserved by construction (wrong-slot placeholder replay never triggers substitution), but 403 scb_placeholder_misbound is not emitted; route through a forwardURL polyfill or native scb.core for loud 403 rejection.",
      });

      record(map, {
        conformanceId: "SCB-06",
        code: "plaintext_http_no_403",
        severity: "warning",
        confidentiality: "preserved",
        grantId,
        message:
          "Live @vercel/sandbox@5.1.0 probes confirmed plaintext port 80 connections to rule-bearing hosts reset (ECONNRESET) without substituting secrets, rather than returning 403 scb_plaintext_refused.",
      });

      record(map, {
        conformanceId: "SCB-12",
        code: "duplicate_slot_no_400",
        severity: "warning",
        confidentiality: "preserved",
        grantId,
        message:
          "Declarative NetworkPolicy does not emit 400 scb_duplicate_slot on duplicate authentication headers; the v5 proxy replaces all occurrences atomically via Header.Set.",
      });
    }

    // Per-endpoint L7 allow-rule path canonicalization degradation (also emit
    // when an unguarded grant is composed behind outer path-scoped response
    // denials that v5 matches on raw, uncanonicalized paths).
    let emittedPathDegradation = false;
    for (const endpoint of grant.endpoints) {
      if (endpoint.allowRules.length > 0) {
        emittedPathDegradation = true;
        record(map, {
          conformanceId: "SCB-16",
          code: "raw_path_no_canonicalization",
          severity: "high",
          confidentiality: "degraded",
          grantId,
          message:
            "Path globs on @vercel/sandbox@5.1.0 are advisory against adversarial guest code: double slashes (//), %2e%2e, %2f, and backslashes bypass path matchers. Only host and HTTP method are hard boundaries on NetworkPolicy.",
        });
      }
    }
    if (!emittedPathDegradation && hasOuterPathDenyRules && !grant.expired) {
      record(map, {
        conformanceId: "SCB-16",
        code: "raw_path_no_canonicalization",
        severity: "high",
        confidentiality: "degraded",
        grantId,
        message:
          "Outer basePolicy path-scoped response rules on @vercel/sandbox@5.1.0 match raw paths without canonicalization; double slashes (//), %2e%2e, %2f, or backslashes can bypass outer path denials and still reach SCB credential transforms.",
      });
    }
  }

  for (const tombstone of tombstones) {
    if (tombstone.reason === "expired") {
      record(map, {
        conformanceId: "SCB-08",
        code: "ttl_expiry_timer_based",
        severity: "high",
        confidentiality: "degraded",
        grantId: tombstone.grantId,
        message:
          "TTL cutoff relies on control-plane reconciliation calling sandbox.update({ networkPolicy }); updates apply to new connections only and do not expire already-open HTTP/1.1 or HTTP/2 connections. Rely on upstream token TTL or sandbox.stop() for hard cutoff.",
      });
    } else {
      record(map, {
        conformanceId: "SCB-09",
        code: "revocation_policy_rewrite",
        severity: "high",
        confidentiality: "degraded",
        grantId: tombstone.grantId,
        message:
          "sandbox.update({ networkPolicy }) does not close or re-evaluate open HTTP/1.1 or HTTP/2 connections; revoking a compromised grant requires sandbox.stop() or revoking the token upstream.",
      });
    }
  }

  return [...map.values()]
    .sort((a, b) => {
      const byId = asciiCompare(a.conformanceId, b.conformanceId);
      return byId !== 0 ? byId : asciiCompare(a.code, b.code);
    })
    .map((item) => ({
      conformanceId: item.conformanceId,
      code: item.code,
      severity: item.severity,
      confidentiality: item.confidentiality,
      grantIds: [...item.grantIds].sort(asciiCompare),
      message: item.message,
    }));
}
