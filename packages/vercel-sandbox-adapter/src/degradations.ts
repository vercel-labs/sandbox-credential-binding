// Explicit SCB v0.1 conformance degradation catalog for NetworkPolicy lowering.
// Kept separate from rule emission so a reviewer can inspect every degraded
// conformance invariant (SCB-04..SCB-16) and its exact trigger condition in one place.

import { asciiCompare, type NormalizedGrant } from "./normalize.ts";
import type { LoweringConfig } from "./target.ts";
import type { LoweredDegradation } from "./types.ts";

type DegradationBucket = {
  conformanceId: string;
  code: string;
  severity: "warning" | "high";
  grantIds: Set<string>;
  message: string;
};

function record(
  map: Map<string, DegradationBucket>,
  entry: {
    conformanceId: string;
    code: string;
    severity: "warning" | "high";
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
    grantIds: new Set([entry.grantId]),
    message: entry.message,
  });
}

/**
 * Computes the deterministic degradation report for a batch of lowered grants
 * under `config`, sorted by `(conformanceId, code)` with sorted `grantIds`.
 */
export function collectDegradations(
  grants: readonly NormalizedGrant[],
  config: LoweringConfig,
): LoweredDegradation[] {
  const map = new Map<string, DegradationBucket>();
  const partialMisbound =
    config.emitMisboundDenyRules && config.capabilities.responseRules;

  for (const grant of grants) {
    const grantId = grant.grantId;

    // Universal declarative NetworkPolicy degradations.
    record(map, {
      conformanceId: "SCB-07",
      code: "sni_host_reconciliation_unverified",
      severity: "warning",
      grantId,
      message:
        "Declarative NetworkPolicy delegates TLS SNI vs. HTTP Host reconciliation (scb_authority_mismatch) to the host proxy.",
    });
    if (grant.expiresAt !== null) {
      record(map, {
        conformanceId: "SCB-08",
        code: "ttl_expiry_timer_based",
        severity: "high",
        grantId,
        message:
          "TTL cutoff relies on host control-plane timers calling updateNetworkPolicy; mid-connection per-request expiry on open keep-alive sockets is not guaranteed natively.",
      });
    }
    record(map, {
      conformanceId: "SCB-09",
      code: "revocation_policy_rewrite",
      severity: "warning",
      grantId,
      message:
        "Grant revocation requires updating NetworkPolicy from the control plane; synchronous keep-alive teardown and long-lived tombstones are not guaranteed natively.",
    });
    record(map, {
      conformanceId: "SCB-10",
      code: "rotation_policy_rewrite",
      severity: "warning",
      grantId,
      message:
        "In-place secret rotation requires rewriting NetworkPolicy from the control plane rather than atomic per-grant proxy state swap.",
    });

    // Placeholder-mode degradations (match-headers vs ambient).
    if (grant.mode === "placeholder") {
      if (grant.dispatch === "match-headers") {
        record(map, {
          conformanceId: "SCB-04",
          code: partialMisbound
            ? "cross_host_misbound_partial"
            : "cross_host_misbound_unverified",
          severity: partialMisbound ? "warning" : "high",
          grantId,
          message: partialMisbound
            ? "Cross-host placeholder replay is blocked with 403 scb_placeholder_misbound on other bound hosts for known inspected headers, but unbound hosts are not enforced."
            : "Cross-host placeholder replay to another inspected host is not rejected with 403 scb_placeholder_misbound (though the secret is not substituted).",
        });
        record(map, {
          conformanceId: "SCB-05",
          code: partialMisbound
            ? "wrong_slot_misbound_partial"
            : "wrong_slot_misbound_unverified",
          severity: partialMisbound ? "warning" : "high",
          grantId,
          message: partialMisbound
            ? "Wrong-slot placeholder replay is blocked with 403 scb_placeholder_misbound for known inspected headers on bound hosts, but undeclared headers and query slots are not enforced."
            : "Placeholder presented in an undeclared slot on a bound host is not rejected with 403 scb_placeholder_misbound (though the secret is not substituted).",
        });
      } else {
        record(map, {
          conformanceId: "SCB-04",
          code: "ambient_no_cross_host_check",
          severity: "high",
          grantId,
          message:
            "Ambient lowering stamps headers unconditionally and does not reject cross-host placeholder replay with 403 scb_placeholder_misbound.",
        });
        record(map, {
          conformanceId: "SCB-05",
          code: "ambient_no_wrong_slot_check",
          severity: "high",
          grantId,
          message:
            "Ambient lowering stamps headers unconditionally and does not reject wrong-slot placeholder replay with 403 scb_placeholder_misbound.",
        });
        record(map, {
          conformanceId: "SCB-14",
          code: "ambient_no_multi_grant_dispatch",
          severity: "high",
          grantId,
          message:
            "Ambient lowering cannot dispatch multiple grants on overlapping (host, header slot).",
        });
        record(map, {
          conformanceId: "SCB-15",
          code: "ambient_stamps_unauthenticated",
          severity: "high",
          grantId,
          message:
            "Ambient lowering attaches credentials to all matching requests on the host, including unauthenticated requests without a placeholder.",
        });
      }

      record(map, {
        conformanceId: "SCB-06",
        code: "plaintext_http_unverified",
        severity: "high",
        grantId,
        message:
          "Declarative NetworkPolicy does not enforce 403 scb_plaintext_refused on plaintext HTTP requests carrying a placeholder.",
      });
      record(map, {
        conformanceId: "SCB-12",
        code: "duplicate_slot_unverified",
        severity: "high",
        grantId,
        message:
          "Declarative NetworkPolicy cannot guarantee 400 scb_duplicate_slot rejection on duplicate authentication headers.",
      });
    }

    // Per-endpoint L7 rule degradations.
    for (const endpoint of grant.endpoints) {
      if (endpoint.hasRules) {
        record(map, {
          conformanceId: "SCB-16",
          code: "raw_path_no_canonicalization",
          severity: "high",
          grantId,
          message:
            "NetworkPolicy path matchers evaluate raw paths and do not guarantee SCB §6.3 canonicalization (dot-segment removal, %2e%2e decoding, or %2f/backslash 400 scb_malformed_path rejection).",
        });
      }
      if (
        grant.dispatch === "match-headers" &&
        !config.capabilities.responseRules &&
        endpoint.allowRules.length > 0
      ) {
        record(map, {
          conformanceId: "SCB-15",
          code: "allow_only_no_403_catchall",
          severity: "warning",
          grantId,
          message:
            "Target vercel-sandbox-v2 lacks response rules; placeholder-bearing requests outside allow rules skip substitution rather than returning 403 scb_endpoint_denied.",
        });
      }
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
      grantIds: [...item.grantIds].sort(asciiCompare),
      message: item.message,
    }));
}
