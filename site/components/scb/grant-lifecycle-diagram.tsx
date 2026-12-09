import { ArrowDown, RefreshCw, ShieldAlert, ShieldCheck, Trash2 } from "lucide-react";

export const GrantLifecycleDiagram = () => (
  <div className="not-prose @container my-6 border border-gray-alpha-400 bg-background-100 leading-normal">
    {/* Header bar */}
    <div className="grid grid-cols-1 items-center gap-2 border-b border-gray-alpha-300 bg-background-200 px-4 py-2 font-mono text-[11px] leading-4 @[520px]:grid-cols-[minmax(0,1fr)_auto]">
      <span className="font-semibold tracking-wider text-gray-1000 uppercase">
        Grant Lifecycle &amp; Tombstone State Machine
      </span>
      <span className="whitespace-nowrap text-gray-900">spec §7.1 · §7.3</span>
    </div>

    <div className="p-5">
      {/* Entry pill */}
      <div className="flex flex-col items-center">
        <div className="inline-flex items-center gap-2 border border-gray-alpha-300 bg-background-200 px-3 py-1 font-mono text-[11px] leading-4 text-gray-900">
          <span className="size-2 bg-gray-1000" />
          <span>admit(ResolvedProxyGrant)</span>
        </div>
        <div className="flex flex-col items-center py-1 text-gray-700">
          <span className="h-3 w-px bg-gray-alpha-500" />
          <ArrowDown className="size-3.5 -mt-1" />
        </div>
      </div>

      {/* State 01: ACTIVE + in-place rotation */}
      <div className="mx-auto max-w-xl border border-green-400 bg-green-100 p-4">
        <div className="grid grid-cols-1 items-center gap-2 @[480px]:grid-cols-[minmax(0,1fr)_auto]">
          <div className="flex items-center gap-2">
            <span className="inline-flex size-5 shrink-0 items-center justify-center bg-green-200 text-green-900">
              <ShieldCheck className="size-3.5" />
            </span>
            <div>
              <div className="font-mono text-xs leading-4 font-semibold tracking-wider text-green-1000 uppercase">
                Active
              </div>
              <div className="font-mono text-[11px] leading-4 text-gray-900">
                Secret held in proxy RAM · requests substituted on wire
              </div>
            </div>
          </div>

          {/* Self-loop: in-place rotation */}
          <div className="inline-flex w-fit items-center gap-1.5 border border-green-400 bg-background-100 px-2.5 py-1 font-mono text-[10px] leading-4 text-green-900">
            <RefreshCw className="size-3 shrink-0" />
            <span>Rotate in place (SCB-10)</span>
          </div>
        </div>
      </div>

      {/* Orthogonal fork connectors */}
      <div className="mx-auto grid max-w-xl grid-cols-2">
        <div className="flex flex-col items-center">
          <div className="h-3 w-full border-r border-gray-alpha-400" />
          <div className="h-3 w-1/2 self-end border-t border-l border-gray-alpha-400" />
          <ArrowDown className="-mt-1 size-3.5 text-gray-700" />
        </div>
        <div className="flex flex-col items-center">
          <div className="h-3 w-full" />
          <div className="h-3 w-1/2 self-start border-t border-r border-gray-alpha-400" />
          <ArrowDown className="-mt-1 size-3.5 text-gray-700" />
        </div>
      </div>

      {/* State 02: EXPIRED vs REVOKED */}
      <div className="mx-auto grid max-w-xl grid-cols-1 gap-3 @[500px]:grid-cols-2">
        <div className="flex flex-col justify-between border border-amber-400 bg-amber-100 p-3.5">
          <div>
            <div className="flex items-center justify-between gap-2">
              <span className="font-mono text-xs leading-4 font-semibold tracking-wider text-amber-1000 uppercase">
                Expired
              </span>
              <span className="bg-amber-200 px-1.5 py-0.5 font-mono text-[10px] leading-4 text-amber-1000">
                SCB-08
              </span>
            </div>
            <p className="mt-1.5 font-mono text-[11px] leading-4 text-gray-900">
              clock &gt;= expires_at
            </p>
          </div>
          <div className="mt-2.5 border-t border-dashed border-amber-400 pt-2 font-mono text-[10px] leading-4 text-amber-900">
            ↑ Explicit re-grant with fresh TTL returns to Active
          </div>
        </div>

        <div className="flex flex-col justify-between border border-red-400 bg-red-100 p-3.5">
          <div>
            <div className="flex items-center justify-between gap-2">
              <span className="font-mono text-xs leading-4 font-semibold tracking-wider text-red-1000 uppercase">
                Revoked
              </span>
              <span className="bg-red-200 px-1.5 py-0.5 font-mono text-[10px] leading-4 text-red-1000">
                SCB-09
              </span>
            </div>
            <p className="mt-1.5 font-mono text-[11px] leading-4 text-gray-900">
              revoke_grant / removed from set_grants
            </p>
          </div>
          <div className="mt-2.5 border-t border-dashed border-red-400 pt-2 font-mono text-[10px] leading-4 text-red-900">
            Synchronous teardown before control ACK
          </div>
        </div>
      </div>

      {/* Convergence bar: zeroize & retire */}
      <div className="mx-auto flex max-w-xl flex-col items-center">
        <div className="grid w-full grid-cols-2">
          <div className="h-3 w-1/2 justify-self-end border-b border-l border-gray-alpha-400" />
          <div className="h-3 w-1/2 justify-self-start border-r border-b border-gray-alpha-400" />
        </div>
        <span className="h-2.5 w-px bg-gray-alpha-400" />
        <div className="w-full border border-dashed border-gray-alpha-400 bg-background-200 px-3.5 py-2 text-center font-mono text-[11px] leading-4 text-gray-1000">
          Zeroize secret bytes in RAM · retire open HTTP/1.1 keep-alive &amp; HTTP/2 streams
        </div>
        <span className="h-2.5 w-px bg-gray-alpha-400" />
        <ArrowDown className="-mt-1 size-3.5 text-gray-700" />
      </div>

      {/* State 03: TOMBSTONED */}
      <div className="mx-auto max-w-xl border border-gray-alpha-400 bg-background-200 p-4">
        <div className="grid grid-cols-1 items-start gap-2 @[480px]:grid-cols-[minmax(0,1fr)_auto]">
          <div className="flex items-start gap-2.5">
            <span className="mt-0.5 inline-flex size-5 shrink-0 items-center justify-center bg-gray-alpha-200 text-gray-1000">
              <ShieldAlert className="size-3.5" />
            </span>
            <div>
              <div className="font-mono text-xs leading-4 font-semibold tracking-wider text-gray-1000 uppercase">
                Tombstoned
              </div>
              <p className="mt-1 font-mono text-[11px] leading-4 text-pretty text-gray-900">
                Placeholder retained in S.known_placeholders (sandbox lifetime or &gt;= 15 min).
                Late replays on inspected hosts fail closed explicitly.
              </p>
            </div>
          </div>
          <div className="flex flex-wrap gap-1 font-mono text-[10px] leading-4">
            <span className="bg-red-200 px-1.5 py-0.5 whitespace-nowrap text-red-1000">
              403 scb_grant_expired
            </span>
            <span className="bg-red-200 px-1.5 py-0.5 whitespace-nowrap text-red-1000">
              403 scb_grant_revoked
            </span>
          </div>
        </div>
      </div>

      {/* Terminal teardown */}
      <div className="flex flex-col items-center">
        <span className="h-3 w-px bg-gray-alpha-400" />
        <ArrowDown className="-mt-1 size-3.5 text-gray-700" />
        <div className="mt-0.5 inline-flex items-center gap-1.5 border border-gray-alpha-300 bg-background-100 px-3 py-1 font-mono text-[11px] leading-4 text-gray-900">
          <Trash2 className="size-3 shrink-0" />
          <span>Sandbox destroyed · state cleared</span>
        </div>
      </div>
    </div>
  </div>
);
