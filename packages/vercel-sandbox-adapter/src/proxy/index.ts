// Public entry point for `@scb/vercel-sandbox-adapter/proxy` (RFC 0002).

export {
  createVercelSandboxFetchHandler,
  createVercelSandboxNodeHandler,
} from "./handler.ts";
export { createSandboxOidcVerifier } from "./oidc.ts";
export {
  createInMemorySessionGrantStore,
  formatSessionKey,
  openSessionState,
  sealSessionState,
} from "./store.ts";
export {
  UpstreamSsrfBlockedError,
  createNodeHttpsUpstreamTransport,
  isBlockedUpstreamIp,
  scrubInboundResponseHeaders,
  scrubOutboundHeaders,
} from "./upstream.ts";
export type {
  AuthorizeMatchedRequestContext,
  AuthorizeMatchedRequestDecision,
  AuthorizeMatchedRequestHook,
  InMemorySessionGrantStore,
  OidcVerifierOptions,
  OidcVerifyResult,
  SandboxOidcVerifier,
  ScbMatchedGrantMetadata,
  ScbMutableSessionGrantStore,
  ScbRawHeader,
  ScbSandboxSessionKey,
  ScbSessionGrantStore,
  ScbSessionState,
  ScbSessionTombstone,
  SessionEncryptionKeyInput,
  SessionEncryptionKeyRing,
  SessionMutationResult,
  UnknownSessionPolicy,
  UpstreamNodeRequest,
  UpstreamNodeResponse,
  UpstreamNodeTransport,
  VercelSandboxFetchHandler,
  VercelSandboxFetchHandlerOptions,
  VercelSandboxNodeHandler,
  VercelSandboxNodeHandlerOptions,
  VercelSandboxProxyCommonOptions,
  VerifiedSandboxOidcClaims,
} from "./types.ts";
