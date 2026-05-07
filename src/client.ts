/**
 * Browser-side surface — re-export of @sendoracloud/sdk-web.
 *
 * Use this from client components (Next.js `"use client"`, Remix
 * islands, SvelteKit `+page.svelte`) so you can install ONE package
 * and reach for analytics / feature flags / surveys / in-app
 * messaging / chatbot / auth-from-the-browser without a separate
 * `import "@sendoracloud/sdk-web"` line.
 *
 * Why a re-export instead of a bundle: sdk-web is a peerDependency
 * here. Tree-shaking deduplicates it across both packages and
 * versions evolve independently. Matches Supabase
 * `@supabase/ssr` ↔ `@supabase/supabase-js` topology.
 *
 * IMPORTANT: never import from this subpath in middleware.ts or
 * RSC server code — sdk-web reaches for `window`, `localStorage`,
 * `document`. Use `./middleware` and `./server` for those layers.
 */

export {
  SendoraCloud,
  Analytics,
  FeatureFlags,
  Surveys,
  InAppMessaging,
  Chatbot,
  Consent,
  Auth,
  EmailAlreadyTakenError,
  AuthError,
  ValidationError,
  sanitizeHtml,
  safeUrl,
} from "@sendoracloud/sdk-web";

export type {
  AuthUser,
  AuthTokens,
  SendoraConfig,
  IdentifyOptions,
  TrackEvent,
  UserTraits,
  FlagValue,
  SurveyConfig,
  SurveyQuestion,
  InAppMessage,
} from "@sendoracloud/sdk-web";
