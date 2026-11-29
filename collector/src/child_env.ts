// The environment a child process gets (W4-04, 2026-11-26): an explicit allowlist per engine, never the collector's own.
// A run's environment holds every connector's secrets (src/vault.ts) and may hold the collector's signing key; an engine
// that reads one provider has no business seeing another provider's token, and none sees the collector's keys.
//
// Each engine gets the process essentials below (PATH, HOME, the temporary folder, locale, and on Windows the system
// folders a program cannot start without), the proxy and CA-bundle variables a corporate network needs, and the names
// its own provider reads, given exactly or by prefix. SAGENTIX_COLLECTOR_KEY and SAGENTIX_DOCUMENTS_KEY are refused
// even when an allowlist would match them.

/** Never handed to a child, whatever the allowlist says. */
export const NEVER_FORWARDED: readonly string[] = ["SAGENTIX_COLLECTOR_KEY", "SAGENTIX_DOCUMENTS_KEY"];

/** What every engine needs to start: none of these holds a secret. */
export const RUNTIME_NAMES: readonly string[] = [
  "PATH", "HOME", "TMPDIR", "TMP", "TEMP", "USER", "LOGNAME", "LANG", "LC_ALL", "LC_CTYPE", "TZ",
  // Windows: a program started without SystemRoot cannot load its DLLs; Python needs the profile folders.
  "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "PROGRAMDATA",
];

/** Proxies and the CA bundles a TLS-inspecting proxy needs, in both spellings tools read. */
export const PROXY_NAMES: readonly string[] = [
  "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY",
  "SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE",
];

export interface Allow { names?: readonly string[]; prefixes?: readonly string[] }

/** The child's environment: the runtime and proxy names, plus the engine's own names and prefixes, and nothing else.
 *  Names match without regard to case (Windows spells it Path; curl reads https_proxy), prefixes as written. */
export function childEnv(env: NodeJS.ProcessEnv, allow: Allow = {}): NodeJS.ProcessEnv {
  const names = new Set([...RUNTIME_NAMES, ...PROXY_NAMES, ...(allow.names ?? [])].map((n) => n.toUpperCase()));
  const prefixes = allow.prefixes ?? [];
  const out: NodeJS.ProcessEnv = {};
  for (const [k, v] of Object.entries(env)) {
    const K = k.toUpperCase();
    if (v === undefined || NEVER_FORWARDED.includes(K)) continue;
    if (names.has(K) || prefixes.some((p) => k.startsWith(p))) out[k] = v;
  }
  return out;
}
