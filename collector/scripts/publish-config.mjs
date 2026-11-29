// The npm `publishConfig` of the staged package (W4-02, 2026-11-26; used by scripts/stage-package.mjs).
//
// Provenance is switched on only where npm can sign it: a GitHub Actions run (trusted publishing over OIDC) from a PUBLIC
// source repository, which the release workflow states with PACKAGE_SOURCE_PUBLIC=true. npm: "Provenance generation is
// not supported for private repositories, even when publishing public packages", and with trusted publishing from
// GitHub Actions "npm automatically generates and publishes provenance attestations" [npm Docs, "Trusted publishing for
// npm packages", fetched 2026-11-26: https://docs.npmjs.com/trusted-publishers]. A build on a laptop or in the private
// tree therefore stages `provenance: false`, so the hand publish (collector/RELEASING.md, npm step 2) needs no flag.
export function publishConfig(env = process.env) {
  const provenance = env.GITHUB_ACTIONS === "true" && env.PACKAGE_SOURCE_PUBLIC === "true";
  return { access: "public", provenance };
}
