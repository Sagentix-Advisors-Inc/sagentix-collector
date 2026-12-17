# Sagentix collector runner: Node 24 for the collector, Python 3.13 for Prowler, ScubaGoggles and Checkov, Cinc
# Auditor with MITRE's DISA STIG profiles, and the Go engines whose JSON the collector reads (Trivy, Gitleaks,
# OpenSSF Scorecard, OPA, Kubescape), built here from their release tags with a current Go toolchain.
#
#   docker build -f collector/runner/Dockerfile -t sagentix-collector-runner .     (from the repository root)
#
# The build context is the repository root, cut down by Dockerfile.dockerignore beside this file (BuildKit
# reads it instead of the root .dockerignore). No secret is baked in: credentials and the signing key
# arrive as environment variables at `docker run` time.
# Builds for linux/amd64 and linux/arm64 (TARGETARCH); any other architecture stops the build.

# The three base images, each pinned to its multi-platform index digest so a rebuild gets the same bytes. The tag stays
# for the reader; Docker resolves the digest alone. Debian's security fixes arrive by moving a digest, never by an
# `apt-get upgrade` inside the build: `update_engines.py bases` reads each tag's current digest from Docker Hub and
# rewrites these lines (engine-updates.yml on every engine update, engine-module-fixes.yml weekly).
ARG NODE_IMAGE=node:24-bookworm-slim@sha256:115c0283a4266dd3efe6c0cd3841738842d8fd66fb8b4fd2eebbaee2ff7d27b8
ARG PYTHON_IMAGE=python:3.13-slim-bookworm@sha256:f0fa218d5b06f9b9235024fa061cde2cb141f726de52134471053d2d9b5324a3
ARG FETCH_IMAGE=debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
ARG PROWLER_VERSION=5.52.0

# Go and the engines built from source (Stéphane, 2026-10-26: "build those tools yourself with a current go version -
# and of course find a way to keep everything up to date - less tools the better and less weaknesses the better").
# The projects' release binaries were built with older Go and older modules: Trivy's scan of the 2026-10-26 image
# found 304 medium-or-worse advisories in them, 170 in Go's standard library. Each engine is fetched at the commit its
# release tag points at (the build fails if the tag has moved), built with the Go below, and its modules raised to the
# floors in go-module-fixes.txt. update_engines.py moves a version and its commit together; Go moves the day a new
# patch release is out, since Go's point releases are its security releases.
# Go: https://go.dev/dl/?mode=json (the sha256 of each linux archive), checked 2026-10-26.
ARG GO_VERSION=1.27.5
ARG GO_SHA256_AMD64=174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91
ARG GO_SHA256_ARM64=6646f0fca41f88090aef3ebbfc2b93a80b33c329f16f8a140302809eea0ebbdb
# https://github.com/aquasecurity/trivy/releases/tag/v0.76.2
ARG TRIVY_VERSION=0.76.2
ARG TRIVY_COMMIT=3f6334d223b52188324af3b9923b4249cd206652
# https://github.com/gitleaks/gitleaks/releases/tag/v8.30.1
ARG GITLEAKS_VERSION=8.30.1
ARG GITLEAKS_COMMIT=83d9cd684c87d95d656c1458ef04895a7f1cbd8e
# https://github.com/ossf/scorecard/releases/tag/v5.7.0
ARG SCORECARD_VERSION=5.7.0
ARG SCORECARD_COMMIT=d7552fb3cdc05e9f6426177d3328887304fce554
# https://github.com/open-policy-agent/opa/releases/tag/v1.22.4
# ScubaGoggles 1.0.1 asks for OPA v1.18.2 or later (docs/installation/OPA.md at tag v1.0.1).
ARG OPA_VERSION=1.22.4
ARG OPA_COMMIT=ba39415db4b3c90cd68942a74b3cc2223ec2b23c
# https://github.com/kubescape/kubescape/releases/tag/v4.0.16
ARG KUBESCAPE_VERSION=4.0.16
ARG KUBESCAPE_COMMIT=d0ea07bcd9d7ab1640dcd6527d0e68a34f10da0e
# ScubaGoggles from PyPI; the SHA-256 is the wheel digest in https://pypi.org/pypi/scubagoggles/1.0.1/json. The wheel
# installs from python-locks/scubagoggles.txt, and the build fails unless that lock carries this digest (SCUBAGOGGLES_WHEEL_URL
# names the file update_engines.py checked).
ARG SCUBAGOGGLES_VERSION=1.0.1
ARG SCUBAGOGGLES_WHEEL_URL=https://files.pythonhosted.org/packages/6e/23/9cacc45e30c1253e235f372468505330aaef16c0cc5d1559b0d34e5606c2/scubagoggles-1.0.1-py3-none-any.whl
ARG SCUBAGOGGLES_WHEEL_SHA256=0fcbbc73f2c646fb6b01ec8a1a068954684a6022d0a7a32b3b21bba9f408bdc9
# Kubescape's controls, read offline (--use-artifacts-from /opt/kubescape/artifacts), never fetched at scan time.
# https://github.com/kubescape/regolibrary/releases/download/v2.0.38/checksums.txt
ARG REGOLIBRARY_VERSION=2.0.38
ARG REGOLIBRARY_NSA_SHA256=80e23ca99be3e5bb0f80d968b32ae27b7dada39f9b12b9e3abffea8680ac7737
ARG REGOLIBRARY_MITRE_SHA256=66ede046cacd778b80b1afd6432288b7cb5ba44f10b6dd39f99c31f5093315f9
ARG REGOLIBRARY_ATTACK_TRACKS_SHA256=80f3db3161aee990a8bab7fa0261576123fb7acf9654c595e7a47bdab339a6bb
ARG REGOLIBRARY_CONFIG_INPUTS_SHA256=6b78fae941db97d00780898da40581168303985e6dae0c74799f2c0a6ff5a8b6
ARG REGOLIBRARY_EXCEPTIONS_SHA256=d0b662af82db3fd6b2d8a242e1c7a46f47941ac7c298c2525481f817d928ddc3
# Checkov from PyPI; the SHA-256 is the wheel digest in https://pypi.org/pypi/checkov/3.3.29/json, held against
# python-locks/checkov.txt the same way.
ARG CHECKOV_VERSION=3.3.29
ARG CHECKOV_WHEEL_URL=https://files.pythonhosted.org/packages/63/4a/26ecbf2abac34993b7dba06379c6b8a03f078323856a917ed47370610a67/checkov-3.3.29-py3-none-any.whl
ARG CHECKOV_WHEEL_SHA256=9a8b3918788faf8e18b181d826d284744b22b9d99c53cf1b67a2e84f0596796f
# Cinc Auditor (Apache-2.0 community build of Chef InSpec; never Chef's EULA binary), Debian 12 package. Each SHA-256
# is the one Cinc's omnitruck lists: https://omnitruck.cinc.sh/stable/cinc-auditor/metadata?p=debian&pv=12&m=x86_64&v=7.2.1
# (and m=aarch64), matched on 2026-10-15 against the downloaded package.
ARG CINC_AUDITOR_VERSION=7.2.1
ARG CINC_AUDITOR_SHA256_AMD64=7bdb16945ddbd5781ce8367a4eb5072af3f4fcc0c5c7a1639dad1c3831bcb9d4
ARG CINC_AUDITOR_SHA256_ARM64=d23e46096cd5c9208d79b805e46cf7077d01d39f79f456b0cacdd37746c37ed4
# MITRE SAF DISA STIG profiles: GitHub's tarball of each release tag (https://codeload.github.com/mitre/<repo>/tar.gz/refs/tags/<tag>).
# MITRE publishes no checksum, so the SHA-256 is of that tarball, pinned with the tag's commit in
# apps/sos-app/scripts/build_stig_catalog.py, which builds the catalogues from the same bytes.
ARG STIG_RHEL9_TAG=v2.7.2
ARG STIG_RHEL9_SHA256=99742c20780a4fa267ff7e4827647a3877509d2a7bda19db7d3aa925ddb676a2
ARG STIG_RHEL8_TAG=v2.7.1
ARG STIG_RHEL8_SHA256=e4c63c518087e2241fbdc26b3af69340f4376eb50879ef02a65afe0633924032
ARG STIG_UBUNTU2204_TAG=v2.7.2
ARG STIG_UBUNTU2204_SHA256=7697c7a66fd2ce72fdbc83a75430de9641d157151de2a7ee7cfb87552292637f
ARG STIG_UBUNTU2404_TAG=v1.4.2
ARG STIG_UBUNTU2404_SHA256=3de5186a59b33b27d5e0422a9e5255cb6c88f86be3eb3d7497c20803bbdae873
ARG STIG_AL2023_TAG=v1.3.2
ARG STIG_AL2023_SHA256=d01638c133c93de1e4e55d15b810f94ff9c30aa2c14760467748846e1d37aff0

FROM ${NODE_IMAGE} AS node
WORKDIR /opt/sagentix/collector
COPY collector/package.json collector/package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts && npm cache clean --force
# The image is public: its catalogues carry no control mappings, and the OPA policies stay out (Sagentix, 2026-10-17).
COPY collector/scripts/public-catalogue.mjs /tmp/public-catalogue.mjs
COPY apps/sos-app/src/data/checks /tmp/checks
RUN node /tmp/public-catalogue.mjs /tmp/checks /opt/sagentix/catalogue

# The Go engines, built on the build machine's own architecture for TARGETARCH (Go cross-compiles; CGO is off).
FROM --platform=$BUILDPLATFORM ${FETCH_IMAGE} AS gobuild
ARG BUILDARCH TARGETARCH
ARG GO_VERSION GO_SHA256_AMD64 GO_SHA256_ARM64
SHELL ["/bin/bash", "-o", "pipefail", "-euc"]
# hadolint ignore=DL3008
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl git \
    && rm -rf /var/lib/apt/lists/*
RUN case "${TARGETARCH}" in amd64|arm64) ;; *) echo "unsupported TARGETARCH '${TARGETARCH}'" >&2; exit 1 ;; esac \
    && if [ "${BUILDARCH}" = amd64 ]; then s="${GO_SHA256_AMD64}"; else s="${GO_SHA256_ARM64}"; fi \
    && f="go${GO_VERSION}.linux-${BUILDARCH}.tar.gz" \
    && curl -fsSL --proto =https --tlsv1.2 --retry 3 -o "/tmp/$f" "https://go.dev/dl/$f" \
    && echo "$s  /tmp/$f" | sha256sum -c - && tar -xzf "/tmp/$f" -C /usr/local && rm "/tmp/$f"
# GOTOOLCHAIN=local: a go.mod asking for a newer Go fails the build instead of downloading one.
ENV PATH=/usr/local/go/bin:/root/go/bin:$PATH GOTOOLCHAIN=local GOFLAGS=-mod=mod TARGETARCH=${TARGETARCH}
COPY collector/runner/build_go_engine.sh /usr/local/bin/build_go_engine.sh
COPY collector/runner/go-module-fixes.txt /fixes/go-module-fixes.txt
# Each project's own release flags: goreleaser.yml (Trivy, Gitleaks, Scorecard, Kubescape) or the Makefile (OPA).
ARG TRIVY_VERSION TRIVY_COMMIT
RUN --mount=type=cache,target=/root/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    build_go_engine.sh trivy aquasecurity/trivy "${TRIVY_COMMIT}" "v${TRIVY_VERSION}" ./cmd/trivy "" \
      "-X github.com/aquasecurity/trivy/pkg/version/app.ver=${TRIVY_VERSION}"
ARG GITLEAKS_VERSION GITLEAKS_COMMIT
RUN --mount=type=cache,target=/root/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    build_go_engine.sh gitleaks gitleaks/gitleaks "${GITLEAKS_COMMIT}" "v${GITLEAKS_VERSION}" . gore2regex \
      "-X=github.com/zricethezav/gitleaks/v8/version.Version=${GITLEAKS_VERSION}"
ARG SCORECARD_VERSION SCORECARD_COMMIT
RUN --mount=type=cache,target=/root/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    build_go_engine.sh scorecard ossf/scorecard "${SCORECARD_COMMIT}" "v${SCORECARD_VERSION}" . netgo \
      "-X sigs.k8s.io/release-utils/version.gitVersion=v${SCORECARD_VERSION} -X sigs.k8s.io/release-utils/version.gitCommit=${SCORECARD_COMMIT} -X sigs.k8s.io/release-utils/version.gitTreeState=clean"
ARG OPA_VERSION OPA_COMMIT
RUN --mount=type=cache,target=/root/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    build_go_engine.sh opa open-policy-agent/opa "${OPA_COMMIT}" "v${OPA_VERSION}" . opa_wasm ""
ARG KUBESCAPE_VERSION KUBESCAPE_COMMIT
RUN --mount=type=cache,target=/root/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    build_go_engine.sh kubescape kubescape/kubescape "${KUBESCAPE_COMMIT}" "v${KUBESCAPE_VERSION}" . "" \
      "-X main.version=v${KUBESCAPE_VERSION} -X main.commit=${KUBESCAPE_COMMIT}"

# Fetch each pinned asset, check its SHA-256 (a mismatch fails the build).
FROM ${FETCH_IMAGE} AS engines
ARG REGOLIBRARY_VERSION REGOLIBRARY_NSA_SHA256 REGOLIBRARY_MITRE_SHA256 REGOLIBRARY_ATTACK_TRACKS_SHA256
ARG REGOLIBRARY_CONFIG_INPUTS_SHA256 REGOLIBRARY_EXCEPTIONS_SHA256
SHELL ["/bin/bash", "-o", "pipefail", "-euc"]
# hadolint ignore=DL3008
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /dl
ENV CURL="curl -fsSL --proto =https --tlsv1.2 --retry 3"
# regolibrary: the NSA and MITRE frameworks, attack tracks, default control inputs and exceptions (same for both architectures)
RUN mkdir -p /out/kubescape \
    && for a in "nsa:${REGOLIBRARY_NSA_SHA256}" "mitre:${REGOLIBRARY_MITRE_SHA256}" "attack_tracks:${REGOLIBRARY_ATTACK_TRACKS_SHA256}" \
                "default_config_inputs:${REGOLIBRARY_CONFIG_INPUTS_SHA256}" "exceptions:${REGOLIBRARY_EXCEPTIONS_SHA256}"; do \
         n="${a%%:*}"; ${CURL} -o "/out/kubescape/$n" "https://github.com/kubescape/regolibrary/releases/download/v${REGOLIBRARY_VERSION}/$n"; \
         echo "${a#*:}  /out/kubescape/$n" | sha256sum -c -; \
       done

# Cinc Auditor and the STIG profiles. Each profile is archived here with its one dependency (MITRE's
# inspec-profile-resources, fetched by git at the commit its inspec.yml pins), so a scan never fetches anything.
FROM ${FETCH_IMAGE} AS stig
ARG TARGETARCH
ARG CINC_AUDITOR_VERSION CINC_AUDITOR_SHA256_AMD64 CINC_AUDITOR_SHA256_ARM64
ARG STIG_RHEL9_TAG STIG_RHEL9_SHA256 STIG_RHEL8_TAG STIG_RHEL8_SHA256 STIG_UBUNTU2204_TAG STIG_UBUNTU2204_SHA256
ARG STIG_UBUNTU2404_TAG STIG_UBUNTU2404_SHA256 STIG_AL2023_TAG STIG_AL2023_SHA256
SHELL ["/bin/bash", "-o", "pipefail", "-euc"]
# hadolint ignore=DL3008
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl git \
    && rm -rf /var/lib/apt/lists/*
ENV CURL="curl -fsSL --proto =https --tlsv1.2 --retry 3"
RUN if [ "${TARGETARCH}" = amd64 ]; then s="${CINC_AUDITOR_SHA256_AMD64}"; else s="${CINC_AUDITOR_SHA256_ARM64}"; fi \
    && f="cinc-auditor_${CINC_AUDITOR_VERSION}-1_${TARGETARCH}.deb" && mkdir -p /out/stig /out/licenses \
    && ${CURL} -o "/out/$f" "https://packages.cinc.sh/files/stable/cinc-auditor/${CINC_AUDITOR_VERSION}/debian/12/$f" \
    && echo "$s  /out/$f" | sha256sum -c - && mv "/out/$f" /out/cinc-auditor.deb && dpkg -i /out/cinc-auditor.deb
WORKDIR /p
RUN for p in "rhel9:redhat-enterprise-linux-9-stig-baseline:${STIG_RHEL9_TAG}:${STIG_RHEL9_SHA256}" \
             "rhel8:redhat-enterprise-linux-8-stig-baseline:${STIG_RHEL8_TAG}:${STIG_RHEL8_SHA256}" \
             "ubuntu2204:canonical-ubuntu-22.04-lts-stig-baseline:${STIG_UBUNTU2204_TAG}:${STIG_UBUNTU2204_SHA256}" \
             "ubuntu2404:canonical-ubuntu-24.04-lts-stig-baseline:${STIG_UBUNTU2404_TAG}:${STIG_UBUNTU2404_SHA256}" \
             "al2023:amazon-linux-2023-stig-baseline:${STIG_AL2023_TAG}:${STIG_AL2023_SHA256}"; do \
         IFS=: read -r key repo tag sha <<< "$p"; \
         ${CURL} -o "$key.tar.gz" "https://codeload.github.com/mitre/$repo/tar.gz/refs/tags/$tag"; \
         echo "$sha  $key.tar.gz" | sha256sum -c -; \
         mkdir "$key" && tar -xzf "$key.tar.gz" -C "$key" --strip-components 1; \
         cinc-auditor archive "$key" --output "/out/stig/$key.tar.gz" --overwrite; \
         mkdir "/out/licenses/mitre-stig-$key" && cp "$key/LICENSE.md" "$key/NOTICE.md" "/out/licenses/mitre-stig-$key/"; \
       done \
    && cp /opt/cinc-auditor/LICENSE /out/licenses/cinc-auditor.LICENSE

# The three Python environments, built on the target architecture from the hash-pinned locks in python-locks/
# (lock_python.py writes them; python-fixes.txt's floors are already resolved in). pip installs with --require-hashes and
# --no-deps, so a file whose digest is not in the lock, or a dependency the lock does not name, stops the build. A dozen
# of Prowler's dependencies ship only a source archive, and zstd has no linux/arm64 wheel for Python 3.13: they build
# here with --no-build-isolation against build.txt's hash-pinned setuptools, and gcc never reaches the final image.
FROM ${PYTHON_IMAGE} AS python
ARG PROWLER_VERSION SCUBAGOGGLES_VERSION SCUBAGOGGLES_WHEEL_SHA256 CHECKOV_VERSION CHECKOV_WHEEL_SHA256
SHELL ["/bin/bash", "-o", "pipefail", "-euc"]
# hadolint ignore=DL3008
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev \
    && rm -rf /var/lib/apt/lists/*
COPY collector/runner/python-locks/ /locks/
# The locks must name the versions and wheel digests pinned above (update_engines.py moves both together).
RUN grep -q "^prowler==${PROWLER_VERSION} " /locks/prowler.txt \
    && grep -q "^scubagoggles==${SCUBAGOGGLES_VERSION} " /locks/scubagoggles.txt \
    && grep -q -- "--hash=sha256:${SCUBAGOGGLES_WHEEL_SHA256}" /locks/scubagoggles.txt \
    && grep -q "^checkov==${CHECKOV_VERSION} " /locks/checkov.txt \
    && grep -q -- "--hash=sha256:${CHECKOV_WHEEL_SHA256}" /locks/checkov.txt
# Each engine in its own virtual environment, so ScubaGoggles' Google client libraries and Checkov's pins never move
# Prowler's. pip check must pass in each; then pip leaves it (nothing runs pip at scan time, and pip vendors its own
# older urllib3, msgpack and setuptools: pip 26.2.2's vendor.txt, Trivy 2026-10-26).
RUN for env in prowler scubagoggles checkov; do \
      python -m venv "/opt/$env" && pip="/opt/$env/bin/python -m pip" \
      && $pip install --no-cache-dir --require-hashes --no-deps -r /locks/build.txt \
      && $pip install --no-cache-dir --require-hashes --no-deps --no-build-isolation -r "/locks/$env.txt" \
      && { grep -q '^setuptools==' "/locks/$env.txt" || $pip uninstall --yes --quiet setuptools; } \
      && $pip check && $pip uninstall --yes --quiet pip || exit 1; \
    done

FROM ${PYTHON_IMAGE}
# One exception to "fixes arrive by moving a digest" (Stéphane, 2026-11-29, collector 0.5.3): Debian published fixes for
# PAM (CVE-2025-6020, CVE-2024-22365), zstd (CVE-2026-124851) and zlib (CVE-2026-85091, CVE-2026-27171) before
# python:3.13-slim-bookworm was rebuilt, so the image gate failed with every digest current. These named packages only
# are raised to bookworm-security's versions. Remove this RUN once `update_engines.py bases` moves PYTHON_IMAGE to a
# digest that already carries them (Trivy then finds nothing for these packages without it).
# Same exception, collector 0.6.2 (2026-12-10): util-linux (CVE-2026-53613, CVE-2026-13595, CVE-2026-27456) and glibc
# (CVE-2026-136270, CVE-2026-115819, CVE-2026-121758) were fixed in bookworm-security while the python base was not
# rebuilt; the image gate failed with every digest current (update_engines.py bases moved only the node base).
# Same exception, collector 0.8.0 (2026-12-17): shadow-utils' login and passwd (CVE-2026-150246), fixed in
# bookworm-security as 1:4.13.1+dfsg1-0+deb12u1 while the python base was not rebuilt.
RUN apt-get update \
    && apt-get install -y --no-install-recommends --only-upgrade \
       libpam-modules libpam-modules-bin libpam-runtime libpam0g libzstd1 zlib1g \
       bsdutils libblkid1 libc-bin libc6 libmount1 libsmartcols1 libuuid1 mount util-linux util-linux-extra \
       login passwd \
    && rm -rf /var/lib/apt/lists/*
COPY --from=python /opt/prowler/ /opt/prowler/
COPY --from=python /opt/scubagoggles/ /opt/scubagoggles/
COPY --from=python /opt/checkov/ /opt/checkov/
RUN ln -s /opt/prowler/bin/prowler /usr/local/bin/prowler \
    && ln -s /opt/scubagoggles/bin/scubagoggles /usr/local/bin/scubagoggles \
    && ln -s /opt/checkov/bin/checkov /usr/local/bin/checkov \
    && prowler --version
# Cinc Auditor (into /opt/cinc-auditor) and the archived STIG profiles.
RUN --mount=type=bind,from=stig,source=/out,target=/stig dpkg -i /stig/cinc-auditor.deb
COPY --from=stig /out/stig/ /opt/sagentix/stig/
COPY --from=stig /out/licenses/ /usr/share/doc/sagentix-engines/
COPY --from=gobuild /out/bin/ /usr/local/bin/
COPY --from=gobuild /out/licenses/ /usr/share/doc/sagentix-engines/
# The base image's own pip goes too (the engines' environments left theirs in the python stage).
RUN python -m pip uninstall --yes --quiet pip \
    && rm -rf /usr/local/lib/python3.13/ensurepip/_bundled /usr/local/bin/pip /usr/local/bin/pip3*
# Kubescape reads its framework files from here; controls-inputs.json is the release's postureControlInputs.
RUN --mount=type=bind,from=engines,source=/out/kubescape,target=/rego \
    mkdir -p /opt/kubescape/artifacts \
    && cp /rego/nsa /opt/kubescape/artifacts/nsa.json && cp /rego/mitre /opt/kubescape/artifacts/mitre.json \
    && cp /rego/attack_tracks /opt/kubescape/artifacts/attack-tracks.json && cp /rego/exceptions /opt/kubescape/artifacts/exceptions.json \
    && python -c "import json,sys; json.dump(json.load(open('/rego/default_config_inputs'))['settings']['postureControlInputs'], open('/opt/kubescape/artifacts/controls-inputs.json','w'))"
# Node 24: the binary only (no npm at run time). Bookworm on both sides, so glibc and libstdc++ match.
COPY --from=node /usr/local/bin/node /usr/local/bin/node
WORKDIR /opt/sagentix
COPY --from=node /opt/sagentix/collector/node_modules collector/node_modules
COPY collector/package.json collector/package-lock.json collector/
COPY collector/src collector/src
# What the collector reads beside itself: the check catalogues (without mappings) and the FedRAMP rules (v1 push).
COPY --from=node /opt/sagentix/catalogue apps/sos-app/src/data/checks
COPY apps/sos-app/src/data/fedramp_rules.json apps/sos-app/src/data/fedramp_rules.json
COPY collector/THIRD_PARTY_NOTICES.md collector/THIRD_PARTY_NOTICES.md

# The runtime user, uid 10001, owns nothing it runs: /opt (the collector in /opt/sagentix, the engines' environments)
# and /usr/local stay root's, and the last RUN below fails the build if uid 10001 can write any file or directory there.
# It writes to /out, its one output directory (a `docker run -v <dir>:/out` mount takes its place), to its home
# (~/.cache holds Trivy's vulnerability database) and to /tmp, where the collector and the engines put scratch files.
RUN useradd --uid 10001 --create-home --shell /usr/sbin/nologin sagentix \
    && install -d -o 10001 -g 10001 -m 0700 /out
USER 10001:10001
# Trivy skips its version notice and sends no usage data to Aqua (on by default since 0.74.0). ScubaGoggles' defaults file points at the bundled OPA, so neither
# `scubagoggles setup` nor `getopa` has to download it. Kubescape skips its version check, which posts the scan
# context to version-check.ks-services.co; Checkov fetches no Prisma Cloud mapping and skips its PyPI check.
ENV HOME=/home/sagentix NODE_ENV=production PYTHONDONTWRITEBYTECODE=1 \
    TRIVY_DISABLE_TELEMETRY=true TRIVY_SKIP_VERSION_CHECK=true \
    KS_SKIP_UPDATE_CHECK=true BC_SKIP_MAPPING=TRUE CKV_SKIP_PACKAGE_UPDATE_CHECK=true
# The image has no .git: the run report and the check-in read the collector's commit from here (2026-10-28,
# apps/sos-app/docs/COLLECTOR_CHANNEL.md). The release workflow passes the mirror commit it builds.
ARG COLLECTOR_COMMIT=unknown
ENV SAGENTIX_COLLECTOR_COMMIT=${COLLECTOR_COMMIT} SAGENTIX_RUNNER=docker
RUN mkdir -p /home/sagentix/.scubagoggles \
    && printf 'scubagoggles:\n  opa_dir: /usr/local/bin\n  output_dir: ./\n  credentials: null\n' \
       > /home/sagentix/.scubagoggles/userdefaults.yaml
# Every engine answers as the runtime user, and the build fails if one does not.
RUN trivy --version && gitleaks version && scorecard version \
    && opa version \
    && scubagoggles version && kubescape version && checkov --version && cinc-auditor version \
    && for a in /opt/sagentix/stig/*.tar.gz; do tar -tzf "$a" inspec.lock >/dev/null; done \
    && /opt/scubagoggles/bin/python -c "from scubagoggles.config import UserConfig; from scubagoggles.run_rego import find_opa; print('scubagoggles uses', find_opa(UserConfig().opa_dir))" \
    && w="$(find /opt /usr/local -writable -print -quit)" && if [ -n "$w" ]; then echo "uid 10001 can write $w" >&2; exit 1; fi \
    && touch /out/.probe && rm /out/.probe
# The two folders a run writes, for a container whose root file system is read-only (deploy/aws/). Amazon ECS gives an
# empty volume to root unless the image declares the path here, and then keeps the folder's owner and mode
# (docs.aws.amazon.com/AmazonECS/latest/developerguide/bind-mounts.html, read 2026-12-14). `docker run --rm` removes them.
VOLUME ["/out", "/tmp"]
WORKDIR /opt/sagentix/collector
# An absolute path: `docker run -w /work` (the Docker google-login line sos-app generates) moves the working directory.
ENTRYPOINT ["node", "/opt/sagentix/collector/src/cli.ts"]
CMD ["--help"]
