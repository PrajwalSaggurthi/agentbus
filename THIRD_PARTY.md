# Third-party code

## Shipped in the binary

### Redoc 2.5.4

- What: the interactive API reference served at `/docs`.
- Where: `api/viewer/redoc.standalone.js`, the file `bundles/redoc.standalone.js` from the npm
  package `redoc@2.5.4` (published 2026-09-10), unchanged. npm tarball sha1
  `c2b77b368800f56f69d43697d0fc45738fd8f466`; bundle sha256
  `dcaf76612bc4a3fbcc923a8966dee2f6146a5f32e5ce1b6f02dd60cbbf89500b`.
- Source: https://github.com/Redocly/redoc
- License: MIT, Copyright (c) 2015-present, Rebilly, Inc. Full text: `api/viewer/REDOC_LICENSE`.
- The bundle includes other open-source packages. Their notices are in
  `api/viewer/redoc.standalone.js.LICENSE.txt`, shipped with the bundle by Redoc. They are under the
  MIT license (React, classnames, Stickyfill, perfect-scrollbar, mark.js and others), except
  DOMPurify 3.4.13, which is under the Apache License 2.0 and the Mozilla Public License 2.0.

To update it, replace the three files in `api/viewer/` from a newer `redoc` release, update this
entry, and run the tests: `api/docs_test.go` checks that `/docs` serves the file in the repository.

### kin-openapi v0.152.0

- What: builds the OpenAPI description served at `/api/v0/openapi.json` when the service starts
  (`api/spec.go`, with its `openapi3gen` package). Tests also load and validate that description and
  check real responses against it.
- Source: https://github.com/getkin/kin-openapi
- License: MIT.
- It brings, also in the binary: `github.com/santhosh-tekuri/jsonschema/v6` (Apache 2.0),
  `github.com/go-openapi/jsonpointer` and `github.com/go-openapi/swag/jsonname` (Apache 2.0),
  `github.com/oasdiff/yaml` and `github.com/oasdiff/yaml3` (MIT and Apache 2.0). Tests alone use
  `github.com/gorilla/mux` (BSD 3-Clause).

### BurntSushi/toml v1.5.0

- What: reads `permissions.toml` in the data folder at the start of every turn
  (`run/permissions.go`), with the line of a parse error for the reply.
- Source: https://github.com/BurntSushi/toml
- License: MIT, Copyright (c) 2013 TOML authors.

### mvdan.cc/sh v3.14.1

- What: parses each shell command a model asks to run, so the gateway's guard can match every
  simple command in it against `forbid` (`gateway/command.go`, its `syntax` package only).
- Source: https://github.com/mvdan/sh
- License: BSD 3-Clause, Copyright (c) 2016, Daniel Martí.

### golang.org/x/sys v0.50.0

- What: system calls the standard library does not offer: overlay mounts and file clones
  (`isolation/`, `connector/`), user namespaces (`cmd/agentbus`), the network jail (`netjail/`),
  the process table on macOS (`run/`), and the terminal a subscription's login runs in
  (`credentials/pty*.go`).
- Source: https://go.googlesource.com/sys
- License: BSD 3-Clause, Copyright 2009 The Go Authors.

### golang.org/x/text v0.44.0

- What: Unicode normalization (`unicode/norm`), so two spellings of one file name, composed and
  decomposed, compare as the disk takes them (`workspace/samename.go`). It was already in the
  binary through kin-openapi; 0.6.8 uses it directly. Its full case folding (`cases`) is used
  there too. 0.7.1 took v0.39.0, which fixes an endless loop in `unicode/norm` on invalid UTF-8
  (GO-2026-5970) and, built with Go 1.27, uses Unicode 17.0.0 tables in place of 15.0.0. 0.7.2
  takes v0.44.0.
- Source: https://go.googlesource.com/text
- License: BSD 3-Clause, Copyright 2009 The Go Authors.

### klauspost/compress v1.20.5

- What: decodes zstd request and reply bodies so the gateway can read them (`gateway/gateway.go`,
  `decode`). codex-cli sends its requests zstd-compressed. Only `zstd` is used, which brings in
  `fse`, `huff0`, `zstd/internal/xxhash` and `internal/*`. 0.7.1 takes v1.20.5, which fixes a
  panic on crafted zstd input (GO-2026-6865, GHSA-fpmh-frq8-7rj8).
- Source: https://github.com/klauspost/compress
- License: BSD 3-Clause, Copyright (c) 2012 The Go Authors and (c) 2019 Klaus Post;
  `internal/snapref` BSD 3-Clause, Copyright (c) 2011 The Snappy-Go Authors. The module's
  `gzhttp` (Apache 2.0) and `s2/cmd` parts (MIT) are not in the binary.

### gopkg.in/yaml.v3 v3.0.1

- What: reads a package, a YAML file of the registry repository (`packages/packages.go`), into
  nodes AgentBus checks itself, so each refusal names its field. It was in `go.mod` for
  tests; 0.7.0 ships it.
- Source: https://github.com/go-yaml/yaml
- License: MIT (the parts ported from libyaml, Copyright (c) 2006-2011 Kirill Simonov) and Apache
  2.0 (the rest, Copyright 2011-2016 Canonical Ltd.).

### modelcontextprotocol/go-sdk v1.9.1

- What: the MCP client control uses to call an integration's MCP server, such as GitHub's, with the
  integration's secret (`integration/edge.go`). The official Go SDK of the Model Context Protocol.
- Source: https://github.com/modelcontextprotocol/go-sdk
- License: MIT, moving to Apache 2.0 for new contributions (its `LICENSE` says which parts are under
  which).
- It brings, also in the binary: `github.com/google/jsonschema-go` (MIT), `github.com/segmentio/encoding`
  and `github.com/segmentio/asm` (MIT), `github.com/yosida95/uritemplate/v3` (BSD 3-Clause),
  `golang.org/x/oauth2`, `golang.org/x/sync` and `golang.org/x/time` (BSD 3-Clause). Together they add
  about 1.8 MB to the stripped binary (21.7 MB to 23.5 MB, measured 2026-12-21, linux/arm64).

## Shipped beside the binary

Not in the binary. The release tarball and the Homebrew formula carry them in
`libexec/agentbus-tools/<bundle>`, beside `bin/agentbus`: AgentBus's tools bundle, in a folder
named by the bundle's own number. Paths below are inside that folder. `tools/pack-tools.sh`
builds the bundle for each platform from `wall/tools.lock`, which pins each source by its sha256
and each unpacked bundle by `wall.Sum`; `agentbus` is built with the same lock and refuses a bundle
that does not match it. A person installs none of them. Each one's licence text ships inside the
bundle, in the tool's own folder.

### Node.js 22.23.5

- What: runs srt (below), the wall around a Copy turn's processes. srt is a Node.js program and
  needs 22.12 or later; shipping it means no person installs Node.js for AgentBus.
- Where: `node/bin/node` and `node/LICENSE`, taken unchanged from the
  official builds `node-v22.23.5-<os>-<arch>.tar.gz` on nodejs.org, by the sha256 in its
  `SHASUMS256.txt` (listed in `wall/tools.lock`). The macOS builds keep the Node.js project's
  signature. Never put on PATH.
- Source: https://github.com/nodejs/node
- License: MIT, Copyright Node.js contributors. `node/LICENSE` also holds the licences of what
  Node.js carries (V8, libuv, OpenSSL, ICU and others).

### sandbox-runtime (srt) 0.0.83

- What: the wall around a turn's processes (`wall/`): Seatbelt on macOS, bwrap and seccomp on
  Linux. The runner probes it and reports it; from 0.6.9 a Copy turn runs inside it.
- Where: `srt`, made by `npm ci --ignore-scripts --no-bin-links` from
  `packaging/srt/package-lock.json`, so each package is the exact version and hash listed there.
  The npm package `@anthropic-ai/sandbox-runtime@0.0.83`, integrity
  `sha512-yEusORnVJrNseF/9fvjVYyk6tr79/aFbIB3T/X8p2puLZdaaiGNeYN50v0CE+1DT70v7XuzKOAnTivh1f5cksA==`.
  It carries its own prebuilt `apply-seccomp` for Linux (`vendor/seccomp/{x64,arm64}`).
- Source: https://github.com/anthropics/sandbox-runtime
- License: Apache 2.0. Its LICENSE ships in its package folder; it has no NOTICE file.
- On Linux it runs bwrap, socat and ripgrep, which the Linux bundles carry (below).
- It brings: `zod` 3.25.76 (MIT), `commander` 12.1.0 (MIT), `@pondwader/socks5-server` 1.0.10
  (MIT), and `node-forge` 1.4.4 (BSD 3-Clause or GPL 2.0; used under BSD 3-Clause). Each one's
  LICENSE ships in its package folder.

### git 2.56.1

- What: the git that a copy's private repo and its checkpoints run (`isolation/`), so a runner
  needs no git of its own for them. The close of a git worktree an older version made, and the git
  an agent runs, use your git. Never put on PATH.
- Where: `git/libexec/git-core/git` and `git/COPYING`. The program is taken unchanged from GitHub
  Desktop's builds of git, `dugite-native-v2.56.1-238326e-<macOS|ubuntu>-<arch>.tar.gz` from the
  dugite-native release v2.56.1, by the sha256 published beside each (listed in
  `wall/tools.lock`). `COPYING` is git's, at the tag v2.56.1.
- Source: https://github.com/git/git (tag v2.56.1); the builds: https://github.com/desktop/dugite-native
- License: GPL 2.0 only. A separate program that AgentBus runs; nothing of it is linked into
  AgentBus.
- Corresponding source: each release publishes `git-2.56.1.tar.xz` (kernel.org's, unchanged) and
  `dugite-native-v2.56.1-build-scripts.tar.gz` (the scripts that build the program; its git is
  upstream's v2.56.1 commit, with no patch). See "Source of the GPL and LGPL tools" below.

### ripgrep 16.0.0 (Linux)

- What: srt reads a copy's files with it on Linux, to find what it must deny inside the copy.
- Where: `rg/rg`, with `rg/COPYING`, `rg/LICENSE-MIT` and `rg/UNLICENSE`, taken unchanged from
  the upstream static builds `ripgrep-16.0.0-<x86_64|aarch64>-unknown-linux-musl.tar.gz`, by the
  sha256 published beside each.
- Source: https://github.com/BurntSushi/ripgrep
- License: MIT or Unlicense, at your choice.

### bubblewrap 0.11.0 (Linux)

- What: builds the wall on Linux (srt runs it). 0.11 refuses a user namespace inside the wall
  (`--disable-userns`), so Docker and ssh-agent stay open in Copy.
- Where: `bwrap/bwrap` and `bwrap/COPYING`, built static (musl, libcap) by `tools/linux-tools.sh`
  from `bubblewrap-0.11.0.tar.xz` of its release, in the Alpine image the lock pins, with no
  changes to its source.
- Source: https://github.com/containers/bubblewrap (release v0.11.0)
- License: LGPL 2.0 or later. Built in: libcap 2.78, BSD 3-Clause or GPL 2.0 (used under
  BSD 3-Clause), its text in `bwrap/libcap.License`; and musl 1.2.5, MIT, in
  `bwrap/musl.COPYRIGHT`. A separate program that AgentBus runs.

### socat 1.8.1.3 (Linux)

- What: carries srt's sockets between the wall and the runner on Linux.
- Where: `socat/socat` and `socat/COPYING`, built static (musl) by `tools/linux-tools.sh` from
  `socat-1.8.1.3.tar.gz`, with no OpenSSL, readline or libwrap and no changes to its source.
- Source: http://www.dest-unreach.org/socat/ (socat-1.8.1.3.tar.gz)
- License: GPL 2.0. Built in: musl 1.2.5, MIT, in `socat/musl.COPYRIGHT`. A separate program
  that AgentBus runs.
- Corresponding source: each release publishes `socat-1.8.1.3.tar.gz` and our build script. See
  below.

### Source of the GPL and LGPL tools

git (GPL 2.0), socat (GPL 2.0) and bubblewrap (LGPL 2.0 or later) are in the bundles as programs.
For each release, the corresponding source is published as assets of that GitHub release, beside
the archives, and covered by its `checksums.txt`:

| Tool | Version | Licence | Asset |
|---|---|---|---|
| git | 2.56.1 | GPL 2.0 | `git-2.56.1.tar.xz`, and the build scripts `dugite-native-v2.56.1-build-scripts.tar.gz` |
| socat | 1.8.1.3 | GPL 2.0 | `socat-1.8.1.3.tar.gz` |
| bubblewrap | 0.11.0 | LGPL 2.0 or later | `bubblewrap-0.11.0.tar.xz` |

None of the three carries a change of ours. The scripts that build the bundles are also an asset,
`agentbus_<version>_tools-build.tar.gz`: `tools/pack-tools.sh`, `tools/linux-tools.sh` (the
compile of socat and bubblewrap in the pinned Alpine image), `wall/tools.lock` and
`wall/licenses/`. Every source file is pinned by its sha256 in `wall/tools.lock`, and
`tools/pack-tools.sh` refuses one that does not match. The same files are at the upstream
addresses in the lock. musl's licence text is kept in this repository, in
`wall/licenses/musl-COPYRIGHT-1.2.5`, and checked against its sha256 in the lock too.

Written offer: for three years after you received a release, we will send you the complete
corresponding source of its GPL and LGPL tools, on request. Open an issue at
https://github.com/staysup/agentbus/issues naming the release.

Other code in the bundles: libcap 2.78 (BSD 3-Clause or GPL 2.0, used under BSD 3-Clause) and
musl 1.2.5 (MIT) are linked into the static bwrap and socat; ripgrep (MIT or Unlicense), Node.js
(MIT) and srt (Apache 2.0) are not copyleft. node-forge's BSD or GPL choice is taken as BSD.

How others do it: Debian ships a source package for each binary package, the upstream tarball plus
its own build files, and we publish the same pair; Homebrew's bottles carry no source, only a
formula that names the upstream tarball and its sha256.

To update a tool, change its pin (`packaging/srt/package.json` and `npm install
--package-lock-only` there, with `wall.Version`; or the Node.js version and its `source` lines in
`wall/tools.lock`; or the version and `source` lines of git, ripgrep, bubblewrap or socat there),
raise `bundle` in the lock, run `tools/pack-tools.sh -print` and put its four lines in the lock,
update this entry, and run a live probe. A Linux bundle is built with docker. `TestWallPinAgrees` and package wall's
start check that the srt versions agree.
