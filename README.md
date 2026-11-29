# Ato self-hosted Coordinator

This tree is the open-source, self-hosted Coordinator of Ato. It contains
the self-hosted distribution only; the hosted commercial service is not part
of it.

The canonical repository is ato-run/api (https://github.com/ato-run/api).

## Install

    pnpm install --frozen-lockfile

## Build

    pnpm build:selfhost      # output: dist/selfhost/

## Check

    pnpm typecheck           # tsc --noEmit over the exported sources
    pnpm test:selfhost       # builds, then runs the self-hosted suite

## Run

    node dist/selfhost/server.mjs

## Generated files

package.json and this README are generated for the export; OSS_EXPORT.json
records the source commit, the exporter version and a digest of the exported
files. With a licence configured, the tracked licence text is also copied to
LICENSE. Every other file is copied unchanged from the upstream source tree.

## License

MPL-2.0. The full license text is in LICENSE.
