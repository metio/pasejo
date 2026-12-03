# SPDX-FileCopyrightText: The pasejo Authors
# SPDX-License-Identifier: 0BSD

# Builds a statically linked musl binary of one workspace package with
# dev/build-static.sh, the way the server and bridge images build theirs. The
# CLI's musl release archives come from here. Build from the repository root:
#   podman build --file dev/static.Containerfile --platform linux/arm64 \
#     --build-arg PACKAGE=pasejo --output type=local,dest=out .
# The builder runs on the build machine's platform and cross-compiles to the
# target platform, so no emulation is needed.
FROM --platform=$BUILDPLATFORM docker.io/library/rust:1.100.0-trixie@sha256:e84068000361bf3d4a5ba2b7647f62893528b1eb9f847d7a23b493f5ce8ea254 AS build
ARG TARGETARCH
ARG PACKAGE=pasejo
WORKDIR /src
COPY . .
RUN mkdir /out && dev/build-static.sh "${PACKAGE}" "${TARGETARCH}" "/out/${PACKAGE}"

FROM scratch
COPY --from=build /out/ /
