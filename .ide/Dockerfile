# CNB cloud dev environment for urprotect.
# Base is the official .NET SDK image pinned to the exact version global.json
# requires (8.0.424, rollForward disabled). The image is multi-arch; on an
# arm64 node (see .cnb.yml runner.tags) the arm64 variant is used, so dotnet,
# the native toolchain and the produced AArch64 binaries all run natively.
FROM mcr.microsoft.com/dotnet/sdk:8.0.424

# Toolchain the repo's scripts and native builds expect
# (scripts/package-release.sh and scripts/install-runtime-musl-toolchain.sh
# check for: dotnet file git make python3 readelf sha256sum tar, plus gcc/ar/ld/sudo),
# plus openssh-server so local VS Code / Cursor / JetBrains can use Remote-SSH,
# and bubblewrap for the real-sample matrix's isolated execution
# (scripts/run-isolated-real-sample.py, which CI installs separately).
RUN apt-get update \
  && apt-get install -y --no-install-recommends \
    build-essential \
    binutils \
    bubblewrap \
    file \
    git \
    wget \
    unzip \
    curl \
    ca-certificates \
    python3 \
    python3-pip \
    sudo \
    openssh-server \
  && rm -rf /var/lib/apt/lists/*

# code-server in the image -> CNB starts the dev environment in
# single-container mode (recommended). Extensions: CNB welcome + YAML.
# Note: ms-dotnettools.csharp is deliberately NOT installed here — Microsoft
# does not publish it to the Open VSX registry that code-server uses, so the
# install fails and takes the whole image build down with it. For C# support,
# install it from inside the IDE, or use Rider via JetBrains Gateway.
RUN curl -fsSL https://code-server.dev/install.sh | sh \
  && code-server --install-extension cnbcool.cnb-welcome \
  && code-server --install-extension redhat.vscode-yaml \
  && echo done

ENV LANG=C.UTF-8
ENV LANGUAGE=C.UTF-8

# The SDK puts dotnet in /usr/share/dotnet, which is only on PATH via the
# image's ENV. Shells that run with a sanitized environment (e.g. CNB stage
# scripts) miss it, so link dotnet into the default PATH as well.
RUN ln -sf /usr/share/dotnet/dotnet /usr/local/bin/dotnet
