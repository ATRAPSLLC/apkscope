# syntax=docker/dockerfile:1
#
# The .NET for Android SDKs the assembly store fixtures are built with: .NET 8,
# 9, 10 and 11 side by side, each with its Android workload, and the Android
# SDK packages their builds need. `../run.sh dotnet` builds this image on first
# use (the tag is a digest of this file) and runs `build.sh` beside it.
#
# Every download is pinned by sha256. The .NET SDKs come from Microsoft's
# release metadata (https://builds.dotnet.microsoft.com/dotnet/release-metadata/
# <channel>/releases.json, whose sha512 was checked once when these pins were
# taken on 2026-11-30: the 2026-11-10 releases). The Android packages come from
# Google's SDK repository (repository2-3.xml, sha1 checked the same way). The
# Android workloads, and the packages a build restores, come from nuget.org
# through its v2 feed (/opt/nuget/NuGet.Config), at the versions each SDK
# band resolves; build.sh records them (`dotnet workload list`) beside the
# fixtures.
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update -qq \
    && apt-get install -y -qq --no-install-recommends \
        default-jdk-headless curl ca-certificates unzip libicu76 python3 \
    && rm -rf /var/lib/apt/lists/*

# .NET SDKs 8.0.428, 9.0.321, 10.0.404 and 11.0.100, in one root.
ENV DOTNET_ROOT=/opt/dotnet \
    DOTNET_CLI_TELEMETRY_OPTOUT=1 \
    DOTNET_NOLOGO=1 \
    DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1 \
    DOTNET_GENERATE_ASPNET_CERTIFICATE=0
RUN set -e; mkdir -p /opt/dotnet; \
    for p in \
        "8.0.428 6f8b64ef9644b11bcab6748ebfec088d2ae4868df26204bb2354c3ada0f09cbe" \
        "9.0.321 67f2b75c347b0fda115fa6c0d72f6ba4e05b9e96824ccc5ce835879a3f053875" \
        "10.0.404 c0610757a818fde4b960d27a0ac421f273068a05dc5ec7abafc01dbf84e9cb4d" \
        "11.0.100 6fdb8822f47ccdba28f507dcd5d92e632d5b99cd27908d6838f0cc575be33baf"; do \
        set -- $p; \
        curl -sSfL -o /tmp/sdk.tgz "https://builds.dotnet.microsoft.com/dotnet/Sdk/$1/dotnet-sdk-$1-linux-x64.tar.gz"; \
        echo "$2  /tmp/sdk.tgz" | sha256sum -c -; \
        tar -xzf /tmp/sdk.tgz -C /opt/dotnet; \
        rm /tmp/sdk.tgz; \
    done
ENV PATH=/opt/dotnet:$PATH

# Android SDK: build-tools 34, 35 and 36, platforms 34, 35, 36 and 36.1.
ENV ANDROID_HOME=/opt/android
RUN set -e; mkdir -p /opt/android/build-tools /opt/android/platforms; \
    for p in \
        "build-tools_r34-linux.zip e858c4b60069d0431051b225d384413b1643e1289b00a4825aed347f25bd510f build-tools android-14 34.0.0" \
        "build-tools_r35_linux.zip bd3a4966912eb8b30ed0d00b0cda6b6543b949d5ffe00bea54c04c81e1561d88 build-tools android-15 35.0.0" \
        "build-tools_r36_linux.zip 5d9ac77fb6ff43d9da518a337b4fcf8f9097113df531d99ccefe80ef7ce8250b build-tools android-16 36.0.0" \
        "platform-34-ext7_r03.zip 16fdb74c55e59ae3ef52def135aec713508467bd56d7dabcd8c9be31fa8b20f3 platforms android-34 android-34" \
        "platform-35_r02.zip 0988cacad01b38a18a47bac14a0695f246bc76c1b06c0eeb8eb0dc825ab0c8e0 platforms android-35 android-35" \
        "platform-36_r02.zip 37607369a28c5b640b3a7998868d45898ebcb777565a0e85f9acf36f29631d2e platforms android-36 android-36" \
        "platform-36.1_r01.zip 265e9aa7d8db6abe7ad1696085d5d62784b341084c625de46db530970b1e806d platforms android-36.1 android-36.1"; do \
        set -- $p; \
        curl -sSfL -o /tmp/p.zip "https://dl.google.com/android/repository/$1"; \
        echo "$2  /tmp/p.zip" | sha256sum -c -; \
        rm -rf /tmp/unz; mkdir /tmp/unz; unzip -q -d /tmp/unz /tmp/p.zip; \
        mv "/tmp/unz/$(ls /tmp/unz)" "/opt/android/$3/$5"; \
        rm -rf /tmp/p.zip /tmp/unz; \
    done; \
    ls /opt/android/build-tools /opt/android/platforms

# The NuGet source of the workloads and of every restore.
RUN mkdir -p /opt/nuget && printf '%s\n' \
    '<?xml version="1.0" encoding="utf-8"?>' \
    '<configuration>' \
    '  <packageSources>' \
    '    <clear />' \
    '    <add key="nuget.org" value="https://www.nuget.org/api/v2/" protocolVersion="2" />' \
    '  </packageSources>' \
    '</configuration>' >/opt/nuget/NuGet.Config

# The Android workload of each SDK band, selected by a global.json.
RUN set -e; for v in 8.0.428 9.0.321 10.0.404 11.0.100; do \
        mkdir -p "/tmp/w/$v"; cd "/tmp/w/$v"; \
        printf '{"sdk":{"version":"%s","rollForward":"disable"}}' "$v" > global.json; \
        dotnet workload install android --configfile /opt/nuget/NuGet.Config; \
        dotnet workload list; \
    done; \
    rm -rf /tmp/w /root/.nuget /root/.local /tmp/NuGetScratch* \
    && chmod -R a+rX /opt/dotnet

# Android SDK platform-tools 37.0.3: the workloads take a directory as an
# Android SDK only when it holds platform-tools/adb.
RUN curl -sSfL -o /tmp/pt.zip https://dl.google.com/android/repository/platform-tools_r37.0.3-linux.zip \
    && echo "214548146cadb2ca3508143d8a1d4be4c59de5bb837253e3ede89ed74cf450d1  /tmp/pt.zip" | sha256sum -c - \
    && unzip -q -d /opt/android /tmp/pt.zip \
    && test -x /opt/android/platform-tools/adb \
    && rm /tmp/pt.zip

# Android 17 (API 37.0) platform: .NET 11 targets it.
RUN curl -sSfL -o /tmp/pf.zip https://dl.google.com/android/repository/platform-37.0_r02.zip \
    && echo "840b23e827f96e64aea4c89a1194aac3dc5f6bad37edb231c5c795d890330e8d  /tmp/pf.zip" | sha256sum -c - \
    && unzip -q -d /opt/android/platforms /tmp/pf.zip \
    && test -f /opt/android/platforms/android-37.0/android.jar \
    && rm /tmp/pf.zip
