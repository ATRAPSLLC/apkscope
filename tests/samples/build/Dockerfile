# syntax=docker/dockerfile:1
#
# The tools every fixture under tests/samples/ is built and listed with. Nothing
# here is installed on the host: `run.sh` builds this image on first use (the
# tag is a digest of this file, so an edit makes a new image) and runs
# `build.sh` in it with this directory mounted read-only and tests/samples/
# mounted for the outputs.
#
# Every download is pinned by sha256. The Android tools come from Google's SDK
# repository (https://dl.google.com/android/repository/repository2-3.xml, which
# lists the sha1 checked once when these pins were taken on 2026-11-30): they
# are current releases, unlike Debian's android-sdk packages, so aapt2,
# dexdump and apksigner read today's formats.
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update -qq \
    && apt-get install -y -qq --no-install-recommends \
        default-jdk-headless python3 curl ca-certificates unzip zip \
        gcc libc6-dev binutils \
        gcc-aarch64-linux-gnu gcc-arm-linux-gnueabihf \
        libc6-dev-arm64-cross libc6-dev-armhf-cross \
    && rm -rf /var/lib/apt/lists/*

# Android SDK build-tools 37: aapt, aapt2, apksigner, d8 (with R8), dexdump, zipalign.
ARG BUILD_TOOLS_SHA256=01af179347cbcd9c208b7f8171f7b21f6dd1d2f85bcd15e88caa51d5d7b86060
RUN curl -sSfL -o /tmp/bt.zip https://dl.google.com/android/repository/build-tools_r37_linux.zip \
    && echo "${BUILD_TOOLS_SHA256}  /tmp/bt.zip" | sha256sum -c - \
    && mkdir -p /opt/sdk/build-tools \
    && unzip -q -d /opt/sdk/build-tools /tmp/bt.zip \
    && mv /opt/sdk/build-tools/android-37.0 /opt/sdk/build-tools/37.0 \
    && rm /tmp/bt.zip

# Android 16 (API 36) platform: android.jar for aapt2 link and javac.
ARG PLATFORM_SHA256=37607369a28c5b640b3a7998868d45898ebcb777565a0e85f9acf36f29631d2e
RUN curl -sSfL -o /tmp/pf.zip https://dl.google.com/android/repository/platform-36_r02.zip \
    && echo "${PLATFORM_SHA256}  /tmp/pf.zip" | sha256sum -c - \
    && mkdir -p /opt/sdk/platforms \
    && unzip -q -d /opt/sdk/platforms /tmp/pf.zip \
    && test -f /opt/sdk/platforms/android-36/android.jar \
    && rm /tmp/pf.zip

# bundletool 1.18.3: AAB, APKS and their listings.
ARG BUNDLETOOL_SHA256=a099cfa1543f55593bc2ed16a70a7c67fe54b1747bb7301f37fdfd6d91028e29
RUN curl -sSfL -o /opt/bundletool.jar \
        https://github.com/google/bundletool/releases/download/1.18.3/bundletool-all-1.18.3.jar \
    && echo "${BUNDLETOOL_SHA256}  /opt/bundletool.jar" | sha256sum -c -

# Kotlin compiler 2.4.21: Kotlin fixtures with kotlin.Metadata.
ARG KOTLINC_SHA256=7cc140e76daf416a0424a5557f99afd7ca89ebd463ea1101261e3e01c33e75cd
RUN curl -sSfL -o /tmp/kc.zip \
        https://github.com/JetBrains/kotlin/releases/download/v2.4.21/kotlin-compiler-2.4.21.zip \
    && echo "${KOTLINC_SHA256}  /tmp/kc.zip" | sha256sum -c - \
    && unzip -q -d /opt /tmp/kc.zip \
    && rm /tmp/kc.zip

ENV ANDROID_HOME=/opt/sdk
ENV PATH=/opt/sdk/build-tools/37.0:/opt/kotlinc/bin:$PATH
