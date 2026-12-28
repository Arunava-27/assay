# The Assay companion with real analysis tools, in a container. Build and run it with:
#   npm run companion:docker          (radare2, capa, FLOSS, Detect It Easy)
#   npm run companion:docker:ghidra   (the same, and Ghidra headless; a much larger image)
# The container listens on 0.0.0.0 inside, and is published only to 127.0.0.1 on the host. It never runs the files it is sent.
# whisper.cpp, built from source: speech to text, for audio and video tracks.
FROM ubuntu:24.04 AS whisper
ARG WHISPER=v1.7.6
RUN apt-get update && apt-get install -y --no-install-recommends build-essential cmake git ca-certificates curl \
 && git clone --depth 1 --branch ${WHISPER} https://github.com/ggml-org/whisper.cpp /src \
 && cmake -S /src -B /src/build -DGGML_NATIVE=OFF -DBUILD_SHARED_LIBS=OFF -DWHISPER_BUILD_TESTS=OFF -DCMAKE_BUILD_TYPE=Release \
 && cmake --build /src/build -j --target whisper-cli \
 && mkdir -p /opt/whisper && cp /src/build/bin/whisper-cli /opt/whisper/ \
 && curl -fsSL -o /opt/whisper/ggml-base.bin https://huggingface.co/ggerganov/whisper.cpp/resolve/main/ggml-base.bin

FROM ubuntu:24.04 AS tools
ARG R2=6.2.6 CAPA=v10.0.0 FLOSS=v3.2.0 DIE=4.0.0
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends nodejs ca-certificates curl unzip \
 && curl -fsSL -o /tmp/r2.deb "https://github.com/radareorg/radare2/releases/download/${R2}/radare2_${R2}_amd64.deb" \
 && curl -fsSL -o /tmp/die.deb "https://github.com/horsicq/DIE-engine/releases/download/${DIE}/die_${DIE}_noble_amd64.deb" \
 && apt-get install -y --no-install-recommends /tmp/r2.deb /tmp/die.deb ffmpeg \
 && curl -fsSL -o /tmp/capa.zip "https://github.com/mandiant/capa/releases/download/${CAPA}/capa-${CAPA}-linux.zip" \
 && curl -fsSL -o /tmp/floss.zip "https://github.com/mandiant/flare-floss/releases/download/${FLOSS}/floss-${FLOSS}-linux.zip" \
 && unzip -o /tmp/capa.zip -d /usr/local/bin && unzip -o /tmp/floss.zip -d /usr/local/bin && chmod 755 /usr/local/bin/capa /usr/local/bin/floss \
 && rm -rf /tmp/*.deb /tmp/*.zip /var/lib/apt/lists/*
COPY --from=whisper /opt/whisper /opt/whisper
COPY transcribe.sh /usr/local/bin/assay-transcribe
COPY assay-companion.mjs /opt/assay/
COPY ghidra/ /opt/assay/ghidra/
RUN useradd --system --create-home --shell /usr/sbin/nologin assay
USER assay
ENV ASSAY_HOST=0.0.0.0 ASSAY_PORT=7373 QT_QPA_PLATFORM=offscreen
EXPOSE 7373
CMD ["node", "/opt/assay/assay-companion.mjs"]

FROM tools AS ghidra
ARG GHIDRA=12.2 GHIDRA_DATE=20261016
USER root
# Ghidra 12 needs Java 25, newer than Ubuntu 24.04 packages, so it comes from Adoptium (Eclipse Temurin).
RUN mkdir -p /opt/java && curl -fsSL "https://api.adoptium.net/v3/binary/latest/25/ga/linux/x64/jdk/hotspot/normal/eclipse" | tar -xz -C /opt/java --strip-components=1 \
 && curl -fsSL -o /tmp/ghidra.zip "https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_${GHIDRA}_build/ghidra_${GHIDRA}_PUBLIC_${GHIDRA_DATE}.zip" \
 && unzip -q /tmp/ghidra.zip -d /opt && mv /opt/ghidra_${GHIDRA}_PUBLIC /opt/ghidra && rm -rf /tmp/ghidra.zip
USER assay
ENV GHIDRA_HOME=/opt/ghidra JAVA_HOME=/opt/java PATH=/opt/java/bin:$PATH
