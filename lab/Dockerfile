# Reproducible OQS lab image: OpenSSL 3 + oqs-provider from Open Quantum Safe.
# Digest pins the multi-arch `openquantumsafe/oqs-ossl3:latest` index retrieved 2026-12-20.
FROM openquantumsafe/oqs-ossl3@sha256:fbb6e06842a2ba2bce0721ebb5ffe62c909ce8443382fd9a102c8381b2d1b3f7

LABEL org.opencontainers.image.title="pqc-oqs-lab" \
      org.opencontainers.image.description="Hands-on NIST PQC lab using Open Quantum Safe and OpenSSL 3" \
      org.opencontainers.image.source="https://github.com/saiyellanki/pqc-oqs-lab" \
      org.opencontainers.image.licenses="Apache-2.0"

WORKDIR /opt/pqc-lab
COPY lab/scripts /opt/pqc-lab/scripts
COPY lab/openssl-oqs.cnf /opt/pqc-lab/openssl-oqs.cnf
# The upstream OQS image is Alpine with BusyBox ash and no bash.
RUN apk add --no-cache bash \
    && chmod +x /opt/pqc-lab/scripts/*.sh

ENV PQC_LAB_ROOT=/opt/pqc-lab \
    PQC_LAB_ARTIFACTS=/opt/pqc-lab/artifacts

WORKDIR /opt/pqc-lab
CMD ["bash", "/opt/pqc-lab/scripts/run-all.sh"]
