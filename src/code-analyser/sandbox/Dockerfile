# Image of the OpenShell sandbox the code analyser clones into and runs its checks in (see docs/code-analyser.md, "OpenShell sandbox").
# It needs git, tar, base64 (coreutils), sh and terraform (only for `terraform fmt -check`: no init, no providers, no cloud access).
FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e AS downloads

ARG TERRAFORM_VERSION=1.9.2
ARG TARGETARCH

RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl unzip \
    && rm -rf /var/lib/apt/lists/*
RUN --mount=type=secret,id=corporate_ca \
        if [ -s /run/secrets/corporate_ca ]; then \
            cp /run/secrets/corporate_ca /usr/local/share/ca-certificates/corporate.crt \
            && update-ca-certificates; \
        fi
RUN base="https://releases.hashicorp.com/terraform/${TERRAFORM_VERSION}" \
    && curl -fL --retry 3 "${base}/terraform_${TERRAFORM_VERSION}_linux_${TARGETARCH}.zip" -o /tmp/terraform.zip \
    && curl -fL --retry 3 "${base}/terraform_${TERRAFORM_VERSION}_SHA256SUMS" -o /tmp/terraform-checksums \
    && cd /tmp \
    && grep " terraform_${TERRAFORM_VERSION}_linux_${TARGETARCH}.zip$" terraform-checksums | sed 's# terraform_.*# terraform.zip#' | sha256sum -c - \
    && unzip -q terraform.zip terraform -d /usr/local/bin \
    && chmod 0755 /usr/local/bin/terraform

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e

RUN apt-get update \
    && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY --from=downloads /usr/local/bin/terraform /usr/local/bin/terraform

# The OpenShell gateway runs the workload as uid 10001 whatever USER says, so nothing the analyser writes may be pre-created here
# (a /tmp/analyser owned by this user made git clone fail with "Permission denied"): the analyser creates its directories at run time.
RUN groupadd --gid 1500 sandbox \
    && useradd --uid 1500 --gid sandbox --create-home sandbox \
    && install -d -o sandbox -g sandbox /sandbox

WORKDIR /sandbox
USER sandbox
