# terraform is only used for `terraform fmt -check` on the files a change touches; no init, no providers, no cloud access.
FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e AS downloads

ARG TERRAFORM_VERSION=1.16.7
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

FROM python:3.15-slim

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir \
	--trusted-host pypi.org \
	--trusted-host files.pythonhosted.org \
	-r /app/requirements.txt

COPY --from=downloads /usr/local/bin/terraform /usr/local/bin/terraform

# recipes/default.yaml is only the default: the chart mounts operator recipes over it.
COPY app.py /app/app.py
COPY analyser /app/analyser
COPY recipes /app/recipes

ARG VERSION=dev
ARG GIT_SHA=unknown
LABEL org.opencontainers.image.version="${VERSION}" org.opencontainers.image.revision="${GIT_SHA}"
RUN printf 'version=%s\nrevision=%s\n' "${VERSION}" "${GIT_SHA}" > /app/BUILD_INFO

USER 10001
EXPOSE 8080

CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8080"]
