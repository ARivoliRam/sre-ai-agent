FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e AS downloads

ARG TTYD_VERSION=1.7.7
ARG K9S_VERSION=0.51.0
ARG KUBECTL_VERSION=1.35.3
ARG TARGETARCH

RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl unzip \
    && rm -rf /var/lib/apt/lists/*
RUN --mount=type=secret,id=corporate_ca \
        if [ -s /run/secrets/corporate_ca ]; then \
            cp /run/secrets/corporate_ca /usr/local/share/ca-certificates/corporate.crt \
            && update-ca-certificates; \
        fi
RUN case "$TARGETARCH" in \
      amd64) ttyd_arch=x86_64 ;; \
      arm64) ttyd_arch=aarch64 ;; \
      *) exit 1 ;; \
    esac \
    && curl -fL --retry 3 "https://github.com/tsl0922/ttyd/releases/download/${TTYD_VERSION}/ttyd.${ttyd_arch}" -o "/tmp/ttyd.${ttyd_arch}" \
    && curl -fL --retry 3 "https://github.com/tsl0922/ttyd/releases/download/${TTYD_VERSION}/SHA256SUMS" -o /tmp/ttyd-checksums \
    && cd /tmp \
    && grep " ttyd.${ttyd_arch}$" ttyd-checksums | sha256sum -c - \
    && mv "ttyd.${ttyd_arch}" /usr/local/bin/ttyd \
    && curl -fL --retry 3 "https://github.com/derailed/k9s/releases/download/v${K9S_VERSION}/k9s_Linux_${TARGETARCH}.tar.gz" -o "k9s_Linux_${TARGETARCH}.tar.gz" \
    && curl -fL --retry 3 "https://github.com/derailed/k9s/releases/download/v${K9S_VERSION}/checksums.sha256" -o k9s-checksums \
    && grep " k9s_Linux_${TARGETARCH}.tar.gz$" k9s-checksums | sha256sum -c - \
    && tar -xzf "k9s_Linux_${TARGETARCH}.tar.gz" -C /usr/local/bin k9s \
    && curl -fL --retry 3 "https://dl.k8s.io/release/v${KUBECTL_VERSION}/bin/linux/${TARGETARCH}/kubectl" -o /usr/local/bin/kubectl \
    && curl -fL --retry 3 "https://dl.k8s.io/release/v${KUBECTL_VERSION}/bin/linux/${TARGETARCH}/kubectl.sha256" -o /tmp/kubectl.sha256 \
    && printf '%s  /usr/local/bin/kubectl\n' "$(cat /tmp/kubectl.sha256)" | sha256sum -c - \
    && chmod 0755 /usr/local/bin/ttyd /usr/local/bin/k9s /usr/local/bin/kubectl
RUN curl -fL --retry 3 https://files.pythonhosted.org/packages/50/ca/44de4e75f8aadc457f0634be3b542815078ded46dca30efb960edeecad6e/pyjwt-2.15.1-py3-none-any.whl -o /tmp/pyjwt.whl \
    && printf '%s  /tmp/pyjwt.whl\n' 42d59d631f7768a1028a64c7ff581a9bf7519804daf91fc5b6c56e30eec5e193 | sha256sum -c - \
    && unzip -q /tmp/pyjwt.whl -d /opt/python

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates nginx-light python3 python3-cryptography \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 terminal \
    && useradd --uid 10001 --gid 10001 --no-create-home terminal
RUN --mount=type=secret,id=corporate_ca \
        if [ -s /run/secrets/corporate_ca ]; then \
            cp /run/secrets/corporate_ca /usr/local/share/ca-certificates/corporate.crt \
            && update-ca-certificates; \
        fi
COPY --from=downloads /usr/local/bin/ /usr/local/bin/
COPY --from=downloads /opt/python/ /opt/python/
COPY --chmod=0755 session.sh /usr/local/bin/k9s-session
COPY auth.py /opt/k9s-terminal/auth.py
COPY nginx.conf /etc/nginx/nginx.conf
ENV LANG=C.UTF-8 PYTHONPATH=/opt/python
USER 10001:10001
EXPOSE 7680
ENTRYPOINT ["ttyd"]
CMD ["--interface", "127.0.0.1", "--port", "7681", "--base-path", "/k9s", "--writable", "--check-origin", "--max-clients", "8", "--ping-interval", "30", "/usr/local/bin/k9s-session"]