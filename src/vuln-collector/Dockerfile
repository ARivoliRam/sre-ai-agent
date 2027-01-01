FROM python:3.15-slim

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

WORKDIR /app

COPY app.py /app/app.py
COPY collector /app/collector

ARG VERSION=dev
ARG GIT_SHA=unknown
LABEL org.opencontainers.image.version="${VERSION}" org.opencontainers.image.revision="${GIT_SHA}"
RUN printf 'version=%s\nrevision=%s\n' "${VERSION}" "${GIT_SHA}" > /app/BUILD_INFO && useradd --uid 10001 --no-create-home collector

USER 10001
CMD ["python", "/app/app.py"]
