FROM python:3.15-slim

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

WORKDIR /app

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir \
    --trusted-host pypi.org \
    --trusted-host files.pythonhosted.org \
    -r /app/requirements.txt

COPY app.py /app/app.py

ARG VERSION=dev
ARG GIT_SHA=unknown
LABEL org.opencontainers.image.version="${VERSION}" org.opencontainers.image.revision="${GIT_SHA}"
RUN printf 'version=%s\nrevision=%s\n' "${VERSION}" "${GIT_SHA}" > /app/BUILD_INFO

CMD ["python", "/app/app.py"]