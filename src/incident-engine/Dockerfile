FROM python:3.15-slim

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

WORKDIR /app

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir \
	--trusted-host pypi.org \
	--trusted-host files.pythonhosted.org \
	-r /app/requirements.txt

# policy/default.yaml is only the default: the chart mounts operator policy over it.
COPY app.py /app/app.py
COPY engine /app/engine
COPY migrations /app/migrations
COPY policy /app/policy

ARG VERSION=dev
ARG GIT_SHA=unknown
LABEL org.opencontainers.image.version="${VERSION}" org.opencontainers.image.revision="${GIT_SHA}"
RUN printf 'version=%s\nrevision=%s\n' "${VERSION}" "${GIT_SHA}" > /app/BUILD_INFO

USER 10001
EXPOSE 8080

CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8080"]
