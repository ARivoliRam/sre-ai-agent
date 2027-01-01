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
COPY .instructions.md /app/.instructions.md
COPY sre_agents /app/sre_agents
COPY prompts /app/prompts

# Set only for local images. The host runs LM Studio outside the container.
ARG LOCAL_LLM_BASE_URL=""
ENV LOCAL_LLM_BASE_URL=${LOCAL_LLM_BASE_URL}
ARG VERSION=dev
ARG GIT_SHA=unknown
LABEL org.opencontainers.image.version="${VERSION}" org.opencontainers.image.revision="${GIT_SHA}"
RUN printf 'version=%s\nrevision=%s\n' "${VERSION}" "${GIT_SHA}" > /app/BUILD_INFO

EXPOSE 8080

CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8080"]
