# Ask-AI web UI: nginx + the static page + plotly.js, so the 4.8 MB bundle does not have to fit in a ConfigMap.
# nginx.conf stays in a ConfigMap (the sre-agent chart renders it from the k9s terminal setting).
#
# Build context is src:
#   docker build -f strands-ui/Dockerfile -t <account>.dkr.ecr.<region>.amazonaws.com/strands-ui:<tag> .
#
# plotly.js is taken from the pinned plotly wheel (same version the strands-agent image uses to build figures),
# checked against the hash in plotly-wheel.txt, so Python and browser stay in step.
FROM python:3.15-slim AS plotly
COPY strands-ui/plotly-wheel.txt /tmp/plotly-wheel.txt
RUN pip download --no-cache-dir --no-deps --require-hashes \
      --trusted-host pypi.org --trusted-host files.pythonhosted.org \
      -r /tmp/plotly-wheel.txt -d /tmp/wheel \
 && mkdir /out \
 && python -c "import glob, re, zipfile; \
wheel = glob.glob('/tmp/wheel/plotly-*.whl')[0]; \
open('/out/VERSION', 'w').write(re.search(r'plotly-([0-9.]+)-', wheel).group(1)); \
open('/out/plotly.min.js', 'wb').write(zipfile.ZipFile(wheel).read('plotly/package_data/plotly.min.js'))" \
 && head -c 120 /out/plotly.min.js | grep -q 'plotly.js v' \
 && test "$(wc -c < /out/plotly.min.js)" -gt 1000000

FROM nginx:1.31-alpine@sha256:15306c4d74667b1bc983f3683fd35331b2eceb1325c860df6905b568b3a0ebbb
ARG VERSION=dev
ARG GIT_SHA=unknown
LABEL org.opencontainers.image.version="${VERSION}" org.opencontainers.image.revision="${GIT_SHA}"
RUN printf 'version=%s\nrevision=%s\n' "${VERSION}" "${GIT_SHA}" > /etc/BUILD_INFO
COPY --from=plotly /out/plotly.min.js /usr/share/nginx/html/vendor/plotly.min.js
COPY --from=plotly /out/VERSION /tmp/plotly-version
COPY strands-agent/frontend/index.html /usr/share/nginx/html/index.html
# The page loads /vendor/plotly.min.js?v=<version>; the version in the URL is what lets nginx cache it as immutable.
RUN sed -i "s/__PLOTLY_VERSION__/$(cat /tmp/plotly-version)/" /usr/share/nginx/html/index.html \
 && rm /tmp/plotly-version \
 && grep -q 'plotly.min.js?v=[0-9]' /usr/share/nginx/html/index.html \
 && ! grep -q '__PLOTLY_VERSION__' /usr/share/nginx/html/index.html \
 && chmod 0644 /usr/share/nginx/html/index.html /usr/share/nginx/html/vendor/plotly.min.js \
 && gzip -9 -k /usr/share/nginx/html/vendor/plotly.min.js
EXPOSE 8081
