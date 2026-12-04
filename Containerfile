FROM python:3.13-slim-bookworm AS python-base

FROM python-base AS build
WORKDIR /dist
COPY dist/runtime-requirements.txt ./
RUN python -m venv /opt/snare \
    && /opt/snare/bin/pip install --no-cache-dir --no-deps --only-binary=:all: \
        --require-hashes -r runtime-requirements.txt
COPY dist/snare-*.whl ./
RUN set -eu; \
    set -- snare-*.whl; \
    test "$#" -eq 1; \
    /opt/snare/bin/pip install --no-cache-dir --no-index --no-deps "./$1"; \
    /opt/snare/bin/pip check

FROM python-base
LABEL org.opencontainers.image.title="Snare" \
      org.opencontainers.image.description="Offline recorded evidence analysis" \
      org.opencontainers.image.licenses="Apache-2.0"
COPY --from=build /opt/snare /opt/snare
ENV PATH="/opt/snare/bin:$PATH" \
    HOME=/work \
    PYTHONDONTWRITEBYTECODE=1
RUN install -d -o 10001 -g 10001 /work
WORKDIR /work
USER 10001:10001
ENTRYPOINT ["snare"]
CMD ["--help"]
