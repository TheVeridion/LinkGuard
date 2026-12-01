FROM docker.io/library/python:3.13.18-slim-trixie@sha256:e123d49d13f666b842ae2b925bf30703910481c67c89edc0a6b42e09d2b2168d AS runtime

LABEL org.opencontainers.image.title="LinkGuard" \
      org.opencontainers.image.version="1.0.0" \
      org.opencontainers.image.description="Local-first URL review — release candidate"

ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /tmp
RUN apt-get update -qq \
    && apt-get download libzstd1=1.5.7+dfsg-1+deb13u1 \
    && echo '23a6f8a774d5dceda5f759b4ecdcdd652dfbefbf8271912e6a7ab0ee3250dc75  libzstd1_1.5.7+dfsg-1+deb13u1_amd64.deb' | sha256sum -c - \
    && apt-get install -y --no-install-recommends ./libzstd1_1.5.7+dfsg-1+deb13u1_amd64.deb \
    && rm libzstd1_1.5.7+dfsg-1+deb13u1_amd64.deb \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /srv/linkguard
COPY requirements.lock ./
RUN python -m pip --isolated install --disable-pip-version-check --no-cache-dir --no-compile --force-reinstall \
      --index-url https://pypi.org/simple --require-hashes --only-binary=:all: -r requirements.lock \
    && python -m pip check \
    && groupadd --gid 10001 linkguard \
    && useradd --uid 10001 --gid 10001 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin linkguard \
    && install -d -m 0770 -o 10001 -g 10001 /run/linkguard \
    && install -m 0660 -o 10001 -g 10001 /dev/null /run/linkguard/.keep
COPY app/ ./app/
USER 10001:10001
HEALTHCHECK --interval=5s --timeout=3s --start-period=2s --retries=5 CMD ["python", "-m", "app.healthcheck"]
CMD ["python", "-m", "app.serve", "--container-socket"]

FROM runtime AS tests
USER 0:0
COPY requirements-dev.lock ./
RUN python -m pip --isolated install --disable-pip-version-check --no-cache-dir --no-compile \
      --index-url https://pypi.org/simple --require-hashes --only-binary=:all: -r requirements-dev.lock \
    && python -m pip check
COPY tests/ ./tests/
USER 10001:10001
HEALTHCHECK NONE
CMD ["python", "-B", "-m", "pytest", "-p", "no:cacheprovider", "-ra"]

FROM runtime AS candidate
USER 0:0
RUN python -m pip --isolated uninstall --yes pip \
    && rm -rf /usr/local/lib/python3.13/ensurepip \
    && python -c "import importlib.util as u; assert u.find_spec('pip') is None and u.find_spec('ensurepip') is None"
USER 10001:10001
