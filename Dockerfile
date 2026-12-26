FROM docker.io/library/python:3.15.2-slim-trixie@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e AS runtime

LABEL org.opencontainers.image.title="LinkGuard" \
      org.opencontainers.image.version="1.0.0-rc5" \
      org.opencontainers.image.description="Local-first URL review — release candidate"

ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
RUN test "$(dpkg-query -W -f='${Version}' libc6)" = '2.41-12+deb13u6' \
    && test "$(dpkg-query -W -f='${Version}' libssl3t64)" = '3.5.10-1~deb13u1' \
    && test "$(dpkg-query -W -f='${Version}' libzstd1)" = '1.5.7+dfsg-1+deb13u1' \
    && test "$(dpkg-query -W -f='${Version}' passwd)" = '1:4.17.5-0+deb13u1'
WORKDIR /srv/linkguard
COPY requirements.lock LICENSE ./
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
WORKDIR /tmp
# OpenSSL is already present in the pinned Python base.
RUN openssl version
WORKDIR /srv/linkguard
COPY requirements-dev.lock ./
RUN python -m pip --isolated install --disable-pip-version-check --no-cache-dir --no-compile \
      --index-url https://pypi.org/simple --require-hashes --only-binary=:all: -r requirements-dev.lock \
    && python -m pip check
RUN python -m pip --isolated uninstall --yes pip \
    && rm -rf /usr/local/lib/python3.13/ensurepip \
    && python -c "import importlib.util as u; assert u.find_spec('pip') is None and u.find_spec('ensurepip') is None"
COPY Dockerfile .dockerignore compose.yaml ./
COPY deploy/egress.py deploy/update_bootstrap.py ./deploy/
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
