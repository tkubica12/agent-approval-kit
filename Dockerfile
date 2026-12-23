# syntax=docker/dockerfile:1
FROM python:3.12-slim
WORKDIR /app
COPY requirements-sdk.txt requirements-local.txt ./
RUN --mount=type=secret,id=pip_config,target=/etc/pip.conf \
    python -m pip install --no-cache-dir --disable-pip-version-check -r requirements-local.txt \
    && mkdir /data && chown 10001:10001 /data
COPY approval_kit ./approval_kit
COPY kit ./kit
COPY LICENSE ./
ENV KIT_DB=/data/approvals.db PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
VOLUME ["/data"]
USER 10001:10001
EXPOSE 8080
CMD ["python", "-m", "kit"]
