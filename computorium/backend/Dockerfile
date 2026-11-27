FROM python:3.12-slim AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /srv
COPY backend/requirements.txt /srv/requirements.txt
RUN pip install --no-cache-dir -r /srv/requirements.txt
COPY service.config.json /srv/service.config.json
COPY backend /srv/backend
COPY scripts /srv/scripts
RUN chmod -R g=u /srv && chmod +x /srv/scripts/ensure-database.sh
WORKDIR /srv/backend
USER 10001
EXPOSE 8000
CMD ["gunicorn", "config.wsgi:application", "--bind", "0.0.0.0:8000", "--workers", "2", "--timeout", "30", "--graceful-timeout", "20"]

FROM base AS worker-enabled
USER root
COPY --from=holon_shared . /srv/holon-shared
RUN pip install --no-cache-dir setuptools==80.9.0 wheel==0.45.1 \
    && pip install --no-cache-dir --no-build-isolation -r /srv/backend/requirements-worker.txt '/srv/holon-shared[django]'
USER 10001

FROM base AS standalone
