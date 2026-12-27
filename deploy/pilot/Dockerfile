ARG PILOT_BASE_IMAGE=python:3.12-slim-bookworm
FROM ${PILOT_BASE_IMAGE}
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /opt/wardlattice
COPY requirements-pilot.txt /tmp/requirements-pilot.txt
RUN pip install --no-cache-dir --requirement /tmp/requirements-pilot.txt
COPY defense ./defense
COPY scripts ./scripts
COPY catalog ./catalog
COPY behavioral ./behavioral
USER 65532:65532
ENTRYPOINT ["python", "scripts/run_enterprise_pilot.py"]
CMD ["demo"]
