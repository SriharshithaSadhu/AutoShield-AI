FROM node:22-bookworm-slim AS console
WORKDIR /console
COPY frontend/package*.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

FROM python:3.10-slim
RUN apt-get update && apt-get install -y --no-install-recommends libgomp1 && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY pyproject.toml README.md ./
COPY src/ src/
RUN pip install --no-cache-dir '.[platform]'
COPY models/ models/
COPY results/metrics.json results/metrics.json
COPY docs/platform/ docs/platform/
COPY --from=console /console/dist frontend/dist/
ENV AUTOSHIELD_PROJECT_ROOT=/app
RUN useradd --create-home autoshield && mkdir -p /app/platform_state && chown -R autoshield:autoshield /app
USER autoshield
EXPOSE 8000
CMD ["uvicorn","autoshield.platform.api:create_app","--factory","--host","0.0.0.0","--port","8000","--workers","1"]
