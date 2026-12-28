FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    DB_PATH=/app/runtime/copilot.db \
    MODEL_MODE=offline \
    APP_ENV=development

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY --chown=root:root app app
COPY --chown=root:root data data

# Non-root runtime user with write access restricted strictly to /app/runtime.
RUN useradd --create-home --shell /usr/sbin/nologin appuser \
    && mkdir -p /app/runtime \
    && chown -R appuser:appuser /app/runtime \
    && chmod -R a-w /app/app /app/data

USER appuser
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3)"

CMD ["python", "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
