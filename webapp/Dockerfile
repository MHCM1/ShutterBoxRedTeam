# Playwright's base image ships Chromium + all OS deps matching this version.
FROM mcr.microsoft.com/playwright/python:v1.49.0-jammy

WORKDIR /app
COPY webapp/requirements.txt webapp/requirements.txt
RUN pip install --no-cache-dir -r webapp/requirements.txt

COPY idor_hunter ./idor_hunter
COPY webapp ./webapp

ENV SBRT_NO_SANDBOX=1 PYTHONUNBUFFERED=1 PORT=8000
EXPOSE 8000
# Shell form so $PORT (set by the host, e.g. Render) is expanded.
CMD gunicorn -w 1 -k gthread --threads 8 --timeout 120 -b 0.0.0.0:${PORT:-8000} webapp.server:app
