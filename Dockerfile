FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY requirements.txt ./requirements.txt
RUN python -m pip install --no-cache-dir -r requirements.txt \
    && groupadd --gid 10001 app \
    && useradd --uid 10001 --gid app --home-dir /app --no-create-home --shell /usr/sbin/nologin app \
    && mkdir -p /app/data \
    && chown -R app:app /app

COPY --chown=app:app . /app

USER app

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import json,sys,urllib.error,urllib.request; opener=urllib.request.build_opener(type('NoRedirect',(urllib.request.HTTPRedirectHandler,),{'redirect_request':lambda *args:None})()); exec('try:\n response=opener.open(\"http://127.0.0.1:8000/api/defense/health\", timeout=3)\n data=json.load(response)\n sys.exit(0 if response.status == 200 and isinstance(data, dict) and data.get(\"status\") == \"healthy\" and data.get(\"checks\", {}).get(\"database\") == \"ready\" else 1)\nexcept (urllib.error.HTTPError, urllib.error.URLError, ValueError):\n sys.exit(1)')"

CMD ["python", "module3_hardening/api.py"]
