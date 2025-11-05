# syntax=docker/dockerfile:1
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir -r requirements.txt \
    && pip cache purge

COPY app app
COPY app.py .
COPY scripts scripts
COPY .env.example .

EXPOSE 5000

ENV LOG_LEVEL=INFO

CMD ["gunicorn", "--bind", "0.0.0.0:5000", "app:create_app()"]
