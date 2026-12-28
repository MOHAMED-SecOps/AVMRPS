FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

RUN pip install --no-cache-dir flask==3.1.0

COPY app.py /app/app.py

EXPOSE 5000

CMD ["python", "/app/app.py"]
