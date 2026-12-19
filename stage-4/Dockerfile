FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONHASHSEED=0 \
    PORT=8080 \
    DATA_DIR=/data

WORKDIR /app
COPY service /app/service
RUN mkdir -p /data

VOLUME ["/data"]
EXPOSE 8080

CMD ["python3", "-u", "/app/service/main.py"]
