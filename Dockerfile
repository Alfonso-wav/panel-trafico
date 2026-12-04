# Panel de tráfico: Python sin más dependencia que maxminddb
FROM python:3.12.12-alpine3.22
RUN pip install --no-cache-dir maxminddb==3.2.0
WORKDIR /app
COPY app/ /app/
USER 1001:1001
EXPOSE 8080
CMD ["python", "-u", "/app/servidor.py"]
