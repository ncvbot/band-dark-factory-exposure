# Standard library only: nothing to install, nothing fetched at run time.
FROM python:3.12-alpine
WORKDIR /srv
COPY app ./app
ENV PORT=8080 \
    DATA_DIR=/data \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1
RUN mkdir -p /data
EXPOSE 8080
CMD ["python", "-m", "app.main"]
