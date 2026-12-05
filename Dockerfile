FROM python:3.11.11-slim-bookworm
WORKDIR /app
COPY . /app
CMD ["python", "-m", "src.demo"]
