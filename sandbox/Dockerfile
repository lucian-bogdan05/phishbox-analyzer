FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    file \
    binutils \
    libimage-exiftool-perl \
    yara \
    && rm -rf /var/lib/apt/lists/*

RUN useradd -m -s /bin/bash sandboxuser

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

USER sandboxuser
CMD ["python3"]
