FROM python:3.11-slim

# deps p/ compilar liboqs
RUN apt-get update && apt-get install -y --no-install-recommends \
    git cmake make gcc g++ ninja-build libssl-dev ca-certificates jq \
 && rm -rf /var/lib/apt/lists/*

# liboqs
RUN git clone --depth=1 https://github.com/open-quantum-safe/liboqs /tmp/liboqs \
 && cmake -S /tmp/liboqs -B /tmp/liboqs/build -DBUILD_SHARED_LIBS=ON -DOQS_DIST_BUILD=ON -GNinja \
 && cmake --build /tmp/liboqs/build \
 && cmake --install /tmp/liboqs/build \
 && rm -rf /tmp/liboqs

# liboqs-python
RUN git clone --depth=1 https://github.com/open-quantum-safe/liboqs-python /tmp/liboqs-python \
 && pip install -U pip wheel \
 && pip install /tmp/liboqs-python \
 && rm -rf /tmp/liboqs-python

WORKDIR /app
COPY . /app

RUN pip install --no-cache-dir -r requirements.txt

EXPOSE 8000
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
