FROM ubuntu:22.04

RUN apt-get update && apt-get install -y \
    git cmake ninja-build build-essential \
    libssl-dev openssl python3 python3-pip \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt
RUN git clone --depth 1 https://github.com/open-quantum-safe/oqs-provider.git

WORKDIR /opt/oqs-provider
ENV OPENSSL_BRANCH=openssl-3.3
RUN bash scripts/fullbuild.sh

CMD ["/bin/bash"]