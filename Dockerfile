FROM python:3.12.13-slim@sha256:d6b046b27fe57002af7655dd6aa4ce3bc8a42a4621d7a5b4056a417e0d9952f5
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1
COPY src src
COPY samples samples
COPY policy.json .
USER 65534:65534
ENTRYPOINT ["python","-m","src.cli"]
