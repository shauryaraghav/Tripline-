FROM python:3.12-slim
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev make \
 && rm -rf /var/lib/apt/lists/*
COPY pyproject.toml ./
COPY busharness ./busharness
COPY tests ./tests
COPY scenarios ./scenarios
COPY Makefile ./
COPY native-tests ./native-tests
RUN pip install --no-cache-dir -e ".[dev]" && python -c "from busharness.native import build; build()"
EXPOSE 8765
ENTRYPOINT ["busharness"]
# default: live dashboard on http://localhost:8765 (publish the port with -p 8765:8765)
CMD ["dashboard", "--host", "0.0.0.0", "--no-browser", "--data", "/data"]
