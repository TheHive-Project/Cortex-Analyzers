# wkhtmltopdf, used for the email visualisation, is not packaged after bookworm
FROM python:3.13-slim-bookworm
# Apply OS security updates the base image has not picked up yet
RUN apt-get update && apt-get upgrade -y \
    && apt-get install -y --no-install-recommends wkhtmltopdf \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /worker
COPY requirements.txt MsgParser/
RUN test ! -e MsgParser/requirements.txt || pip install --no-cache-dir -r MsgParser/requirements.txt
COPY . MsgParser/
ENTRYPOINT ["python", "MsgParser/parse.py"]
