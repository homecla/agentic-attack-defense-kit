# The image of the ban controller and of the agent. Pin the digest in production.
FROM python:3.13-alpine
COPY ban.py kube.py /opt/ban/
RUN chmod 755 /opt/ban/ban.py && ln -s /opt/ban/ban.py /usr/local/bin/ban.py
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER 65532:65532
ENTRYPOINT ["ban.py"]
