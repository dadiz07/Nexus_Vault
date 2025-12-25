FROM python:3.9-slim
WORKDIR /app
COPY challenge/vault_challenge.py .
EXPOSE 12345
CMD ["python", "-u", "vault_challenge.py"]