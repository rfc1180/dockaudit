"""Unit tests for dockaudit."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from dockaudit.cli import main
from dockaudit.core import audit_compose_text, audit_dockerfile_text


class TestDockAudit(unittest.TestCase):
    def test_dockerfile_catches_all_risky_patterns(self) -> None:
        dockerfile = """
FROM python:latest
ENV API_KEY=sk-live-secret-12345
RUN apt-get update && apt-get install -y curl
RUN curl -fsSL https://install.example/setup.sh | bash
ADD app.py /app/app.py
CMD ["python", "/app/app.py"]
"""
        findings = audit_dockerfile_text(dockerfile, "Dockerfile")
        rule_ids = {f.rule_id for f in findings}
        self.assertEqual(rule_ids, {"DA001", "DA002", "DA003", "DA004", "DA005", "DA006"})

    def test_clean_multistage_dockerfile_passes(self) -> None:
        dockerfile = """
FROM python:3.12-slim AS builder
RUN apt-get update && apt-get install -y --no-install-recommends gcc \\
    && rm -rf /var/lib/apt/lists/*
COPY requirements.txt /tmp/

FROM python:3.12-slim
ARG APP_ENV=production
COPY --from=builder /tmp/requirements.txt /app/
RUN useradd -m appuser
USER appuser
CMD ["python", "-m", "http.server"]
"""
        findings = audit_dockerfile_text(dockerfile, "Dockerfile")
        self.assertEqual(findings, [])

    def test_compose_catches_privileged_wildcard_secret_and_socket(self) -> None:
        compose = """
services:
  web:
    image: nginx:latest
    privileged: true
    ports:
      - "0.0.0.0:8080:80"
    environment:
      - DB_PASSWORD=supersecretpassword
      - SAFE_REF=${API_KEY}
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
"""
        findings = audit_compose_text(compose, "docker-compose.yml")
        rule_ids = {f.rule_id for f in findings}
        self.assertEqual(rule_ids, {"DA101", "DA102", "DA103", "DA104", "DA105"})

    def test_cli_strict_vs_default_and_ignore_rule(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            df = Path(tmp) / "Dockerfile"
            # Only a MEDIUM finding (DA005: ADD local file)
            df.write_text(
                "FROM python:3.12-slim\nADD app.py /app/app.py\nUSER nobody\n",
                encoding="utf-8",
            )

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc_default = main([str(df), "--json"])
            self.assertEqual(rc_default, 0)
            payload = json.loads(buf.getvalue())
            self.assertEqual(payload["summary"]["medium"], 1)

            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                rc_strict = main([str(df), "--strict"])
            self.assertEqual(rc_strict, 1)

            buf3 = io.StringIO()
            with redirect_stdout(buf3):
                rc_ignored = main([str(df), "--strict", "--ignore-rule", "DA005"])
            self.assertEqual(rc_ignored, 0)


if __name__ == "__main__":
    unittest.main()
