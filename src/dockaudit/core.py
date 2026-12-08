"""Static security & best-practice rules for Dockerfile and docker-compose files."""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set, Tuple

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build"}
SECRET_KEY_RE = re.compile(
    r"(?:^|_)(?:SECRET|PASSWORD|PASSWD|API_KEY|APIKEY|TOKEN|PRIVATE_KEY|ACCESS_KEY|AUTH_KEY|CLIENT_SECRET)(?:$|_)",
    re.IGNORECASE,
)
PIPE_SHELL_RE = re.compile(r"\b(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?(?:ba|da|z|a|k)?sh\b", re.IGNORECASE)
APT_INSTALL_RE = re.compile(r"\bapt-get\b[^\n]*\binstall\b", re.IGNORECASE)
APT_CLEAN_RE = re.compile(r"rm\s+-[a-zA-Z]*r[a-zA-Z]*f?\s+/var/lib/apt/lists/\*", re.IGNORECASE)
ARCHIVE_SUFFIXES = (".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz", ".txz")


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str  # "HIGH" | "MEDIUM" | "LOW"
    file: str
    line: int
    message: str
    hint: str

    def to_dict(self) -> Dict[str, object]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "file": self.file,
            "line": self.line,
            "message": self.message,
            "hint": self.hint,
        }


@dataclass
class AuditReport:
    files_scanned: int = 0
    findings: List[Finding] = field(default_factory=list)

    @property
    def high_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "HIGH")

    @property
    def medium_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "MEDIUM")

    def to_dict(self) -> Dict[str, object]:
        return {
            "files_scanned": self.files_scanned,
            "summary": {
                "total": len(self.findings),
                "high": self.high_count,
                "medium": self.medium_count,
            },
            "findings": [f.to_dict() for f in self.findings],
        }


def _parse_dockerfile_instructions(text: str) -> List[Tuple[int, str, str]]:
    """Join backslash-continued lines into (start_line, INSTRUCTION, args) tuples."""
    instructions: List[Tuple[int, str, str]] = []
    lines = text.splitlines()
    buf = ""
    start_line = 0

    for idx, raw in enumerate(lines, start=1):
        stripped = raw.strip()
        if not buf:
            if not stripped or stripped.startswith("#"):
                continue
            start_line = idx
        else:
            if stripped.startswith("#"):
                continue

        if stripped.endswith("\\"):
            buf += stripped[:-1] + " "
            continue

        buf += stripped
        parts = buf.split(None, 1)
        if parts:
            instr = parts[0].upper()
            rest = parts[1].strip() if len(parts) > 1 else ""
            instructions.append((start_line, instr, rest))
        buf = ""

    if buf:
        parts = buf.split(None, 1)
        if parts:
            instructions.append((start_line, parts[0].upper(), parts[1].strip() if len(parts) > 1 else ""))

    return instructions


def _is_unpinned_image(image_ref: str) -> bool:
    cleaned = image_ref.strip().strip('"').strip("'")
    if not cleaned or cleaned.lower() == "scratch":
        return False
    if cleaned.startswith("$"):
        return False
    if "@sha256:" in cleaned:
        return False
    # Check tag after last '/' so registry port like localhost:5000/app is handled
    last_segment = cleaned.rsplit("/", 1)[-1]
    if ":" not in last_segment:
        return True
    tag = last_segment.rsplit(":", 1)[-1].lower()
    return tag == "latest"


def _extract_kv_pairs(instr: str, args: str) -> List[Tuple[str, str]]:
    pairs: List[Tuple[str, str]] = []
    if instr == "ARG":
        if "=" in args:
            k, v = args.split("=", 1)
            pairs.append((k.strip(), v.strip().strip('"').strip("'")))
        return pairs

    # ENV supports both `ENV KEY=VAL KEY2=VAL2` and legacy `ENV KEY VAL`
    if "=" in args:
        try:
            tokens = shlex.split(args)
        except ValueError:
            tokens = args.split()
        for tok in tokens:
            if "=" in tok:
                k, v = tok.split("=", 1)
                pairs.append((k.strip(), v.strip()))
    else:
        parts = args.split(None, 1)
        if len(parts) == 2:
            pairs.append((parts[0].strip(), parts[1].strip().strip('"').strip("'")))
    return pairs


def _looks_like_placeholder(value: str) -> bool:
    v = value.strip()
    if not v:
        return True
    if v.startswith("$") or (v.startswith("${") and v.endswith("}")):
        return True
    return v.lower() in {"changeme", "placeholder", "example", "dummy", "none", "null", "false", "true"}


def audit_dockerfile_text(text: str, file_label: str = "Dockerfile") -> List[Finding]:
    """Run all Dockerfile security & best-practice rules."""
    findings: List[Finding] = []
    instructions = _parse_dockerfile_instructions(text)
    if not instructions:
        return findings

    stage_aliases: Set[str] = set()
    stages: List[Dict[str, object]] = []
    current_stage: Optional[Dict[str, object]] = None

    for line_no, instr, args in instructions:
        if instr == "FROM":
            tokens = args.split()
            filtered = [t for t in tokens if not t.startswith("--")]
            image = filtered[0] if filtered else ""
            alias = None
            for i, tok in enumerate(filtered):
                if tok.upper() == "AS" and i + 1 < len(filtered):
                    alias = filtered[i + 1].lower()
                    stage_aliases.add(alias)
                    break

            current_stage = {"line": line_no, "image": image, "alias": alias, "user": None, "user_line": line_no}
            stages.append(current_stage)

            if image.lower() not in stage_aliases and _is_unpinned_image(image):
                findings.append(
                    Finding(
                        rule_id="DA001",
                        severity="HIGH",
                        file=file_label,
                        line=line_no,
                        message=f"Unpinned base image '{image}' in FROM",
                        hint="Pin an explicit version tag or @sha256 digest instead of :latest or untagged images.",
                    )
                )

        elif instr == "USER":
            if current_stage is not None:
                user_val = args.split()[0] if args.split() else ""
                current_stage["user"] = user_val
                current_stage["user_line"] = line_no

        elif instr == "RUN":
            if PIPE_SHELL_RE.search(args):
                findings.append(
                    Finding(
                        rule_id="DA003",
                        severity="HIGH",
                        file=file_label,
                        line=line_no,
                        message="Piped remote script execution (curl/wget | sh) in RUN",
                        hint="Download the script, verify its SHA-256 checksum, then execute it.",
                    )
                )
            if APT_INSTALL_RE.search(args) and not APT_CLEAN_RE.search(args):
                findings.append(
                    Finding(
                        rule_id="DA006",
                        severity="MEDIUM",
                        file=file_label,
                        line=line_no,
                        message="apt-get install without cleaning /var/lib/apt/lists/* in the same RUN layer",
                        hint="Append '&& rm -rf /var/lib/apt/lists/*' to keep the image small and clean.",
                    )
                )

        elif instr in ("ENV", "ARG"):
            for key, val in _extract_kv_pairs(instr, args):
                if SECRET_KEY_RE.search(key) and not _looks_like_placeholder(val):
                    findings.append(
                        Finding(
                            rule_id="DA004",
                            severity="HIGH",
                            file=file_label,
                            line=line_no,
                            message=f"Hardcoded secret in {instr} '{key}'",
                            hint="Inject secrets at runtime via environment/secret mounts, never bake them into layers.",
                        )
                    )

        elif instr == "ADD":
            try:
                tokens = shlex.split(args)
            except ValueError:
                tokens = args.split()
            sources = [t for t in tokens[:-1] if not t.startswith("--")]
            for src in sources:
                lower = src.lower()
                if lower.startswith("http://") or lower.startswith("https://"):
                    findings.append(
                        Finding(
                            rule_id="DA005",
                            severity="MEDIUM",
                            file=file_label,
                            line=line_no,
                            message=f"ADD used with remote URL '{src}'",
                            hint="Use curl/wget with checksum verification in RUN instead of ADD.",
                        )
                    )
                    break
                if not lower.endswith(ARCHIVE_SUFFIXES):
                    findings.append(
                        Finding(
                            rule_id="DA005",
                            severity="MEDIUM",
                            file=file_label,
                            line=line_no,
                            message=f"ADD used for local file '{src}' where COPY is safer",
                            hint="Prefer COPY for local files; reserve ADD only when tar auto-extraction is intended.",
                        )
                    )
                    break

    # Check final stage runs as non-root (skip scratch images)
    if stages:
        final = stages[-1]
        final_image = str(final["image"]).lower()
        final_user = final["user"]
        if final_image != "scratch":
            user_name = str(final_user).split(":", 1)[0].strip().lower() if final_user else ""
            if not user_name or user_name in ("root", "0"):
                findings.append(
                    Finding(
                        rule_id="DA002",
                        severity="HIGH",
                        file=file_label,
                        line=int(final["user_line"]),
                        message="Final stage runs as root (missing non-root USER instruction)",
                        hint="Create and switch to a non-root user (e.g. 'USER appuser') in the final stage.",
                    )
                )

    return findings


def audit_compose_text(text: str, file_label: str = "docker-compose.yml") -> List[Finding]:
    """Run static security rules on a docker-compose YAML file without external YAML deps."""
    findings: List[Finding] = []
    in_env_block = False
    env_indent = -1
    in_ports_block = False
    ports_indent = -1
    in_volumes_block = False
    volumes_indent = -1

    for line_no, raw in enumerate(text.splitlines(), start=1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))

        if in_env_block and indent <= env_indent:
            in_env_block = False
        if in_ports_block and indent <= ports_indent:
            in_ports_block = False
        if in_volumes_block and indent <= volumes_indent:
            in_volumes_block = False

        # Track section starts
        if re.match(r"^environment\s*:\s*$", stripped):
            in_env_block = True
            env_indent = indent
            continue
        if re.match(r"^ports\s*:\s*$", stripped):
            in_ports_block = True
            ports_indent = indent
            continue
        if re.match(r"^volumes\s*:\s*$", stripped):
            in_volumes_block = True
            volumes_indent = indent
            continue

        # DA101: privileged: true
        if re.match(r"^privileged\s*:\s*true\b", stripped, re.IGNORECASE):
            findings.append(
                Finding(
                    rule_id="DA101",
                    severity="HIGH",
                    file=file_label,
                    line=line_no,
                    message="Container runs in privileged mode (privileged: true)",
                    hint="Remove 'privileged: true' and grant only minimal Linux capabilities via cap_add.",
                )
            )
            continue

        # DA103: unpinned compose image
        img_match = re.match(r"^image\s*:\s*(.+)$", stripped)
        if img_match:
            image_val = img_match.group(1).split("#", 1)[0].strip()
            if _is_unpinned_image(image_val):
                findings.append(
                    Finding(
                        rule_id="DA103",
                        severity="MEDIUM",
                        file=file_label,
                        line=line_no,
                        message=f"Unpinned service image '{image_val}' in compose file",
                        hint="Pin an explicit image tag or digest instead of :latest.",
                    )
                )
            continue

        # DA102: 0.0.0.0 port binding
        if in_ports_block and "0.0.0.0:" in stripped:
            findings.append(
                Finding(
                    rule_id="DA102",
                    severity="MEDIUM",
                    file=file_label,
                    line=line_no,
                    message=f"Port bound to wildcard interface 0.0.0.0 ({stripped})",
                    hint="Bind to 127.0.0.1:<port> unless public exposure is explicitly required.",
                )
            )
            continue

        # DA105: Docker socket mount
        if in_volumes_block and "/var/run/docker.sock" in stripped:
            findings.append(
                Finding(
                    rule_id="DA105",
                    severity="HIGH",
                    file=file_label,
                    line=line_no,
                    message="Host Docker socket (/var/run/docker.sock) mounted into container",
                    hint="Mounting docker.sock grants root-equivalent host access; avoid unless strictly necessary.",
                )
            )
            continue

        # DA104: hardcoded secret in environment
        if in_env_block:
            env_item = stripped.lstrip("-").strip().strip('"').strip("'")
            if "=" in env_item:
                k, v = env_item.split("=", 1)
            elif ":" in env_item:
                k, v = env_item.split(":", 1)
            else:
                continue
            key = k.strip()
            val = v.split("#", 1)[0].strip().strip('"').strip("'")
            if SECRET_KEY_RE.search(key) and not _looks_like_placeholder(val):
                findings.append(
                    Finding(
                        rule_id="DA104",
                        severity="HIGH",
                        file=file_label,
                        line=line_no,
                        message=f"Hardcoded secret in compose environment '{key}'",
                        hint="Reference a host env var (${KEY}) or Docker secret instead of hardcoding values.",
                    )
                )

    return findings


def _classify_file(path: Path) -> Optional[str]:
    name = path.name.lower()
    if name == "dockerfile" or name.startswith("dockerfile.") or name.endswith(".dockerfile"):
        return "dockerfile"
    if (name.endswith(".yml") or name.endswith(".yaml")) and "compose" in name:
        return "compose"
    return None


def collect_target_files(paths: Sequence[Path]) -> List[Tuple[Path, str]]:
    """Collect (path, kind) pairs for Dockerfile and docker-compose files."""
    targets: List[Tuple[Path, str]] = []
    seen: Set[Path] = set()
    for raw in paths:
        path = Path(raw)
        if path.is_file():
            resolved = path.resolve()
            if resolved in seen:
                continue
            seen.add(resolved)
            kind = _classify_file(path)
            if kind is None:
                kind = "compose" if path.suffix.lower() in (".yml", ".yaml") else "dockerfile"
            targets.append((path, kind))
        elif path.is_dir():
            for child in sorted(path.rglob("*")):
                if not child.is_file() or any(part in SKIP_DIRS for part in child.parts):
                    continue
                kind = _classify_file(child)
                if kind is None:
                    continue
                resolved = child.resolve()
                if resolved not in seen:
                    seen.add(resolved)
                    targets.append((child, kind))
    return targets


def audit_paths(paths: Sequence[Path], *, ignore_rules: Sequence[str] = ()) -> AuditReport:
    """Audit all Dockerfile and docker-compose files under the given paths."""
    targets = collect_target_files(paths)
    ignored = {r.upper() for r in ignore_rules}
    report = AuditReport(files_scanned=len(targets))

    for file_path, kind in targets:
        text = file_path.read_text(encoding="utf-8", errors="replace")
        if kind == "compose":
            found = audit_compose_text(text, str(file_path))
        else:
            found = audit_dockerfile_text(text, str(file_path))
        for item in found:
            if item.rule_id.upper() not in ignored:
                report.findings.append(item)

    return report


def format_report(report: AuditReport) -> str:
    lines = [
        f"dockaudit: scanned {report.files_scanned} file(s), "
        f"{len(report.findings)} finding(s) ({report.high_count} high, {report.medium_count} medium)"
    ]
    if not report.findings:
        lines.append("No issues found.")
        return "\n".join(lines)

    lines.append("")
    for item in report.findings:
        lines.append(f"  [{item.severity}] {item.rule_id} {item.file}:{item.line} - {item.message}")
        lines.append(f"      hint: {item.hint}")
    return "\n".join(lines)
