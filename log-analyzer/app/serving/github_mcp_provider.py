"""Scoped, read-only GitHub MCP mappings and evidence normalization."""

from __future__ import annotations

import ast
import hashlib
import json
import base64
import binascii
import posixpath
import re
from datetime import datetime
from typing import Any, Mapping, Sequence
from urllib.parse import quote

from app.shared.schemas import EvidenceRecord

MAX_GITHUB_RESULTS = 8
MAX_GITHUB_LINES = 200
MAX_GITHUB_CHARS = 6000
MAX_GITHUB_DIFF_CHARS = 1800
RESTRICTED_PATH_COMPONENTS = frozenset({
    "fixtures", "evaluations", "evals", "tests", "test", "docs", "documentation",
    ".github", ".git", "demo-controller",
})
RESTRICTED_FILENAMES = frozenset({".env", ".env.example", "id_rsa", "id_ed25519", "credentials.json", "secrets.yaml", "secrets.yml"})

GITHUB_CAPABILITIES: dict[str, tuple[str, ...]] = {
    "search_code": ("search_code",),
    "get_file_contents": ("get_file_contents",),
    "list_commits": ("list_commits",),
}

class GitHubMCPMappingError(ValueError):
    """A GitHub request falls outside the explicitly authorized scope."""


class GitHubBranchResolutionError(GitHubMCPMappingError):
    """An authorized branch could not be safely pinned to one immutable commit."""

    def __init__(self, message: str, *, details: Mapping[str, Any] | None = None):
        super().__init__(message)
        self.details = dict(details or {})


_GENERIC_SYMBOL_RE = re.compile(
    r"^\s*(?:(?P<dec>@[A-Za-z_][A-Za-z0-9_.]*\([^)]*\))|"
    r"(?:export\s+)?(?:async\s+)?(?P<kind>def|class|function|func)\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)|"
    r"(?:const|let|var)\s+(?P<cname>[A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:async\s+)?\()"
)


def _extract_symbol_line_map(
    lines: Sequence[str],
    *,
    lo: int,
    hi: int,
    max_items: int = 24,
) -> list[str]:
    """Return a compact line-numbered symbol/route map for lines outside [lo, hi]."""
    if not lines:
        return []
    entries: list[tuple[int, str]] = []
    source = "\n".join(lines)
    try:
        tree = ast.parse(source)
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            lineno = getattr(node, "lineno", None)
            if not isinstance(lineno, int) or (lo <= lineno <= hi):
                continue
            # Restrict to module-level or class-level definitions (col_offset <= 4) to avoid noise.
            if getattr(node, "col_offset", 0) > 4:
                continue
            kind = "class" if isinstance(node, ast.ClassDef) else ("async def" if isinstance(node, ast.AsyncFunctionDef) else "def")
            dec_hint = ""
            decs = getattr(node, "decorator_list", ()) or ()
            if decs:
                dec_src = (lines[decs[0].lineno - 1] or "").strip() if 1 <= getattr(decs[0], "lineno", 0) <= len(lines) else ""
                if dec_src.startswith("@") and len(dec_src) <= 48:
                    dec_hint = f"{dec_src} "
            entries.append((lineno, f"L{lineno} {dec_hint}{kind} {node.name}".strip()))
        entries.sort(key=lambda item: item[0])
        return [label for _, label in entries[:max_items]]
    except SyntaxError:
        pass

    for idx, raw_line in enumerate(lines, 1):
        if lo <= idx <= hi:
            continue
        m = _GENERIC_SYMBOL_RE.match(raw_line)
        if not m:
            continue
        if m.group("dec"):
            entries.append((idx, f"L{idx} {m.group('dec')[:48]}"))
        elif m.group("kind") and m.group("name"):
            entries.append((idx, f"L{idx} {m.group('kind')} {m.group('name')}"))
        elif m.group("cname"):
            entries.append((idx, f"L{idx} {m.group('cname')}"))
        if len(entries) >= max_items:
            break
    return [label for _, label in entries]


def _format_excerpt_footer(
    *,
    line_start: int,
    line_end: int,
    total_lines: int,
    remaining_range: str,
    symbols: Sequence[str],
    max_footer_chars: int = 850,
) -> str:
    """Build a bounded line-range and symbol-map footer within MAX_GITHUB_CHARS."""
    parts = [
        f"# Excerpt lines {line_start}-{line_end} of {total_lines}; "
        f"pass start_line/end_line to inspect lines {remaining_range}."
    ]
    if symbols:
        sym_text = ", ".join(symbols)
        line = f"# Symbols outside excerpt: {sym_text}"
        if len(parts[0]) + 1 + len(line) > max_footer_chars:
            keep = max(40, max_footer_chars - len(parts[0]) - len("# Symbols outside excerpt: ...") - 2)
            line = f"# Symbols outside excerpt: {sym_text[:keep].rstrip(', ')}..."
        parts.append(line)
    return "\n".join(parts)[:max_footer_chars]


def select_github_remote_tool(capability: str, discovered_and_approved: set[str]) -> str | None:
    return next((n for n in GITHUB_CAPABILITIES.get(capability, ()) if n in discovered_and_approved), None)


def _repo(config: Mapping[str, Any]) -> str:
    owner = str(config.get("repository_owner") or "").strip()
    name = str(config.get("repository_name") or "").strip()
    # Legacy repository config remains readable for migration compatibility.
    if not owner or not name:
        repos = config.get("repositories") or []
        if isinstance(repos, str):
            repos = [x.strip() for x in repos.split(",") if x.strip()]
        if len(repos) == 1 and "/" in str(repos[0]):
            owner, name = str(repos[0]).split("/", 1)
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", owner) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", name):
        raise GitHubMCPMappingError("Exactly one authorized GitHub repository owner and name are required.")
    return f"{owner}/{name}"


def _directories(config: Mapping[str, Any]) -> tuple[str, ...]:
    raw = config.get("source_directories") or []
    if isinstance(raw, str):
        raw = [p.strip() for p in raw.split(",") if p.strip()]
    safe = tuple(sorted({normalize_github_path(p).rstrip("/") for p in raw if str(p).strip()}))
    if not safe or any(not p for p in safe):
        raise GitHubMCPMappingError("At least one authorized source directory is required.")
    return safe


def normalize_github_path(raw: Any) -> str:
    value = str(raw or "")
    if not value or value.startswith("/") or "\\" in value or "%" in value:
        raise GitHubMCPMappingError("A normalized repository-relative path is required.")
    if any(ord(ch) < 32 for ch in value):
        raise GitHubMCPMappingError("Invalid repository path.")
    normalized = posixpath.normpath(value)
    if normalized in {".", ".."} or normalized.startswith("../") or normalized != value.rstrip("/"):
        raise GitHubMCPMappingError("Path traversal or ambiguous path rejected.")
    if any(part in {".git", ".github"} for part in normalized.split("/")):
        raise GitHubMCPMappingError("Restricted repository path rejected.")
    return normalized


def _path_allowed(path: str, directories: Sequence[str]) -> bool:
    normalized = normalize_github_path(path)
    components = [p.lower() for p in normalized.split("/")]
    if any(part in RESTRICTED_PATH_COMPONENTS for part in components) or any(part.startswith(".env") for part in components):
        return False
    if components[-1] in RESTRICTED_FILENAMES or components[-1].endswith((".pem", ".key", ".p12", ".pfx")):
        return False
    return any(normalized == d or normalized.startswith(d + "/") for d in directories)


def _ref(request: Mapping[str, Any], config: Mapping[str, Any]) -> str:
    refs = config.get("authorized_refs") or []
    if isinstance(refs, str): refs = [x.strip() for x in refs.split(",") if x.strip()]
    ref = str(request.get("ref") or request.get("branch") or config.get("authorized_ref") or config.get("base_branch") or (refs[0] if refs else "")).strip()
    if not ref or len(ref) > 200 or ref.startswith("-") or ".." in ref or any(c in ref for c in "~^:?*[\\") or ref.endswith("/") or "//" in ref:
        raise GitHubMCPMappingError("A single authorized branch or reference is required.")
    authorized = config.get("authorized_refs") or []
    if isinstance(authorized, str):
        authorized = [x.strip() for x in authorized.split(",") if x.strip()]
    base = str(config.get("authorized_ref") or config.get("base_branch") or "").strip()
    allowed = {str(x).strip() for x in authorized if str(x).strip()}
    if base:
        allowed.add(base)
    if not allowed or ref not in allowed:
        raise GitHubMCPMappingError("Requested branch or reference is outside the authorized reference allowlist.")
    return ref


def build_github_remote_arguments(capability: str, schema: Mapping[str, Any], request: Mapping[str, Any], config: Mapping[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    props = schema.get("properties") if isinstance(schema.get("properties"), Mapping) else {}
    repo = _repo(config)
    owner, name = repo.split("/", 1)
    dirs = _directories(config)
    args: dict[str, Any] = {"owner": owner, "repo": name}
    context: dict[str, Any] = {"repository": repo, "directories": dirs}
    if capability == "search_code":
        query = str(request.get("query") or "").strip()
        if not query or len(query) > 120 or re.search(r"(?:^|\s)(?:repo|org|user|path|filename|extension|language|in|is|size):", query, re.I) or any(ord(c) < 32 for c in query):
            raise GitHubMCPMappingError("Search must be a plain code term; repository/path qualifiers are constructed by authorization.")
        ref = _ref(request, config)
        ref_key = "ref" if "ref" in props else None
        if not ref_key:
            raise GitHubMCPMappingError("Discovered GitHub search tool cannot be constrained to the authorized reference; source search is disabled for this server schema.")
        args["query"] = " ".join([f'repo:{repo}', *(f'path:{d}' for d in dirs), f'"{query.replace(chr(34), "")}"'])
        args[ref_key] = ref
        if "perPage" in props: args["perPage"] = min(MAX_GITHUB_RESULTS, int(request.get("limit") or MAX_GITHUB_RESULTS))
        if "page" in props: args["page"] = 1
        if "fields" in props: args["fields"] = ["path", "sha", "html_url", "text_matches"]
        context.update({"ref": ref, "query": query})
    elif capability == "get_file_contents":
        path = normalize_github_path(request.get("path"))
        if not _path_allowed(path, dirs): raise GitHubMCPMappingError("File path is outside authorized source directories.")
        ref = _ref(request, config)
        resolved_sha = request.get("_authorized_resolved_sha")
        if resolved_sha is not None:
            if "sha" not in props or not re.fullmatch(r"[0-9a-fA-F]{40}", str(resolved_sha)):
                raise GitHubMCPMappingError("Discovered file tool cannot be pinned to the verified commit SHA.")
            args.update({"path": path, "sha": str(resolved_sha)})
        else:
            ref_key = next((key for key in ("ref", "sha") if key in props), None)
            if not ref_key:
                raise GitHubMCPMappingError("Discovered file tool cannot be constrained to an authorized reference.")
            args.update({"path": path, ref_key: ref})
        if "fields" in props: args["fields"] = ["name", "path", "type", "size"]
        context.update({"path": path, "ref": ref, "start_line": max(1, int(request.get("start_line") or 1))})
        if request.get("end_line") is not None:
            context["end_line"] = max(context["start_line"], int(request["end_line"]))
        if resolved_sha is not None:
            context.update({"resolved_sha": str(resolved_sha), "require_immutable_resource": True})
    elif capability == "list_commits":
        ref = _ref(request, config)
        # This tool returns repository-wide commits; do not surface messages.
        ref_key = next((key for key in ("sha", "ref") if key in props), None)
        if not ref_key:
            raise GitHubMCPMappingError("Discovered commit-list tool cannot be constrained to an authorized reference.")
        args[ref_key] = ref
        if "perPage" in props: args["perPage"] = min(5, int(request.get("limit") or 5))
        if "page" in props: args["page"] = 1
        context["ref"] = ref
    elif capability == "get_commit":
        ref = _ref(request, config)
        sha = str(request.get("sha") or "").strip()
        if not re.fullmatch(r"[0-9a-fA-F]{40}", sha): raise GitHubMCPMappingError("A full commit SHA is required.")
        args["sha"] = sha
        context.update({"ref": ref, "sha": sha})
    else:
        raise GitHubMCPMappingError("Unsupported GitHub capability.")
    required = schema.get("required") or []
    if any(key not in args for key in required):
        raise GitHubMCPMappingError("Discovered GitHub tool has unsupported required arguments.")
    return args, context


def extract_single_commit_sha(response: Mapping[str, Any]) -> str:
    """Extract exactly one validated commit SHA from a bounded list_commits result."""
    if response.get("truncated"):
        raise GitHubMCPMappingError("Branch head resolution response was truncated.")
    if response.get("is_error"):
        raise GitHubMCPMappingError("Branch head resolution returned an MCP error.")
    value = _content(response)
    if isinstance(value, Mapping):
        rows = next((value.get(key) for key in ("commits", "items", "results") if isinstance(value.get(key), list)), None)
        if rows is None:
            rows = [value] if isinstance(value.get("sha"), str) else []
    elif isinstance(value, list):
        rows = value
    else:
        rows = []
    shas = [str(row.get("sha")) for row in rows if isinstance(row, Mapping) and isinstance(row.get("sha"), str) and re.fullmatch(r"[0-9a-fA-F]{40}", str(row.get("sha")))]
    if len(rows) != 1 or len(shas) != 1:
        raise GitHubMCPMappingError("Branch head resolution must return exactly one commit with a full SHA.")
    return shas[0].lower()


def _walk(value: Any):
    if isinstance(value, Mapping):
        yield value
        for child in value.values(): yield from _walk(child)
    elif isinstance(value, list):
        for child in value: yield from _walk(child)


def _content(response: Mapping[str, Any]) -> Any:
    value = response.get("structured_content")
    if value is not None:
        value = _decode_json_layers(value)
        resources = response.get("resource_content")
        if isinstance(resources, list) and resources:
            return {"structured": value, "resource_content": resources}
        return value
    resources = response.get("resource_content")
    if isinstance(resources, list) and resources:
        return {"resource_content": resources}
    for txt in response.get("text_content") or []:
        decoded = _decode_json_layers(txt)
        if decoded is not txt:
            return decoded
    return response.get("text_content") or []


def _decode_json_layers(value: Any, depth: int = 0) -> Any:
    """Unwrap MCP JSON text envelopes without interpreting ordinary source text."""
    if depth >= 4:
        return value
    if isinstance(value, str):
        try:
            decoded = json.loads(value)
        except (TypeError, ValueError):
            return value
        return _decode_json_layers(decoded, depth + 1)
    if isinstance(value, Mapping):
        # A few MCP adapters put a JSON-serialized result in a text field.
        return {k: _decode_json_layers(v, depth + 1) if isinstance(v, (str, Mapping, list)) else v for k, v in value.items()}
    if isinstance(value, list):
        return [_decode_json_layers(v, depth + 1) if isinstance(v, (str, Mapping, list)) else v for v in value]
    return value


def _source_payloads(value: Any):
    """Yield source-bearing fields from GitHub MCP content/resource blocks."""
    for row in _walk(value):
        kind = str(row.get("type") or "").lower()
        resource = row.get("resource") if isinstance(row.get("resource"), Mapping) else row
        mime = str(resource.get("mimeType") or resource.get("mime_type") or row.get("mimeType") or "").lower()
        uri = resource.get("uri") or row.get("uri")
        # GitHub's RepositoryContentsOutput represents files as content blocks;
        # the leading text block is a status message, while resource text/blob is the file.
        if kind in {"resource", "embeddedresource"} or "resource" in row:
            text = resource.get("text")
            if isinstance(text, str) and text:
                yield text, uri, mime, "resource_text"
            blob = resource.get("blob")
            if isinstance(blob, str) and blob:
                try:
                    data = base64.b64decode(blob, validate=True)
                except (binascii.Error, ValueError):
                    yield None, uri, mime, "invalid_base64"
                    continue
                try:
                    decoded = data.decode("utf-8", errors="strict")
                except UnicodeDecodeError:
                    yield None, uri, mime, "unsupported_encoding"
                    continue
                if b"\x00" in data:
                    yield None, uri, mime, "binary_content"
                else:
                    yield decoded, uri, mime, "resource_blob_utf8"
        # Some servers return a direct source field instead of a resource.
        elif isinstance(row.get("decodedContent"), str):
            yield row["decodedContent"], uri, mime, "decoded_content"
        elif isinstance(row.get("content"), str):
            yield row["content"], uri, mime, "content"
        elif isinstance(row.get("text"), str) and kind not in {"text", ""}:
            yield row["text"], uri, mime, "text"


def _resource_uri_diagnostic(uri: Any, *, repository: str, ref: str, path: str, resolved_sha: str | None = None, require_uri: bool = True, require_commit_sha: bool = False) -> dict[str, Any]:
    """Parse and validate official GitHub MCP repository resource URIs."""
    from urllib.parse import unquote, urlsplit

    if not isinstance(uri, str) or not uri:
        return {"uri": None, "accepted": not require_uri, "reason": "resource_uri_missing" if require_uri else None, "parsed_repository": None, "parsed_ref": None, "parsed_path": None, "expected_repository": repository, "expected_ref": ref, "expected_path": path}
    try:
        parsed = urlsplit(uri)
        raw_segments = [part for part in parsed.path.split("/") if part]
        if any(re.search(r"%(?![0-9A-Fa-f]{2})", part) for part in [parsed.netloc, *raw_segments]):
            raise ValueError("invalid_percent_encoding")
        segments = [unquote(part, errors="strict") for part in raw_segments]
        decoded_authority = unquote(parsed.netloc, errors="strict")
    except (ValueError, UnicodeDecodeError):
        return {"uri": _safe_resource_uri(uri), "accepted": False, "reason": "invalid_uri_encoding", "parsed_repository": None, "parsed_ref": None, "parsed_path": None, "expected_repository": repository, "expected_ref": ref, "expected_path": path}

    owner, name = repository.split("/", 1)
    if "@" in parsed.netloc or ":" in parsed.netloc:
        return {"uri": _safe_resource_uri(uri), "accepted": False, "reason": "resource_uri_authority_not_allowed", "parsed_repository": None, "parsed_ref": None, "parsed_path": None, "expected_repository": repository, "expected_ref": ref, "expected_path": path}
    uri_owner = decoded_authority
    parsed_repository = f"{uri_owner}/{segments[0]}" if parsed.scheme == "repo" and segments else None
    uri_ref = None
    uri_path = None
    uri_path_parts: list[str] | None = None
    ref_kind = None
    reason = None
    if parsed.query or parsed.fragment:
        reason = "resource_uri_query_or_fragment_not_allowed"
    elif parsed.scheme != "repo" or not uri_owner:
        reason = "unsupported_resource_uri_scheme"
    elif uri_owner.casefold() != owner.casefold() or not segments or segments[0].casefold() != name.casefold():
        reason = "repository_mismatch"
    else:
        tail = segments[1:]
        if len(tail) >= 2 and tail[0] == "contents":
            ref_kind = "default"
            uri_path_parts = tail[1:]
            uri_path = "/".join(uri_path_parts)
            reason = "resource_ref_unverifiable"
        elif len(tail) >= 4 and tail[0:2] == ["refs", "heads"]:
            # The official template expands branch as one URI component, with '/' percent-encoded.
            branch = tail[2]
            if tail[3] != "contents":
                reason = "resource_uri_missing_contents_marker"
            else:
                uri_ref = f"refs/heads/{branch}"
                ref_kind = "branch"
                uri_path_parts = tail[4:]
                uri_path = "/".join(uri_path_parts)
        elif len(tail) >= 4 and tail[0:2] == ["refs", "tags"]:
            tag = tail[2]
            if tail[3] != "contents": reason = "resource_uri_missing_contents_marker"
            else:
                uri_ref = f"refs/tags/{tag}"
                ref_kind = "tag"
                uri_path_parts = tail[4:]
                uri_path = "/".join(uri_path_parts)
        elif len(tail) >= 3 and tail[0] == "sha":
            sha = tail[1]
            if tail[2] != "contents": reason = "resource_uri_missing_contents_marker"
            else:
                uri_ref = sha
                ref_kind = "commit_sha"
                uri_path_parts = tail[3:]
                uri_path = "/".join(uri_path_parts)
        elif len(tail) >= 6 and tail[0:2] == ["refs", "pull"] and tail[3:5] == ["head", "contents"]:
            uri_ref = f"refs/pull/{tail[2]}/head"
            ref_kind = "pull_request"
            uri_path_parts = tail[5:]
            uri_path = "/".join(uri_path_parts)
        else:
            reason = "unsupported_resource_uri_template"

        if reason is None and uri_path_parts != path.split("/"):
            reason = "resource_path_mismatch"
        if reason is None and ref_kind == "branch":
            branch = str(uri_ref).removeprefix("refs/heads/")
            allowed_branch = ref.removeprefix("refs/heads/")
            if branch != allowed_branch:
                reason = "resource_ref_mismatch"
        elif reason is None and ref_kind == "tag":
            tag = str(uri_ref).removeprefix("refs/tags/")
            allowed_tag = ref.removeprefix("refs/tags/")
            if ref.startswith("refs/tags/") and tag == allowed_tag:
                pass
            elif not ref.startswith("refs/") and tag == ref:
                pass
            else:
                reason = "resource_ref_mismatch"
        elif reason is None and ref_kind == "commit_sha":
            candidate_sha = str(uri_ref)
            expected_sha = resolved_sha or (ref if re.fullmatch(r"[0-9a-fA-F]{40}", ref) else None)
            if re.fullmatch(r"[0-9a-fA-F]{40}", candidate_sha) and expected_sha and re.fullmatch(r"[0-9a-fA-F]{40}", str(expected_sha)) and candidate_sha.lower() == str(expected_sha).lower():
                pass
            else:
                reason = "resource_commit_ref_unverifiable" if not expected_sha else "resource_ref_mismatch"
        elif reason is None and ref_kind == "pull_request":
            if uri_ref != ref:
                reason = "resource_ref_mismatch"
        if reason is None and require_commit_sha and ref_kind != "commit_sha":
            reason = "resource_not_pinned_to_commit"

    # URI query/fragment/user-info are intentionally omitted from diagnostics.
    safe_uri = _safe_resource_uri(uri)
    accepted = reason is None
    return {"uri": safe_uri, "accepted": accepted, "reason": reason, "parsed_repository": parsed_repository, "parsed_ref": uri_ref, "parsed_ref_kind": ref_kind, "parsed_path": uri_path, "expected_repository": repository, "expected_ref": ref, "expected_path": path, "resolved_sha_available": bool(resolved_sha)}


def _safe_resource_uri(uri: str) -> str:
    from urllib.parse import urlsplit
    try:
        parsed = urlsplit(uri)
        authority = parsed.netloc.rsplit("@", 1)[-1]
        return f"{parsed.scheme}://{authority}{parsed.path}"[:1000]
    except ValueError:
        return "[invalid resource URI]"


def classify_directory_entry(response: Mapping[str, Any], *, parent_path: str, target_path: str) -> str | None:
    """Return the normalized entry type ('file', 'dir', 'symlink', etc.) from a directory listing."""
    parent = normalize_github_path(parent_path) if parent_path else ""
    expected = normalize_github_path(target_path)
    value = _content(response)
    if isinstance(value, Mapping) and isinstance(value.get("entries"), list):
        value = value["entries"]
    for row in _walk(value):
        entry_path = row.get("path")
        if not isinstance(entry_path, str) and isinstance(row.get("name"), str):
            entry_path = posixpath.join(parent, row["name"])
        if not isinstance(entry_path, str):
            continue
        try:
            normalized = normalize_github_path(entry_path)
        except GitHubMCPMappingError:
            continue
        if normalized == expected:
            entry_type = str(row.get("type") or "").lower().strip()
            return entry_type or None
    return None


def is_regular_file_in_directory_response(response: Mapping[str, Any], *, parent_path: str, file_path: str) -> bool:
    """Require a directory listing to explicitly classify the requested entry as a regular file."""
    return classify_directory_entry(response, parent_path=parent_path, target_path=file_path) == "file"


def extract_directory_entries(
    response: Mapping[str, Any],
    *,
    dir_path: str,
    directories: Sequence[str],
) -> tuple[list[dict[str, str]], int]:
    """Extract authorized regular files and subdirectories from a GitHub directory response."""
    base = normalize_github_path(dir_path)
    value = _content(response)
    if isinstance(value, Mapping) and isinstance(value.get("entries"), list):
        value = value["entries"]
    entries: list[dict[str, str]] = []
    seen_paths: set[str] = set()
    dropped = 0
    for row in _walk(value):
        entry_type = str(row.get("type") or "").lower().strip()
        if entry_type not in {"file", "dir"}:
            if entry_type == "symlink":
                dropped += 1
            continue
        raw_path = row.get("path")
        if not isinstance(raw_path, str) and isinstance(row.get("name"), str):
            raw_path = posixpath.join(base, row["name"])
        if not isinstance(raw_path, str):
            continue
        try:
            normalized = normalize_github_path(raw_path)
        except GitHubMCPMappingError:
            dropped += 1
            continue
        if not _path_allowed(normalized, directories):
            dropped += 1
            continue
        if normalized == base or normalized in seen_paths:
            continue
        seen_paths.add(normalized)
        entries.append({"path": normalized, "type": entry_type})
    entries.sort(key=lambda item: (0 if item["type"] == "file" else 1, item["path"]))
    return entries, dropped


def normalize_github_response(capability: str, remote_name: str, response: Mapping[str, Any], *, config: Mapping[str, Any], context: Mapping[str, Any], max_records: int = MAX_GITHUB_RESULTS) -> tuple[list[EvidenceRecord], dict[str, Any]]:
    if response.get("truncated") or response.get("is_error"):
        reason = str(response.get("truncation_reason") or "response_truncated") if response.get("truncated") else "remote_mcp_error"
        return [], {"truncated": bool(response.get("truncated")), "count": 0, "empty_reason": reason, "response_shape": _shape_summary(response)}
    repo = _repo(config); owner, name = repo.split("/", 1); dirs = _directories(config)
    if capability == "get_file_contents":
        try:
            validated_ref = _ref({"ref": context.get("ref")}, config)
            validated_path = normalize_github_path(context.get("path"))
        except GitHubMCPMappingError:
            return [], {"truncated": False, "count": 0, "empty_reason": "repository_ref_or_path_not_authorized", "response_shape": _shape_summary(response)}
        if validated_ref != context.get("ref") or not _path_allowed(validated_path, dirs):
            return [], {"truncated": False, "count": 0, "empty_reason": "repository_ref_or_path_not_authorized", "response_shape": _shape_summary(response)}
        if context.get("directory_listing_confirmed"):
            entries, dropped = extract_directory_entries(response, dir_path=validated_path, directories=dirs)
            if not entries:
                return [], {"truncated": False, "count": 0, "filtered": dropped, "empty_reason": "no_authorized_directory_entries", "response_shape": _shape_summary(response)}
            listing_lines = [f"{entry['type']} {entry['path']}" for entry in entries[:40]]
            content = "\n".join(listing_lines)
            sha = context.get("resolved_sha")
            permalink = f"https://github.com/{quote(owner)}/{quote(name)}/tree/{quote(str(sha or validated_ref), safe='')}/{quote(validated_path, safe='/')}"
            key = f"github:{repo}:{sha or validated_ref}:{validated_path}:dir:{hashlib.sha256(content.encode()).hexdigest()[:12]}"
            branch_resolution = context.get("branch_resolution") if isinstance(context.get("branch_resolution"), Mapping) else {}
            rec = EvidenceRecord(
                evidence_id="ev-" + hashlib.sha256(key.encode()).hexdigest()[:16],
                source_type="code",
                source="github_mcp",
                timestamp=None,
                summary=f"Authorized source directory listing for {repo}/{validated_path} ({len(entries)} entries).",
                content=content,
                metadata={
                    "provider": "github_mcp",
                    "remote_tool": remote_name,
                    "repository_owner": owner,
                    "repository_name": name,
                    "repository": repo,
                    "path": validated_path,
                    "ref": validated_ref,
                    "commit_sha": sha,
                    "permalink": permalink,
                    "observation_kind": "directory_listing",
                    "directory_entries": entries[:40],
                    "provenance": "official GitHub MCP Streamable HTTP",
                    "branch_resolution_provenance": branch_resolution.get("provenance"),
                    "branch_resolution_remote_tool": branch_resolution.get("remote_tool_name"),
                    "branch_resolution_remote_call_count": branch_resolution.get("remote_call_count"),
                    "branch_resolution_cache_hit": branch_resolution.get("cache_hit"),
                    "content_untrusted": True,
                    "line_numbers_included": False,
                },
            )
            return [rec], {"truncated": len(entries) > 40, "count": 1, "filtered": dropped, "empty_reason": None, "rejected_payloads": {}, "resource_uri_diagnostics": [], "response_shape": _shape_summary(response)}
        if not context.get("regular_file_confirmed"):
            return [], {"truncated": False, "count": 0, "empty_reason": "regular_file_not_confirmed", "response_shape": _shape_summary(response)}
    value = _content(response)
    if capability == "get_file_contents" and isinstance(value, str):
        value = {"content": value}
    records: list[EvidenceRecord] = []; dropped = 0; rejected_payloads: dict[str, int] = {}; resource_uri_diagnostics: list[dict[str, Any]] = []
    source_payloads = list(_source_payloads(value)) if capability == "get_file_contents" else []
    source_consumed = False
    if capability == "get_file_contents" and not source_payloads and isinstance(value, str) and value:
        source_payloads = [(value, None, "", "plain_text")]
    for row in _walk(value):
        if len(records) >= max_records: break
        symbol_name = None
        path = row.get("path") or row.get("filename")
        sha = row.get("sha") or row.get("oid")
        if capability == "get_file_contents":
            if source_payloads and source_consumed:
                continue
            if str(row.get("type") or "").lower() in {"text", "resource", "embeddedresource"}:
                continue
            path = context.get("path")
            entry_type = str(row.get("type") or "").lower()
            if entry_type == "symlink":
                continue
            if isinstance(row.get("name"), str) and isinstance(row.get("type"), str) and not isinstance(row.get("content"), str):
                child = posixpath.join(str(path), str(row["name"]))
                if not _path_allowed(child, dirs): dropped += 1; continue
                content = f"{row['type']} {child}"
                summary = f"Authorized source directory entry: {child}."
                category = "code"
                sha = row.get("sha")
                if entry_type == "symlink": continue
                path = child
            else:
                content = None
            raw = row.get("content") or row.get("text") or row.get("decodedContent")
            if source_payloads:
                raw = None
            if not isinstance(raw, str) and source_payloads:
                # Process all source-bearing blocks once from the outer result;
                # recursive traversal must not recount a rejected URI.
                source_consumed = True
                for candidate, uri, _mime, source_kind in source_payloads:
                    if candidate is None:
                        rejected_payloads[source_kind] = rejected_payloads.get(source_kind, 0) + 1
                        continue
                    uri_check = _resource_uri_diagnostic(uri, repository=repo, ref=str(context.get("ref") or ""), path=str(path), resolved_sha=context.get("resolved_sha"), require_uri=source_kind.startswith("resource_"), require_commit_sha=bool(context.get("require_immutable_resource")))
                    resource_uri_diagnostics.append(uri_check)
                    if not uri_check["accepted"]:
                        mismatch = str(uri_check.get("reason") or "resource_uri_mismatch")
                        rejected_payloads[mismatch] = rejected_payloads.get(mismatch, 0) + 1
                        continue
                    raw = candidate
                    break
            line_start: int | None = None
            line_end: int | None = None
            total_lines: int | None = None
            remaining_line_range: str | None = None
            symbol_line_map: list[str] = []
            if content is None:
                if not isinstance(raw, str): continue
                lines = raw.splitlines(); total_lines = len(lines)
                start = max(1, int(context.get("start_line") or 1))
                req_end = context.get("end_line")
                if lines and start > total_lines:
                    start = max(1, total_lines - MAX_GITHUB_LINES + 1)
                if req_end is not None:
                    lo = min(start, total_lines) if total_lines else 1
                    hi = min(total_lines, max(lo, int(req_end)), lo + MAX_GITHUB_LINES - 1)
                else:
                    lo = max(1, start - 20)
                    hi = min(total_lines, lo + MAX_GITHUB_LINES - 1)
                numbered: list[str] = []
                for n, line in enumerate(lines[lo - 1:hi], lo):
                    item = f"{n}: {line}"
                    candidate = "\n".join([*numbered, item])
                    if len(candidate) > MAX_GITHUB_CHARS:
                        if not numbered:
                            rejected_payloads["source_line_exceeds_excerpt_limit"] = 1
                        break
                    numbered.append(item)
                if numbered:
                    line_start = lo
                    line_end = lo + len(numbered) - 1
                    if lo > 1 or line_end < total_lines:
                        symbol_line_map = _extract_symbol_line_map(lines, lo=line_start, hi=line_end)
                        while numbered:
                            line_end = lo + len(numbered) - 1
                            rem_parts: list[str] = []
                            if lo > 1:
                                rem_parts.append(f"1-{lo - 1}")
                            if line_end < total_lines:
                                rem_parts.append(f"{line_end + 1}-{total_lines}")
                            remaining_line_range = ", ".join(rem_parts)
                            footer = _format_excerpt_footer(
                                line_start=line_start,
                                line_end=line_end,
                                total_lines=total_lines,
                                remaining_range=remaining_line_range,
                                symbols=_extract_symbol_line_map(lines, lo=line_start, hi=line_end),
                            )
                            body = "\n".join(numbered)
                            combined = f"{body}\n{footer}" if footer else body
                            if len(combined) <= MAX_GITHUB_CHARS or len(numbered) == 1:
                                content = combined[:MAX_GITHUB_CHARS]
                                symbol_line_map = _extract_symbol_line_map(lines, lo=line_start, hi=line_end)
                                break
                            numbered.pop()
                    else:
                        content = "\n".join(numbered)
                else:
                    content = ""
                sha = row.get("sha") or context.get("resolved_sha")
                if line_end is not None and line_start is not None and (line_start > 1 or line_end < total_lines):
                    next_hint = f"; pass start_line={line_end + 1} to inspect lines {line_end + 1}-{total_lines}" if line_end < total_lines else ""
                    summary = f"Source excerpt from {repo}/{path} (lines {line_start}-{line_end} of {total_lines}{next_hint})."
                elif line_end is not None and line_start is not None:
                    summary = f"Source excerpt from {repo}/{path} (lines {line_start}-{line_end} of {total_lines})."
                else:
                    summary = f"Source excerpt from {repo}/{path} (lines {lo}-{lo} of {total_lines})."
                excerpt_text = "\n".join(numbered) if numbered else content
                symbol_matches = list(re.finditer(r"^\s*(?:async\s+)?(?:def|class)\s+([A-Za-z_][A-Za-z0-9_]*)", excerpt_text, re.MULTILINE))
                symbol_name = symbol_matches[-1].group(1) if symbol_matches else None
                category = "code"
                if not content:
                    if rejected_payloads.get("source_line_exceeds_excerpt_limit"):
                        continue
                    continue
        elif capability == "search_code":
            if not isinstance(path, str) or not _path_allowed(path, dirs): dropped += 1; continue
            matches = row.get("text_matches") or row.get("matches") or []
            snippets = [str(m.get("fragment") or m.get("text") or "") for m in matches if isinstance(m, Mapping)]
            content = "\n".join(snippets)[:MAX_GITHUB_CHARS]
            if not content: continue
            summary = f"Authorized code search match in {repo}/{path}."; category = "code"
        elif capability == "list_commits":
            commit = row.get("commit") if isinstance(row.get("commit"), Mapping) else row
            sha = row.get("sha")
            if not isinstance(sha, str) or not re.fullmatch(r"[0-9a-fA-F]{40}", sha): continue
            date = ((commit.get("committer") or {}).get("date") if isinstance(commit.get("committer"), Mapping) else None)
            content = f"Commit {sha}; committed_at={date or 'unknown'}. Commit message omitted because this listing is repository-wide."
            summary = f"Repository commit metadata for {sha[:12]} (not a deployment timestamp)."; category = "commit"
        elif capability == "get_commit":
            files = row.get("files")
            if not isinstance(files, list): continue
            scoped = []
            for f in files:
                if not isinstance(f, Mapping) or not isinstance(f.get("filename"), str) or not _path_allowed(f["filename"], dirs):
                    continue
                entry = {k: f.get(k) for k in ("filename", "status", "additions", "deletions", "changes") if f.get(k) is not None}
                patch = f.get("patch")
                if isinstance(patch, str): entry["patch"] = patch[:MAX_GITHUB_DIFF_CHARS]
                scoped.append(entry)
            if not scoped: continue
            sha = row.get("sha") or context.get("sha")
            details = row.get("commit") if isinstance(row.get("commit"), Mapping) else {}
            date = ((details.get("committer") or {}).get("date") if isinstance(details.get("committer"), Mapping) else None)
            content = json.dumps({"sha": sha, "committed_at": date, "files": scoped}, ensure_ascii=False)[:MAX_GITHUB_CHARS]
            path = scoped[0]["filename"]; summary = f"Scoped changes in commit {str(sha)[:12]} for {len(scoped)} authorized source file(s). Commit message omitted."; category = "change"
        else: continue
        if path and not _path_allowed(str(path), dirs): dropped += 1; continue
        if not path: path = ""
        timestamp = None
        if capability == "list_commits":
            try: timestamp = datetime.fromisoformat(str(date).replace("Z", "+00:00")) if date else None
            except ValueError: pass
        permalink = f"https://github.com/{quote(owner)}/{quote(name)}/blob/{quote(str(sha or context.get('ref') or 'HEAD'), safe='')}/{quote(str(path), safe='/')}" if path else f"https://github.com/{owner}/{name}/commit/{sha}"
        key = f"github:{repo}:{sha or context.get('ref')}:{path}:{category}:{hashlib.sha256(content.encode()).hexdigest()[:12]}"
        branch_resolution = context.get("branch_resolution") if isinstance(context.get("branch_resolution"), Mapping) else {}
        rec_meta: dict[str, Any] = {
            "provider": "github_mcp",
            "remote_tool": remote_name,
            "repository_owner": owner,
            "repository_name": name,
            "repository": repo,
            "path": path or None,
            "ref": context.get("ref"),
            "commit_sha": sha,
            "permalink": permalink,
            "symbol_name": symbol_name,
            "provenance": "official GitHub MCP Streamable HTTP",
            "branch_resolution_provenance": branch_resolution.get("provenance"),
            "branch_resolution_remote_tool": branch_resolution.get("remote_tool_name"),
            "branch_resolution_remote_call_count": branch_resolution.get("remote_call_count"),
            "branch_resolution_cache_hit": branch_resolution.get("cache_hit"),
            "content_untrusted": True,
            "line_numbers_included": capability == "get_file_contents" and bool(content) and bool(re.match(r"\s*\d+: ", content)),
        }
        if capability == "get_file_contents" and category == "code":
            if line_start is not None:
                rec_meta["line_start"] = line_start
            if line_end is not None:
                rec_meta["line_end"] = line_end
            if total_lines is not None:
                rec_meta["total_lines"] = total_lines
            if remaining_line_range:
                rec_meta["remaining_line_range"] = remaining_line_range
            if symbol_line_map:
                rec_meta["symbol_line_map"] = symbol_line_map[:12]
        records.append(EvidenceRecord(evidence_id="ev-" + hashlib.sha256(key.encode()).hexdigest()[:16], source_type=category, source="github_mcp", timestamp=timestamp, summary=summary, content=content, metadata=rec_meta))
    reason = None
    if not records:
        if rejected_payloads.get("source_line_exceeds_excerpt_limit"): reason = "source_line_exceeds_excerpt_limit"
        elif rejected_payloads.get("unsupported_encoding"): reason = "unsupported_file_encoding"
        elif rejected_payloads.get("invalid_base64"): reason = "invalid_resource_base64"
        elif resource_uri_diagnostics and not any(item.get("accepted") for item in resource_uri_diagnostics): reason = resource_uri_diagnostics[0].get("reason") or "resource_uri_mismatch"
        elif rejected_payloads.get("resource_path_mismatch"): reason = "resource_path_mismatch"
        elif rejected_payloads.get("resource_ref_mismatch"): reason = "resource_ref_mismatch"
        elif rejected_payloads.get("resource_ref_unverifiable"): reason = "resource_ref_unverifiable"
        elif rejected_payloads.get("resource_commit_ref_unverifiable"): reason = "resource_commit_ref_unverifiable"
        elif rejected_payloads.get("unsupported_resource_uri_template"): reason = "unsupported_resource_uri_template"
        elif capability == "get_file_contents" and not source_payloads: reason = "no_source_content_block"
        elif capability == "get_file_contents": reason = "source_content_not_extractable"
        else: reason = "no_authorized_evidence"
    return records, {"truncated": dropped > 0 or len(records) >= max_records, "count": len(records), "filtered": dropped, "empty_reason": reason, "rejected_payloads": rejected_payloads, "resource_uri_diagnostics": resource_uri_diagnostics, "response_shape": _shape_summary(response)}


def _shape_summary(value: Any) -> dict[str, Any]:
    """Return structural metadata only; response text is never included."""
    structured = value.get("structured_content") if isinstance(value, Mapping) else None
    texts = value.get("text_content") if isinstance(value, Mapping) else None
    blocks = [str(item.get("type") or "mapping") if isinstance(item, Mapping) else type(item).__name__ for item in structured] if isinstance(structured, list) else []
    resources = value.get("resource_content") if isinstance(value, Mapping) else None
    return {"top_level_keys": sorted(str(k) for k in value.keys()) if isinstance(value, Mapping) else [], "structured_type": type(structured).__name__ if structured is not None else None, "structured_keys": sorted(str(k) for k in structured.keys()) if isinstance(structured, Mapping) else [], "content_block_types": blocks, "resource_block_count": len(resources) if isinstance(resources, list) else 0, "text_block_count": len(texts) if isinstance(texts, list) else 0, "text_char_lengths": [len(x) for x in texts if isinstance(x, str)] if isinstance(texts, list) else []}
