#!/usr/bin/env python3
"""Measure inherited supply chain risk signals from CycloneDX SBOMs.

Pipeline:
1. Parse CycloneDX JSON SBOMs, collect Syft location paths across duplicates,
   exclude components appearing solely in test fixtures, normalize base PURLs,
   and split non-registry vs. unversioned entries.
2. Query OSV batch API for known vulnerabilities across versioned PURLs.
3. Resolve dependencies to source repositories (GitHub and non-GitHub hosts) via
   direct Go/GitHub PURL extraction and deps.dev v3 fallback.
4. Query OpenSSF Scorecard API for top-level targets and resolved GitHub repos.
5. Write results/dependencies.csv, results/summary.json, and print terminal summary.
"""

from __future__ import annotations

import csv
import json
import random
import threading
import time
import urllib.parse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import requests

TARGETS = [
    {
        "name": "scorecard",
        "language": "Go",
        "repo": "github.com/ossf/scorecard",
        "sbom_path": Path("sboms/scorecard.cdx.json"),
    },
    {
        "name": "poetry",
        "language": "Python",
        "repo": "github.com/python-poetry/poetry",
        "sbom_path": Path("sboms/poetry.cdx.json"),
    },
    {
        "name": "ripgrep",
        "language": "Rust",
        "repo": "github.com/BurntSushi/ripgrep",
        "sbom_path": Path("sboms/ripgrep.cdx.json"),
    },
]

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
DEPS_DEV_VERSION_URL = (
    "https://api.deps.dev/v3/systems/{system}/packages/{package}/versions/{version}"
)
SCORECARD_PROJECT_URL = "https://api.securityscorecards.dev/projects/{repo}"

OSV_BATCH_SIZE = 100
MAX_WORKERS = 6
REQUEST_TIMEOUT_S = 20
MAX_RETRIES = 4

KEY_CHECKS = (
    "Maintained",
    "Branch-Protection",
    "Pinned-Dependencies",
    "Vulnerabilities",
)

SCORECARD_STATUSES = (
    "SCORED",
    "MISSING_SCORECARD",
    "NON_GITHUB_SOURCE_REPO",
    "MISSING_SOURCE_REPO",
    "NO_REGISTRY_PURL",
    "UNVERSIONED_PURL",
    "API_ERROR",
)

OSV_STATUSES = (
    "OK",
    "NO_REGISTRY_PURL",
    "UNVERSIONED_PURL",
    "API_ERROR",
)

DEPS_DEV_SYSTEMS = {
    "golang": "go",
    "pypi": "pypi",
    "cargo": "cargo",
    "maven": "maven",
    "npm": "npm",
    "nuget": "nuget",
    "gem": "rubygems",
}

NON_REPO_GITHUB_SEGMENTS = {
    "about",
    "apps",
    "explore",
    "features",
    "marketplace",
    "orgs",
    "pricing",
    "search",
    "security",
    "settings",
    "sponsors",
    "topics",
    "users",
}

KNOWN_NON_GITHUB_HOSTS = {
    "bitbucket.org",
    "code.gitea.io",
    "codeberg.org",
    "git.sr.ht",
    "gitea.com",
    "gitlab.com",
    "go.googlesource.com",
    "gopkg.in",
    "launchpad.net",
    "pagure.io",
    "sr.ht",
}

NON_SOURCE_WEB_HOSTS = {
    "central.sonatype.com",
    "crates.io",
    "docs.rs",
    "maven.apache.org",
    "npmjs.com",
    "pkg.go.dev",
    "pypi.org",
    "readthedocs.io",
    "readthedocs.org",
    "rubygems.org",
    "search.maven.org",
    "www.npmjs.com",
}

TWO_SEGMENT_NON_GITHUB_HOSTS = {
    "bitbucket.org",
    "code.gitea.io",
    "codeberg.org",
    "git.sr.ht",
    "gitea.com",
    "sr.ht",
}

LINK_LABEL_PRIORITY = {
    "SOURCE_REPO": 0,
    "HOMEPAGE": 1,
    "REPOSITORY": 2,
}

FIXTURE_PATH_SEGMENTS = {"testdata", "fixtures", "tests", "test"}

_THREAD_LOCAL = threading.local()


def get_session() -> requests.Session:
    """Return a thread-local requests.Session."""
    session = getattr(_THREAD_LOCAL, "session", None)
    if session is None:
        session = requests.Session()
        session.headers.update({"User-Agent": "oss-inherited-risk-poc/0.2"})
        _THREAD_LOCAL.session = session
    return session


def request_with_retry(
    method: str,
    url: str,
    *,
    json_payload: dict[str, Any] | None = None,
    timeout: int = REQUEST_TIMEOUT_S,
    max_attempts: int = MAX_RETRIES,
) -> tuple[requests.Response | None, str | None]:
    """Send an HTTP request with retry/backoff on 429, 5xx, and transport errors."""
    session = get_session()
    last_error = "unknown error"

    for attempt in range(max_attempts):
        try:
            resp = session.request(method, url, json=json_payload, timeout=timeout)
        except requests.RequestException as exc:
            last_error = str(exc)
            if attempt < max_attempts - 1:
                time.sleep(0.5 * (2**attempt) + random.uniform(0, 0.25))
                continue
            return None, last_error

        if resp.status_code == 429 or 500 <= resp.status_code < 600:
            last_error = f"HTTP {resp.status_code}"
            if attempt < max_attempts - 1:
                retry_after = resp.headers.get("Retry-After", "").strip()
                if retry_after.isdigit():
                    delay = min(float(retry_after), 15.0)
                else:
                    delay = 0.5 * (2**attempt) + random.uniform(0, 0.25)
                time.sleep(delay)
                continue
            return None, last_error

        return resp, None

    return None, last_error


def is_test_fixture_path(path: str) -> bool:
    """Return True when a Syft location path belongs to test fixtures/testdata."""
    norm = path.replace("\\", "/").lstrip("/")
    parts = [p.lower() for p in norm.split("/") if p]
    return any(part in FIXTURE_PATH_SEGMENTS for part in parts)


def extract_syft_locations(component: dict[str, Any]) -> list[str]:
    """Extract normalized relative syft:location:*:path values from a component."""
    locations: list[str] = []
    for prop in component.get("properties", []):
        name = prop.get("name", "")
        if name.startswith("syft:location:") and name.endswith(":path"):
            val = (prop.get("value") or "").replace("\\", "/").lstrip("/").strip()
            if val:
                locations.append(val)
    return locations


def parse_versioned_purl(raw_purl: str) -> dict[str, str] | None:
    """Parse a base versioned PURL (pkg:<eco>/<name>@<version>) or return None."""
    if not raw_purl:
        return None

    # Strip subpath (#...) and qualifiers (?...) before validating.
    base = raw_purl.split("#", 1)[0].split("?", 1)[0].strip()
    if not base.startswith("pkg:"):
        return None

    body = base[4:]
    if "/" not in body:
        return None
    eco, rest = body.split("/", 1)
    if not eco or "@" not in rest:
        return None

    name_raw, ver_raw = rest.rsplit("@", 1)
    if not name_raw or not ver_raw or ver_raw.upper() == "UNKNOWN":
        return None

    # Exclude malformed template placeholders such as %24/.github.
    if eco == "github" and (name_raw.startswith("%24/") or name_raw.startswith("$/")):
        return None

    return {
        "base_purl": base,
        "ecosystem": eco,
        "name_raw": name_raw,
        "version_raw": ver_raw,
        "package_name": urllib.parse.unquote(name_raw),
        "version": urllib.parse.unquote(ver_raw),
    }


def classify_non_versioned_entry(
    comp_name: str, comp_version: str, raw_purl: str
) -> str:
    """Classify non-versioned/unmapped entries into UNVERSIONED_PURL or NO_REGISTRY_PURL."""
    base_purl = raw_purl.split("#", 1)[0].split("?", 1)[0].strip()
    if (
        not comp_version
        or comp_version.upper() == "UNKNOWN"
        or comp_name.startswith("$/")
        or "%24/" in raw_purl
        or "$/" in raw_purl
        or (base_purl.startswith("pkg:") and "@" not in base_purl)
    ):
        return "UNVERSIONED_PURL"
    return "NO_REGISTRY_PURL"


def parse_sbom_components(
    sbom_path: Path,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Parse SBOM components, merge locations across duplicates, and filter fixtures.

    A component is excluded as a test fixture only when it has observed locations
    and every observed location falls within a test-fixture path. If it appears in
    both real manifests and test fixtures, it is retained with only its real paths.
    """
    data = json.loads(sbom_path.read_text(encoding="utf-8"))
    components = data.get("components", [])

    grouped: dict[tuple[Any, ...], dict[str, Any]] = {}

    for comp in components:
        # Syft emits raw file hash records (e.g., workflow YAMLs) with type="file".
        if comp.get("type") == "file":
            continue

        raw_purl = (comp.get("purl") or "").strip()
        comp_name = (comp.get("name") or "").strip()
        comp_version = (comp.get("version") or "").strip()
        locs = extract_syft_locations(comp)

        parsed = parse_versioned_purl(raw_purl)
        if parsed is not None:
            key: tuple[Any, ...] = ("VERSIONED", parsed["base_purl"])
            if key not in grouped:
                grouped[key] = {
                    "is_versioned": True,
                    "non_versioned_status": None,
                    "ecosystem": parsed["ecosystem"],
                    "package_name": parsed["package_name"],
                    "version": parsed["version"],
                    "name_raw": parsed["name_raw"],
                    "version_raw": parsed["version_raw"],
                    "base_purl": parsed["base_purl"],
                    "raw_purl": raw_purl,
                    "locations": [],
                }
        else:
            non_ver_status = classify_non_versioned_entry(
                comp_name, comp_version, raw_purl
            )
            key = ("NON_VERSIONED", non_ver_status, comp_name, comp_version, raw_purl)
            if key not in grouped:
                eco = ""
                if raw_purl.startswith("pkg:") and "/" in raw_purl[4:]:
                    eco = raw_purl[4:].split("/", 1)[0]
                grouped[key] = {
                    "is_versioned": False,
                    "non_versioned_status": non_ver_status,
                    "ecosystem": eco,
                    "package_name": comp_name,
                    "version": comp_version,
                    "name_raw": comp_name,
                    "version_raw": comp_version,
                    "base_purl": "",
                    "raw_purl": raw_purl,
                    "locations": [],
                }

        grouped[key]["locations"].extend(locs)

    retained: list[dict[str, Any]] = []
    excluded_fixtures: list[dict[str, Any]] = []

    for entry in grouped.values():
        unique_locs = sorted(set(entry["locations"]))
        real_locs = [loc for loc in unique_locs if not is_test_fixture_path(loc)]
        if unique_locs and not real_locs:
            excluded_fixtures.append(
                {
                    "package_name": entry["package_name"],
                    "version": entry["version"],
                    "base_purl": entry["base_purl"],
                    "locations": unique_locs,
                }
            )
            continue

        entry["source_locations"] = real_locs
        del entry["locations"]
        retained.append(entry)

    return retained, excluded_fixtures


def query_osv_batch(purls: list[str]) -> dict[str, dict[str, Any]]:
    """Query OSV batch API in chunks of 100 PURLs without masking failures."""
    results: dict[str, dict[str, Any]] = {}

    for idx in range(0, len(purls), OSV_BATCH_SIZE):
        chunk = purls[idx : idx + OSV_BATCH_SIZE]
        payload = {"queries": [{"package": {"purl": p}} for p in chunk]}
        resp, _ = request_with_retry("POST", OSV_BATCH_URL, json_payload=payload)

        if resp is None or resp.status_code != 200:
            for purl in chunk:
                results[purl] = {
                    "osv_status": "API_ERROR",
                    "osv_vuln_count": None,
                    "osv_vuln_ids": [],
                }
            continue

        try:
            body = resp.json()
            batch_items = body.get("results", [])
        except ValueError:
            batch_items = []

        if len(batch_items) != len(chunk):
            for purl in chunk:
                results[purl] = {
                    "osv_status": "API_ERROR",
                    "osv_vuln_count": None,
                    "osv_vuln_ids": [],
                }
            continue

        for purl, item in zip(chunk, batch_items):
            vuln_ids: list[str] = []
            seen_ids: set[str] = set()
            for vuln in item.get("vulns", []):
                vid = vuln.get("id")
                if vid and vid not in seen_ids:
                    seen_ids.add(vid)
                    vuln_ids.append(vid)
            results[purl] = {
                "osv_status": "OK",
                "osv_vuln_count": len(vuln_ids),
                "osv_vuln_ids": vuln_ids,
            }

    return results


def _clean_non_github_path(host: str, parts: list[str]) -> str | None:
    """Clean a non-GitHub repo path, stripping web UI suffixes and .git."""
    if not parts:
        return None

    # Strip GitLab /-/... and common forge web UI suffixes before repo normalization.
    cleaned: list[str] = []
    for idx, part in enumerate(parts):
        if part == "-" and host == "gitlab.com":
            break
        if idx >= 2 and part.lower() in {
            "issues",
            "merge_requests",
            "pulls",
            "tree",
            "blob",
            "commits",
            "releases",
        }:
            break
        cleaned.append(part)

    if not cleaned:
        return None

    if host in TWO_SEGMENT_NON_GITHUB_HOSTS:
        if len(cleaned) < 2:
            return None
        cleaned = cleaned[:2]

    cleaned[-1] = cleaned[-1][:-4] if cleaned[-1].endswith(".git") else cleaned[-1]
    if not cleaned[-1]:
        return None

    return "/".join(cleaned)


def normalize_repo_ref(
    candidate: str, *, allow_any_host: bool = False
) -> tuple[str, bool] | None:
    """Normalize a repository URL or host/path to (normalized_repo, is_github)."""
    if not candidate:
        return None

    text = candidate.strip()
    if text.startswith("git+"):
        text = text[4:]
    if text.startswith("git://"):
        text = "https://" + text[6:]
    if text.startswith("ssh://git@"):
        text = "https://" + text[len("ssh://git@") :]
    if text.startswith("git@") and ":" in text:
        host_part, path_part = text[4:].split(":", 1)
        text = f"https://{host_part}/{path_part.lstrip('/')}"
    if "://" not in text and "." in text.split("/", 1)[0]:
        text = "https://" + text

    parsed = urllib.parse.urlparse(text)
    host = parsed.netloc.lower()
    if host.startswith("www."):
        host = host[4:]
    if not host or any(ch.isspace() for ch in host):
        return None

    parts = [p for p in parsed.path.split("/") if p]
    if host == "github.com":
        if len(parts) < 2:
            return None
        owner, repo = parts[0], parts[1]
        if repo.endswith(".git"):
            repo = repo[:-4]
        if (
            not owner
            or not repo
            or owner.lower() in NON_REPO_GITHUB_SEGMENTS
            or any(ch.isspace() for ch in owner + repo)
            or owner.startswith(("$", "%24"))
        ):
            return None
        return f"github.com/{owner}/{repo}", True

    if host in NON_SOURCE_WEB_HOSTS:
        return None
    if not allow_any_host and host not in KNOWN_NON_GITHUB_HOSTS:
        return None

    clean_path = _clean_non_github_path(host, parts)
    if not clean_path or any(ch.isspace() for ch in clean_path):
        return None
    return f"{host}/{clean_path}", False


def direct_golang_non_github_repo(module_name: str) -> str | None:
    """Resolve known non-GitHub Go module paths directly when deps.dev lacks them."""
    if module_name.startswith("golang.org/x/"):
        rest = module_name[len("golang.org/x/") :]
        subrepo = rest.split("/", 1)[0]
        if subrepo:
            return f"go.googlesource.com/{subrepo}"
    normalized = normalize_repo_ref(module_name, allow_any_host=False)
    if normalized and not normalized[1]:
        return normalized[0]
    return None


def extract_repo_from_deps_dev(
    payload: dict[str, Any],
) -> tuple[str | None, bool]:
    """Extract (repo, is_github) from deps.dev relatedProjects then links.

    Prefers GitHub repos when available and preserves mixed-case owner/repo
    casing from links when matching lowercase relatedProjects entries.
    """
    rp_repos: list[tuple[str, bool]] = []
    for rp in payload.get("relatedProjects", []):
        if rp.get("relationType") != "SOURCE_REPO":
            continue
        proj_id = (rp.get("projectKey") or {}).get("id", "")
        norm = normalize_repo_ref(proj_id, allow_any_host=True)
        if norm:
            rp_repos.append(norm)

    scored_links: list[tuple[int, str, bool]] = []
    for link in payload.get("links", []):
        label = (link.get("label") or "").upper()
        allow_any = label == "SOURCE_REPO"
        norm = normalize_repo_ref(link.get("url") or "", allow_any_host=allow_any)
        if norm:
            priority = LINK_LABEL_PRIORITY.get(label, 3)
            scored_links.append((priority, norm[0], norm[1]))
    scored_links.sort(key=lambda item: item[0])
    link_repos = [(repo, is_gh) for _, repo, is_gh in scored_links]

    # Prefer GitHub matches first, preserving link casing when matching relatedProjects.
    for rp_repo, is_gh in rp_repos:
        if is_gh:
            for link_repo, link_is_gh in link_repos:
                if link_is_gh and link_repo.lower() == rp_repo.lower():
                    return link_repo, True
            return rp_repo, True
    for link_repo, is_gh in link_repos:
        if is_gh:
            return link_repo, True

    # Fall back to resolved non-GitHub source repositories.
    for rp_repo, is_gh in rp_repos:
        if not is_gh:
            for link_repo, link_is_gh in link_repos:
                if not link_is_gh and link_repo.lower() == rp_repo.lower():
                    return link_repo, False
            return rp_repo, False
    for link_repo, is_gh in link_repos:
        if not is_gh:
            return link_repo, False

    return None, False


def resolve_repo_for_entry(
    entry: dict[str, Any],
    deps_cache: dict[tuple[str, str, str], tuple[str | None, bool, str | None]],
    deps_lock: threading.Lock,
) -> tuple[str | None, bool, str, str | None]:
    """Map a versioned SBOM entry to (source_repo, is_github, method, err_status)."""
    eco = entry["ecosystem"]

    if eco == "golang" and entry["name_raw"].startswith("github.com/"):
        norm = normalize_repo_ref(entry["name_raw"], allow_any_host=False)
        if norm and norm[1]:
            return norm[0], True, "direct_golang", None

    if eco == "github":
        norm = normalize_repo_ref(
            f"github.com/{entry['package_name']}", allow_any_host=False
        )
        if norm and norm[1]:
            return norm[0], True, "direct_github", None

    system = DEPS_DEV_SYSTEMS.get(eco)
    if system is None:
        return None, False, "unresolved", "MISSING_SOURCE_REPO"

    pkg_name = entry["package_name"]
    if eco == "maven":
        pkg_name = pkg_name.replace("/", ":", 1)
    version = entry["version"]
    cache_key = (system, pkg_name, version)

    with deps_lock:
        cached = deps_cache.get(cache_key)
    if cached is not None:
        repo, is_gh, err_status = cached
        if repo:
            return repo, is_gh, "deps_dev", None
        if eco == "golang" and err_status != "API_ERROR":
            direct_non_gh = direct_golang_non_github_repo(entry["package_name"])
            if direct_non_gh:
                return direct_non_gh, False, "direct_golang_non_github", None
        return None, False, "unresolved", err_status

    url = DEPS_DEV_VERSION_URL.format(
        system=system,
        package=urllib.parse.quote(pkg_name, safe=""),
        version=urllib.parse.quote(version, safe=""),
    )
    resp, _ = request_with_retry("GET", url)

    if resp is None:
        result: tuple[str | None, bool, str | None] = (None, False, "API_ERROR")
    elif resp.status_code == 404:
        result = (None, False, "MISSING_SOURCE_REPO")
    elif resp.status_code != 200:
        result = (None, False, "API_ERROR")
    else:
        try:
            repo, is_gh = extract_repo_from_deps_dev(resp.json())
            result = (repo, is_gh, None if repo else "MISSING_SOURCE_REPO")
        except ValueError:
            result = (None, False, "API_ERROR")

    with deps_lock:
        deps_cache.setdefault(cache_key, result)
        repo, is_gh, err_status = deps_cache[cache_key]

    if repo:
        return repo, is_gh, "deps_dev", None
    if eco == "golang" and err_status != "API_ERROR":
        direct_non_gh = direct_golang_non_github_repo(entry["package_name"])
        if direct_non_gh:
            return direct_non_gh, False, "direct_golang_non_github", None
    return None, False, "unresolved", err_status


def fetch_scorecard(
    repo: str,
    sc_cache: dict[str, dict[str, Any]],
    sc_lock: threading.Lock,
) -> dict[str, Any]:
    """Fetch OpenSSF Scorecard metrics for github.com/{owner}/{repo}."""
    with sc_lock:
        cached = sc_cache.get(repo)
    if cached is not None:
        return cached

    url = SCORECARD_PROJECT_URL.format(repo=repo)
    resp, _ = request_with_retry("GET", url)

    if resp is None:
        result: dict[str, Any] = {
            "scorecard_status": "API_ERROR",
            "score": None,
            "checks": {k: None for k in KEY_CHECKS},
        }
    elif resp.status_code == 404:
        result = {
            "scorecard_status": "MISSING_SCORECARD",
            "score": None,
            "checks": {k: None for k in KEY_CHECKS},
        }
    elif resp.status_code != 200:
        result = {
            "scorecard_status": "API_ERROR",
            "score": None,
            "checks": {k: None for k in KEY_CHECKS},
        }
    else:
        try:
            data = resp.json()
            raw_checks = {
                c["name"]: c.get("score")
                for c in data.get("checks", [])
                if isinstance(c, dict) and c.get("name")
            }
            score = data.get("score")
            result = {
                "scorecard_status": "SCORED" if score is not None else "API_ERROR",
                "score": score,
                "checks": {k: raw_checks.get(k) for k in KEY_CHECKS},
            }
        except ValueError:
            result = {
                "scorecard_status": "API_ERROR",
                "score": None,
                "checks": {k: None for k in KEY_CHECKS},
            }

    with sc_lock:
        sc_cache.setdefault(repo, result)
        return sc_cache[repo]


def analyze() -> dict[str, Any]:
    """Run the full SBOM -> OSV -> deps.dev -> Scorecard analysis pipeline."""
    parsed_by_project: dict[str, list[dict[str, Any]]] = {}
    excluded_by_project: dict[str, list[dict[str, Any]]] = {}
    unique_versioned_entries: dict[str, dict[str, Any]] = {}

    for target in TARGETS:
        retained, excluded_fixtures = parse_sbom_components(target["sbom_path"])
        parsed_by_project[target["name"]] = retained
        excluded_by_project[target["name"]] = excluded_fixtures
        for entry in retained:
            if entry["is_versioned"]:
                unique_versioned_entries.setdefault(entry["base_purl"], entry)

    # 1. Batch query OSV across all unique versioned PURLs.
    all_purls = sorted(unique_versioned_entries)
    print(f"Querying OSV batch API for {len(all_purls)} unique versioned PURLs...")
    osv_map = query_osv_batch(all_purls)

    # 2. Map unique versioned PURLs to GitHub or non-GitHub source repos.
    deps_cache: dict[tuple[str, str, str], tuple[str | None, bool, str | None]] = {}
    deps_lock = threading.Lock()
    repo_map: dict[str, tuple[str | None, bool, str, str | None]] = {}

    print(f"Resolving source repos (max_workers={MAX_WORKERS})...")
    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
        future_to_purl = {
            pool.submit(resolve_repo_for_entry, entry, deps_cache, deps_lock): purl
            for purl, entry in unique_versioned_entries.items()
        }
        for future in as_completed(future_to_purl):
            purl = future_to_purl[future]
            repo_map[purl] = future.result()

    # 3. Query OpenSSF Scorecard for top-level target repos and resolved GitHub repos.
    unique_github_repos: set[str] = {t["repo"] for t in TARGETS}
    for repo, is_gh, _, _ in repo_map.values():
        if repo and is_gh:
            unique_github_repos.add(repo)

    sc_cache: dict[str, dict[str, Any]] = {}
    sc_lock = threading.Lock()

    print(
        f"Querying OpenSSF Scorecard API for {len(unique_github_repos)} unique GitHub repos..."
    )
    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
        futures = [
            pool.submit(fetch_scorecard, repo, sc_cache, sc_lock)
            for repo in sorted(unique_github_repos)
        ]
        for future in as_completed(futures):
            future.result()

    # 4. Assemble dependency rows and per-project summaries.
    results_dir = Path("results")
    results_dir.mkdir(parents=True, exist_ok=True)

    csv_rows: list[dict[str, Any]] = []
    project_summaries: list[dict[str, Any]] = []

    for target in TARGETS:
        proj_name = target["name"]
        entries = parsed_by_project[proj_name]
        excluded_fixtures = excluded_by_project[proj_name]
        proj_rows: list[dict[str, Any]] = []

        for entry in entries:
            loc_str = ";".join(entry["source_locations"])
            if not entry["is_versioned"]:
                nv_status = entry["non_versioned_status"]
                row = {
                    "project": proj_name,
                    "target_language": target["language"],
                    "ecosystem": entry["ecosystem"],
                    "package_name": entry["package_name"],
                    "version": entry["version"],
                    "base_purl": "",
                    "raw_purl": entry["raw_purl"],
                    "source_locations": loc_str,
                    "osv_status": nv_status,
                    "osv_vuln_count": "",
                    "osv_vuln_ids": "",
                    "source_repo": "",
                    "repo_resolution_method": nv_status.lower(),
                    "scorecard_status": nv_status,
                    "scorecard_score": "",
                    "check_maintained": "",
                    "check_branch_protection": "",
                    "check_pinned_dependencies": "",
                    "check_vulnerabilities": "",
                }
            else:
                purl = entry["base_purl"]
                osv_info = osv_map[purl]
                source_repo, is_gh, method, repo_err_status = repo_map[purl]

                if source_repo and is_gh:
                    sc_info = sc_cache[source_repo]
                    sc_status = sc_info["scorecard_status"]
                    sc_score = sc_info["score"]
                    checks = sc_info["checks"]
                elif source_repo and not is_gh:
                    sc_status = "NON_GITHUB_SOURCE_REPO"
                    sc_score = None
                    checks = {k: None for k in KEY_CHECKS}
                else:
                    sc_status = repo_err_status or "MISSING_SOURCE_REPO"
                    sc_score = None
                    checks = {k: None for k in KEY_CHECKS}

                row = {
                    "project": proj_name,
                    "target_language": target["language"],
                    "ecosystem": entry["ecosystem"],
                    "package_name": entry["package_name"],
                    "version": entry["version"],
                    "base_purl": purl,
                    "raw_purl": entry["raw_purl"],
                    "source_locations": loc_str,
                    "osv_status": osv_info["osv_status"],
                    "osv_vuln_count": (
                        ""
                        if osv_info["osv_vuln_count"] is None
                        else osv_info["osv_vuln_count"]
                    ),
                    "osv_vuln_ids": ";".join(osv_info["osv_vuln_ids"]),
                    "source_repo": source_repo or "",
                    "repo_resolution_method": method,
                    "scorecard_status": sc_status,
                    "scorecard_score": "" if sc_score is None else sc_score,
                    "check_maintained": (
                        "" if checks["Maintained"] is None else checks["Maintained"]
                    ),
                    "check_branch_protection": (
                        ""
                        if checks["Branch-Protection"] is None
                        else checks["Branch-Protection"]
                    ),
                    "check_pinned_dependencies": (
                        ""
                        if checks["Pinned-Dependencies"] is None
                        else checks["Pinned-Dependencies"]
                    ),
                    "check_vulnerabilities": (
                        ""
                        if checks["Vulnerabilities"] is None
                        else checks["Vulnerabilities"]
                    ),
                }

            proj_rows.append(row)
            csv_rows.append(row)

        status_counter = Counter(r["scorecard_status"] for r in proj_rows)
        osv_counter = Counter(r["osv_status"] for r in proj_rows)

        versioned_count = sum(1 for e in entries if e["is_versioned"])
        no_registry_count = status_counter.get("NO_REGISTRY_PURL", 0)
        unversioned_purl_count = status_counter.get("UNVERSIONED_PURL", 0)
        scored_count = status_counter.get("SCORED", 0)
        total_entries = len(proj_rows)

        coverage_versioned = (
            round((scored_count / versioned_count) * 100, 1) if versioned_count else 0.0
        )
        coverage_all = (
            round((scored_count / total_entries) * 100, 1) if total_entries else 0.0
        )

        deps_score_below_5 = sum(
            1
            for r in proj_rows
            if r["scorecard_status"] == "SCORED"
            and isinstance(r["scorecard_score"], (int, float))
            and r["scorecard_score"] < 5.0
        )
        deps_maintained_zero = sum(
            1
            for r in proj_rows
            if r["scorecard_status"] == "SCORED" and r["check_maintained"] == 0
        )
        deps_with_osv_vulns = sum(
            1
            for r in proj_rows
            if r["osv_status"] == "OK"
            and isinstance(r["osv_vuln_count"], int)
            and r["osv_vuln_count"] > 0
        )

        top_sc = sc_cache[target["repo"]]
        fixture_examples = [
            f"{ex['package_name']}@{ex['version'] or 'UNKNOWN'} ({ex['locations'][0]})"
            for ex in sorted(
                excluded_fixtures,
                key=lambda x: (x["locations"][0], x["package_name"]),
            )[:3]
        ]

        project_summaries.append(
            {
                "project": proj_name,
                "language": target["language"],
                "repo": target["repo"],
                "top_level_scorecard": {
                    "scorecard_status": top_sc["scorecard_status"],
                    "score": top_sc["score"],
                    "checks": top_sc["checks"],
                },
                "unique_versioned_deps": versioned_count,
                "no_registry_purl_entries": no_registry_count,
                "unversioned_purl_entries": unversioned_purl_count,
                "total_entries": total_entries,
                "excluded_test_fixture_entries": len(excluded_fixtures),
                "excluded_test_fixture_examples": fixture_examples,
                "scorecard_coverage_pct": coverage_versioned,
                "scorecard_coverage_all_entries_pct": coverage_all,
                "scorecard_status_counts": {
                    s: status_counter.get(s, 0) for s in SCORECARD_STATUSES
                },
                "osv_status_counts": {
                    s: osv_counter.get(s, 0) for s in OSV_STATUSES
                },
                "osv_error_count": osv_counter.get("API_ERROR", 0),
                "deps_score_below_5": deps_score_below_5,
                "deps_maintained_zero": deps_maintained_zero,
                "deps_with_osv_vulns": deps_with_osv_vulns,
            }
        )

    csv_path = results_dir / "dependencies.csv"
    fieldnames = [
        "project",
        "target_language",
        "ecosystem",
        "package_name",
        "version",
        "base_purl",
        "raw_purl",
        "source_locations",
        "osv_status",
        "osv_vuln_count",
        "osv_vuln_ids",
        "source_repo",
        "repo_resolution_method",
        "scorecard_status",
        "scorecard_score",
        "check_maintained",
        "check_branch_protection",
        "check_pinned_dependencies",
        "check_vulnerabilities",
    ]
    csv_rows.sort(
        key=lambda r: (
            r["project"],
            r["scorecard_status"],
            r["base_purl"] or r["package_name"],
        )
    )
    with csv_path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(csv_rows)

    summary = {
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "notes": {
            "sbom_filter": (
                "CycloneDX type='file' hash records excluded; components whose observed "
                "syft:location:*:path values all fall in test-fixture paths are excluded; "
                "components without valid versioned PURLs are split into NO_REGISTRY_PURL "
                "and UNVERSIONED_PURL."
            ),
            "scorecard_coverage_formula": "SCORED / unique_versioned_deps * 100",
        },
        "projects": project_summaries,
    }
    summary_path = results_dir / "summary.json"
    summary_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    print_terminal_report(summary, csv_rows)
    return summary


def print_terminal_report(summary: dict[str, Any], csv_rows: list[dict[str, Any]]) -> None:
    """Print per-project summary stats and notable risky or edge-case dependencies."""
    print("\n=== Summary (from results/summary.json) ===")
    print(f"Generated UTC: {summary['generated_at_utc']}")
    total_osv_err = 0
    total_sc_err = 0

    for proj in summary["projects"]:
        top = proj["top_level_scorecard"]
        sc_counts = proj["scorecard_status_counts"]
        total_osv_err += proj["osv_error_count"]
        total_sc_err += sc_counts["API_ERROR"]
        top_score = (
            f"{top['score']}" if top["score"] is not None else top["scorecard_status"]
        )
        print(
            f"\n[{proj['project']}] ({proj['language']}) {proj['repo']} | "
            f"Top Scorecard: {top_score} | Checks: {top['checks']}"
        )
        print(
            f"  Versioned deps: {proj['unique_versioned_deps']} | "
            f"NO_REGISTRY_PURL: {proj['no_registry_purl_entries']} | "
            f"UNVERSIONED_PURL: {proj['unversioned_purl_entries']} | "
            f"Excluded fixtures: {proj['excluded_test_fixture_entries']}"
        )
        print(
            f"  Coverage (versioned): {proj['scorecard_coverage_pct']}% "
            f"(all retained entries: {proj['scorecard_coverage_all_entries_pct']}%)"
        )
        print(f"  Scorecard statuses: {sc_counts}")
        print(f"  OSV statuses: {proj['osv_status_counts']}")
        print(
            f"  Risk flags -> score<5.0: {proj['deps_score_below_5']} | "
            f"Maintained==0: {proj['deps_maintained_zero']} | "
            f"OSV vulns>0: {proj['deps_with_osv_vulns']}"
        )
        if proj["excluded_test_fixture_examples"]:
            print(f"  Fixture examples: {proj['excluded_test_fixture_examples']}")

    print(
        f"\nTotal API errors -> OSV API_ERROR: {total_osv_err} | "
        f"Scorecard/deps.dev API_ERROR: {total_sc_err}"
    )

    vuln_rows = [
        r
        for r in csv_rows
        if r["osv_status"] == "OK"
        and isinstance(r["osv_vuln_count"], int)
        and r["osv_vuln_count"] > 0
    ]
    scored_rows = [
        r
        for r in csv_rows
        if r["scorecard_status"] == "SCORED"
        and isinstance(r["scorecard_score"], (int, float))
    ]

    candidates: list[dict[str, Any]] = []
    vuln_low = sorted(
        [
            r
            for r in vuln_rows
            if isinstance(r["scorecard_score"], (int, float)) and r["scorecard_score"] < 5.0
        ],
        key=lambda r: (r["scorecard_score"], -r["osv_vuln_count"]),
    )
    if vuln_low:
        candidates.append(vuln_low[0])

    vuln_high = sorted(
        [r for r in vuln_rows if isinstance(r["scorecard_score"], (int, float))],
        key=lambda r: (-r["scorecard_score"], -r["osv_vuln_count"]),
    )
    if vuln_high:
        candidates.append(vuln_high[0])

    for r in sorted(vuln_rows, key=lambda x: (-x["osv_vuln_count"], x["project"])):
        if r["project"] not in {c["project"] for c in candidates}:
            candidates.append(r)
            break

    non_gh_vuln = [
        r for r in vuln_rows if r["scorecard_status"] == "NON_GITHUB_SOURCE_REPO"
    ]
    if non_gh_vuln:
        candidates.append(non_gh_vuln[0])

    if scored_rows:
        candidates.extend(
            sorted(
                scored_rows,
                key=lambda r: (
                    r["scorecard_score"],
                    r["check_maintained"]
                    if isinstance(r["check_maintained"], (int, float))
                    else 99,
                ),
            )[:3]
        )

    notable: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str, str]] = set()
    for row in candidates:
        key = (row["project"], row["package_name"], row["version"])
        if key not in seen_keys:
            seen_keys.add(key)
            notable.append(row)
        if len(notable) >= 5:
            break

    print("\n=== Notable Findings / Edge Cases (top 5) ===")
    for row in notable:
        score_str = (
            row["scorecard_score"]
            if row["scorecard_score"] != ""
            else row["scorecard_status"]
        )
        maint_str = (
            row["check_maintained"] if row["check_maintained"] != "" else "N/A"
        )
        osv_ids = row["osv_vuln_ids"].split(";") if row["osv_vuln_ids"] else []
        if len(osv_ids) > 5:
            osv_str = f"{len(osv_ids)} total ({';'.join(osv_ids[:5])}; ...)"
        else:
            osv_str = row["osv_vuln_ids"] or "none"
        print(
            f"  - repo={row['project']} | pkg={row['package_name']}@{row['version']} | "
            f"loc={row['source_locations']} | source_repo={row['source_repo'] or 'none'} | "
            f"score={score_str} | Maintained={maint_str} | OSV={osv_str}"
        )


if __name__ == "__main__":
    analyze()
