"""Resolve supplied identifiers through Crossref; save metadata, never infer full-text methods."""

from pathlib import Path
import json, urllib.request, urllib.parse, concurrent.futures, datetime

ROOT = Path(__file__).resolve().parents[1]


def lookup(item):
    try:
        request = urllib.request.Request(
            "https://api.crossref.org/works/"
            + urllib.parse.quote(item["doi"], safe=""),
            headers={"User-Agent": "AutoShieldResearchAudit/0.1"},
        )
        with urllib.request.urlopen(request, timeout=25) as response:
            m = json.load(response)["message"]
        return dict(
            id=item["id"],
            doi=m["DOI"],
            title=m.get("title"),
            authors=m.get("author"),
            published=m.get("published"),
            published_online=m.get("published-online"),
            published_print=m.get("published-print"),
            url=m.get("URL"),
            status="metadata_resolved",
        )
    except Exception as e:
        return dict(
            id=item["id"],
            doi=item["doi"],
            status="unresolved",
            error_type=type(e).__name__,
        )


def main():
    registry = json.loads((ROOT / "docs/platform/literature_registry.json").read_text())
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        out = list(pool.map(lookup, registry))
    (ROOT / "docs/platform/reference_metadata.json").write_text(
        json.dumps(
            dict(
                checked_at=datetime.datetime.now().astimezone().isoformat(),
                source="Crossref DOI registry; metadata only, not a full-text or code-license audit",
                references=out,
            ),
            indent=2,
        ),
        encoding="utf-8",
    )
    print([(x["id"], x["status"]) for x in out])


if __name__ == "__main__":
    main()
