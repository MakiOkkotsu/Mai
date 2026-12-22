# EPSS exploit-likelihood scores from FIRST.org, used to enrich the AI CVE feed.

import httpx

EPSS_API_URL = "https://api.first.org/data/v1/epss"

EPSS_BATCH_SIZE = 100


def _probability(value) -> float | None:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    return number if 0.0 <= number <= 1.0 else None


# Looks scores up in batches of EPSS_BATCH_SIZE. Values outside 0-1 are ignored.
async def fetch_epss_scores(client: httpx.AsyncClient, cve_ids: list[str]) -> dict[str, dict]:
    wanted = list(dict.fromkeys(cve_ids))
    scores: dict[str, dict] = {}

    for start in range(0, len(wanted), EPSS_BATCH_SIZE):
        batch = wanted[start:start + EPSS_BATCH_SIZE]
        resp = await client.get(
            EPSS_API_URL,
            params={"cve": ",".join(batch), "limit": len(batch)},
            headers={"User-Agent": "MAI-Vulnerability-Scanner/1.3", "Accept": "application/json"},
        )
        resp.raise_for_status()
        data = resp.json()

        requested = set(batch)
        rows = data.get("data") if isinstance(data, dict) else None
        for row in rows if isinstance(rows, list) else []:
            if not isinstance(row, dict) or row.get("cve") not in requested:
                continue
            epss = _probability(row.get("epss"))
            if epss is not None:
                scores[row["cve"]] = {
                    "epss": epss,
                    "epss_percentile": _probability(row.get("percentile")),
                }
    return scores


# Adds epss / epss_percentile to each item in place. Returns False if FIRST.org
# can't be reached, so the feed still loads without scores.
async def add_epss_scores(client: httpx.AsyncClient, items: list[dict]) -> bool:
    for item in items:
        item["epss"] = None
        item["epss_percentile"] = None
    try:
        scores = await fetch_epss_scores(client, [item["cve_id"] for item in items])
    except Exception:
        return False
    for item in items:
        score = scores.get(item["cve_id"])
        if score:
            item.update(score)
    return True
