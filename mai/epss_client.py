"""Exploit likelihood scores (EPSS) from FIRST.org, for the Latest AI CVEs feed.

Notes:
- CVSS says how BAD a vulnerability would be if someone used it. EPSS says how LIKELY it is
  that someone actually will: the estimated chance (0 to 1) that it gets exploited in the
  next 30 days. A CVSS 9.8 nobody attacks can matter less than a CVSS 6.5 that's under
  attack, so EPSS helps me decide what to look at first.
- "percentile" = how it ranks against every other CVE. 0.95 means it's more likely to be
  exploited than 95% of all CVEs.
- FIRST.org updates the scores once a day. It's free and needs no account or key.
- Privacy: I only send CVE IDs from the public AI feed. Nothing from my scans, no API key,
  nothing about my computer. Scans never call EPSS.
- If FIRST.org is down or slow, the feed still works; the scores just stay empty.
API docs: https://www.first.org/epss/api
"""

import httpx

EPSS_API_URL = "https://api.first.org/data/v1/epss"

# How many CVE IDs to ask about in one request. 100 IDs keeps the web address a sensible
# length, and it matches FIRST.org's default page size, so every answer fits on one page.
EPSS_BATCH_SIZE = 100


def _probability(value) -> float | None:
    """Turn FIRST.org's text number (like "0.000430000") into a float between 0 and 1.

    Anything that isn't a number in that range (missing, junk, NaN) becomes None, so a
    strange answer can never put a weird value on the dashboard.
    """
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    # NaN ("not a number") fails both comparisons, so it also ends up as None.
    return number if 0.0 <= number <= 1.0 else None


async def fetch_epss_scores(client: httpx.AsyncClient, cve_ids: list[str]) -> dict[str, dict]:
    """Ask FIRST.org for the EPSS scores of these CVE IDs.

    Returns { "CVE-...": {"epss": 0.12, "epss_percentile": 0.95}, ... }. CVEs that FIRST.org
    hasn't scored yet (very new ones) are simply missing from the result.
    Network errors are NOT caught here; add_epss_scores() below deals with them.
    """
    wanted = list(dict.fromkeys(cve_ids))   # drop duplicates but keep the order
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

        # Only accept answers for IDs I actually asked about in this batch. That doubles as
        # the safety check on the ID itself: the feed's IDs were already validated.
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


async def add_epss_scores(client: httpx.AsyncClient, items: list[dict]) -> bool:
    """Write "epss" and "epss_percentile" into every feed item (None when there's no score).

    Returns True if FIRST.org answered, False if it couldn't be reached. This never raises
    for network trouble: missing scores shouldn't stop me from seeing the feed.
    """
    for item in items:
        item["epss"] = None
        item["epss_percentile"] = None
    try:
        scores = await fetch_epss_scores(client, [item["cve_id"] for item in items])
    except Exception:
        # Usually httpx.HTTPError (network problem or an error status) or ValueError (the reply
        # wasn't JSON). I catch everything on purpose: EPSS is a nice extra, and no surprise
        # from FIRST.org should ever stop the feed itself from loading.
        return False
    for item in items:
        score = scores.get(item["cve_id"])
        if score:
            item.update(score)
    return True
