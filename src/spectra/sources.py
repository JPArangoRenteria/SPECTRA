import logging
import re
import dns.asyncresolver
import httpx
from .cache import AsyncRateLimiter, TTLCache
from .config import settings
from .models import Finding, Investigation

logger = logging.getLogger("spectra.sources")
cache = TTLCache(settings.cache_ttl)
limiter = AsyncRateLimiter(5, 1.0)


def normalize_target(value: str) -> str:
    value = re.sub(r"^https?://", "", value.strip().lower()).split("/", 1)[0].strip(".")
    if not re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", value):
        raise ValueError("Target must be a domain name, for example example.com")
    return value


async def dns_intelligence(domain: str, inv: Investigation) -> None:
    resolver = dns.asyncresolver.Resolver()
    for record_type in ("A", "AAAA", "MX", "NS", "TXT", "CNAME"):
        try:
            answers = await resolver.resolve(domain, record_type, lifetime=5)
            inv.findings.append(Finding("DNS", record_type, [str(a).strip('"') for a in answers], f"{record_type} records for {domain}"))
        except Exception as exc:
            logger.debug("DNS %s lookup failed for %s: %s", record_type, domain, exc)


async def rdap_intelligence(domain: str, inv: Investigation) -> None:
    key = f"rdap:{domain}"
    if (cached := cache.get(key)) is not None:
        inv.findings.append(Finding("RDAP", "registration", cached, "Cached public registration data"))
        return
    await limiter.acquire()
    try:
        async with httpx.AsyncClient(timeout=15, follow_redirects=True) as client:
            response = await client.get(f"https://rdap.org/domain/{domain}")
            response.raise_for_status()
            data = response.json()
        result = {"handle": data.get("handle"), "status": data.get("status", []),
                  "ldhName": data.get("ldhName"),
                  "entities": [e.get("handle") for e in data.get("entities", [])][:20]}
        cache.set(key, result)
        inv.findings.append(Finding("RDAP", "registration", result, "Public domain registration data"))
    except Exception as exc:
        inv.errors.append({"source": "RDAP", "message": str(exc)})


async def certificate_transparency(domain: str, inv: Investigation) -> set[str]:
    names: set[str] = set()
    key = f"ct:{domain}"
    cached = cache.get(key)
    if cached is not None:
        names = set(cached)
    else:
        await limiter.acquire()
        try:
            async with httpx.AsyncClient(timeout=20) as client:
                response = await client.get("https://crt.sh/", params={"q": f"%.{domain}", "output": "json"})
                response.raise_for_status()
                entries = response.json()
            for entry in entries:
                for name in str(entry.get("name_value", "")).splitlines():
                    name = name.strip().lower().lstrip("*.")
                    if name == domain or name.endswith("." + domain):
                        names.add(name)
            cache.set(key, sorted(names))
        except Exception as exc:
            inv.errors.append({"source": "Certificate Transparency", "message": str(exc)})
    inv.findings.append(Finding("Certificate Transparency", "subdomains", sorted(names),
                               "Names observed in public crt.sh certificate data"))
    return names


async def github_intelligence(domain: str, inv: Investigation) -> None:
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    if settings.github_token:
        headers["Authorization"] = f"Bearer {settings.github_token}"
    await limiter.acquire()
    try:
        async with httpx.AsyncClient(timeout=20, headers=headers) as client:
            response = await client.get(f"{settings.github_api_url}/search/repositories",
                                        params={"q": domain, "per_page": 10})
            response.raise_for_status()
            items = response.json().get("items", [])
        repos = [{"full_name": i.get("full_name"), "html_url": i.get("html_url"),
                  "description": i.get("description"), "stars": i.get("stargazers_count", 0)} for i in items]
        inv.findings.append(Finding("GitHub API", "repositories", repos,
                                    f"Public repositories mentioning {domain}"))
    except Exception as exc:
        inv.errors.append({"source": "GitHub API", "message": str(exc)})


async def http_header_analysis(domain: str, inv: Investigation) -> None:
    await limiter.acquire()
    url = f"https://{domain}/"
    try:
        async with httpx.AsyncClient(timeout=10, follow_redirects=True) as client:
            response = await client.get(url)
        headers = {k.lower(): v for k, v in response.headers.items()}
        names = ("strict-transport-security", "content-security-policy", "x-content-type-options",
                 "x-frame-options", "referrer-policy", "permissions-policy")
        inv.findings.append(Finding("HTTP Security Headers", "headers",
                                    {"present": [n for n in names if n in headers],
                                     "missing": [n for n in names if n not in headers],
                                     "status_code": response.status_code},
                                    f"Authorized HTTPS header check of {url}"))
    except Exception as exc:
        inv.errors.append({"source": "HTTP Security Headers", "message": str(exc)})
