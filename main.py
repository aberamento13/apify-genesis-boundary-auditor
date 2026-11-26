"""
Apify Actor Prototype: GENESIS Boundary Security & Automatism Auditor (Pay-Per-Event).
Compatible 100% con Apify Store (80% revenue share, $0 riesgo, pagos PayPal/Wise, MCP-ready).

Audita en lote:
  1) URLs / Webhooks -> detecta vulnerabilidades críticas HOST_SPLIT / SSRF entre parsers reales.
  2) Documentos YAML -> detecta claves duplicadas, Norway problem (YAML 1.1/1.2) y alias bombs.
  3) Textos / Feeds -> mide índice de Automatismo Algorítmico (H_HO vía zlib vs surrogates)
     para detectar contenido repetitivo / bot-generated.
"""
from __future__ import annotations

import asyncio
import json
import re
import zlib
from urllib.parse import urlparse

import numpy as np


def audit_url(raw_url: str) -> dict:
    hosts, errors = {}, {}
    try:
        hosts["urllib.parse"] = (urlparse(raw_url).hostname or "").lower()
    except Exception as e:
        errors["urllib.parse"] = str(e)
    for mod_name, fn in [
        ("httpx", lambda s: (__import__("httpx").URL(s).host or "").lower()),
        ("yarl", lambda s: (__import__("yarl").URL(s).host or "").lower()),
        ("pydantic_core", lambda s: (__import__("pydantic_core").Url(s).host or "").lower()),
    ]:
        try:
            hosts[mod_name] = fn(raw_url)
        except ImportError:
            pass
        except Exception as e:
            errors[mod_name] = str(e)

    uniq = sorted({h for h in hosts.values() if h})
    sev = "CRITICAL_HOST_SPLIT" if len(uniq) > 1 else ("PARSER_DIVERGENCE" if (uniq and errors) else "CLEAN")
    return {
        "kind": "url_audit",
        "target": raw_url,
        "severity": sev,
        "host_split": len(uniq) > 1,
        "unique_hosts": uniq,
        "parsers_hosts": hosts,
        "parsers_errors": errors,
    }


def audit_yaml(yaml_text: str) -> dict:
    hazards = []
    anchors = re.findall(r"&([A-Za-z0-9_-]+)", yaml_text)
    aliases = re.findall(r"\*([A-Za-z0-9_-]+)", yaml_text)
    if len(aliases) > 15 or (anchors and len(aliases) > 4 * len(anchors)):
        hazards.append({"type": "YAML_ALIAS_BOMB_RISK", "anchors": len(anchors), "aliases": len(aliases)})

    seen_by_indent: dict[int, set[str]] = {}
    dup_keys = []
    for ln in yaml_text.splitlines():
        s = ln.strip()
        if not s or s.startswith("#"):
            continue
        ind = len(ln) - len(ln.lstrip(" "))
        for k in list(seen_by_indent.keys()):
            if k > ind:
                del seen_by_indent[k]
        m = re.match(r"^([A-Za-z0-9_.-]+)\s*:", s)
        if m:
            key = m.group(1)
            b = seen_by_indent.setdefault(ind, set())
            if key in b:
                dup_keys.append(key)
            b.add(key)
    if dup_keys:
        hazards.append({"type": "DUPLICATE_MAPPING_KEY", "keys": sorted(set(dup_keys))})

    norway = re.findall(r":\s+(yes|no|on|off|y|n|YES|NO|ON|OFF)\s*(?:#.*)?$", yaml_text, flags=re.MULTILINE)
    if norway:
        hazards.append({"type": "YAML_1_1_BOOL_SPLIT", "tokens": norway[:10]})

    sev = "HIGH" if any(h["type"] in ("YAML_ALIAS_BOMB_RISK", "DUPLICATE_MAPPING_KEY") for h in hazards) else ("MEDIUM" if hazards else "CLEAN")
    return {"kind": "yaml_audit", "severity": sev, "hazards_count": len(hazards), "hazards": hazards}


def audit_automatism_text(text: str) -> dict:
    """Mide compresibilidad algorítmica H_HO sobre tokens/palabras vs permutación aleatoria."""
    tokens = re.findall(r"\w+", text.lower())
    if len(tokens) < 30:
        return {"kind": "automatism_audit", "hho_score": 0.0, "label": "TOO_SHORT", "n_tokens": len(tokens)}
    raw = " ".join(tokens).encode("utf-8")
    c_real = len(zlib.compress(raw, level=6))
    rng = np.random.default_rng(42)
    c_nulls = []
    arr = list(tokens)
    for _ in range(5):
        rng.shuffle(arr)
        c_nulls.append(len(zlib.compress(" ".join(arr).encode("utf-8"), level=6)))
    c_null = float(np.median(c_nulls))
    hho = round((c_null - c_real) / max(c_null, 1.0), 4)
    label = "HIGH_AUTOMATISM_BOT_LIKE" if hho > 0.14 else ("MODERATE_TEMPLATE" if hho > 0.06 else "ORGANIC_HUMAN_LIKE")
    return {"kind": "automatism_audit", "hho_score": hho, "label": label, "n_tokens": len(tokens)}


async def run_actor(actor_input: dict) -> list[dict]:
    results = []
    for u in actor_input.get("urls") or []:
        results.append(audit_url(u))
    for y in actor_input.get("yaml_docs") or []:
        results.append(audit_yaml(y))
    for t in actor_input.get("texts") or []:
        results.append(audit_automatism_text(t))
    return results


async def main():
    try:
        from apify import Actor
        async with Actor:
            actor_input = await Actor.get_input() or {}
            items = await run_actor(actor_input)
            for item in items:
                await Actor.push_data(item)
                # Pay-Per-Event billing hook (apify SDK v2)
                if hasattr(Actor, "charge"):
                    await Actor.charge(event_name="audit-item", count=1)
    except ImportError:
        # Modo prueba local sin Apify SDK instalado
        sample = {
            "urls": [r"https://trusted.com\@evil.com/admin", "https://example.com/ok"],
            "yaml_docs": ["country: NO\nrole: user\nrole: admin"],
            "texts": ["buy now click here free offer " * 20],
        }
        items = await run_actor(sample)
        print(json.dumps(items, indent=2))


if __name__ == "__main__":
    asyncio.run(main())
