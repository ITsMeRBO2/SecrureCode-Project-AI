"""Collecteur de sources RAG : télécharge des sources de référence, les
découpe, déduplique et construit le store persistant (rag_store.RAGStore).

Sources ciblées (métadonnées par chunk : CWE, source, URL, type) :
  - OWASP Cheat Sheets (SQL Injection Prevention, Query Parameterization,
    XSS Prevention, Injection Prevention, Input Validation, Command Injection
    Defense, XSS Filter Evasion)                     [cheat_sheet]
  - OWASP Top 10 2021 (A03 Injection)                [standard]
  - Entrées CWE officielles (79, 89, 78)              [cwe]
  - CVE/NVD (API REST, exemples pertinents Java)     [cve]
  - SEI CERT Oracle (règles IDS)                     [guide]
  - Guides de secure coding Oracle                    [guide]
  - Javadoc des librairies : PreparedStatement, ProcessBuilder,
    OWASP Java Encoder, Commons Text StringEscapeUtils [library_doc]
  - NIST SARD / OWASP Benchmark                      [dataset]
  - PortSwigger Web Security Academy (SQLi/XSS/OS command) [article]

Chaque source est optionnelle : un échec de téléchargement est rapporté et
la construction continue (le store reste utilisable). Le rapport final donne
le nombre de sources/chunks par CWE — ce qui a réellement été collecté.

Usage :
    python3 scripts/collect_rag_sources.py [--out scripts/rag]
"""
from __future__ import annotations

import argparse
import html as _html
import json
import re
import sys
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from securecode.rag_store import RAGStore

UA = {"User-Agent": "Mozilla/5.0 (securecode-rag-collector)"}


_RAW_OWASP = "https://raw.githubusercontent.com/OWASP/CheatSheetSeries/master/cheatsheets/"

_SEI_CERT = ("https://cmu-sei.github.io/secure-coding-standards/"
             "sei-cert-oracle-coding-standard-for-java/rules/"
             "input-validation-and-data-sanitization-ids/")

SOURCES: list[tuple[str, str, str, str, str]] = [
    ("CWE-89", "OWASP Cheat Sheet Series", _RAW_OWASP + "SQL_Injection_Prevention_Cheat_Sheet.md",
     "cheat_sheet", "SQL Injection Prevention Cheat Sheet"),
    ("CWE-89", "OWASP Cheat Sheet Series", _RAW_OWASP + "Query_Parameterization_Cheat_Sheet.md",
     "cheat_sheet", "Query Parameterization Cheat Sheet"),
    ("CWE-79", "OWASP Cheat Sheet Series", _RAW_OWASP + "Cross_Site_Scripting_Prevention_Cheat_Sheet.md",
     "cheat_sheet", "XSS (Cross Site Scripting) Prevention Cheat Sheet"),
    ("CWE-78", "OWASP Cheat Sheet Series", _RAW_OWASP + "OS_Command_Injection_Defense_Cheat_Sheet.md",
     "cheat_sheet", "OS Command Injection Defense Cheat Sheet"),
    ("general", "OWASP Cheat Sheet Series", _RAW_OWASP + "Injection_Prevention_Cheat_Sheet.md",
     "cheat_sheet", "Injection Prevention Cheat Sheet"),
    ("general", "OWASP Cheat Sheet Series", _RAW_OWASP + "Input_Validation_Cheat_Sheet.md",
     "cheat_sheet", "Input Validation Cheat Sheet"),
    ("general", "OWASP Top 10",
     "https://raw.githubusercontent.com/OWASP/Top10/master/2017/en/0xa1-injection.md",
     "standard", "A1:2017 – Injection"),
    ("CWE-79", "MITRE CWE", "https://cwe.mitre.org/data/definitions/79.html",
     "cwe", "CWE-79: Improper Neutralization of Input During Web Page Generation (XSS)"),
    ("CWE-89", "MITRE CWE", "https://cwe.mitre.org/data/definitions/89.html",
     "cwe", "CWE-89: Improper Neutralization of Special Elements in SQL Command (SQL Injection)"),
    ("CWE-78", "MITRE CWE", "https://cwe.mitre.org/data/definitions/78.html",
     "cwe", "CWE-78: Improper Neutralization of Special Elements in OS Commands (OS Command Injection)"),
    ("CWE-89", "SEI CERT Oracle Coding Standard", _SEI_CERT + "ids00-j",
     "guide", "IDS00-J. Prevent SQL injection"),
    ("CWE-78", "SEI CERT Oracle Coding Standard", _SEI_CERT + "ids07-j",
     "guide", "IDS07-J. Sanitize untrusted data passed to the Runtime.exec() method"),
    ("general", "Oracle Java SE Security Guide",
     "https://docs.oracle.com/en/java/javase/21/security/secure-coding-guidelines.html",
     "guide", "Java Secure Coding Guidelines"),
    ("CWE-89", "Oracle Java API (java.sql)",
     "https://docs.oracle.com/en/java/javase/21/docs/api/java.sql/java/sql/PreparedStatement.html",
     "library_doc", "PreparedStatement (Javadoc)"),
    ("CWE-78", "Oracle Java API (java.lang)",
     "https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/lang/ProcessBuilder.html",
     "library_doc", "ProcessBuilder (Javadoc)"),
    ("CWE-79", "OWASP Java Encoder",
     "https://raw.githubusercontent.com/OWASP/owasp-java-encoder/main/README.md",
     "library_doc", "OWASP Java Encoder"),
    ("CWE-79", "Apache Commons Text",
     "https://commons.apache.org/proper/commons-text/javadocs/api-release/org/apache/commons/text/StringEscapeUtils.html",
     "library_doc", "StringEscapeUtils.escapeHtml4 (Javadoc)"),
    ("general", "NIST SAMATE/SARD",
     "https://samate.nist.gov/SARD",
     "dataset", "SARD — Software Assurance Reference Dataset (Juliet test suite, OWASP Benchmark)"),
    ("general", "OWASP Benchmark",
     "https://raw.githubusercontent.com/OWASP-Benchmark/BenchmarkJava/master/README.md",
     "dataset", "OWASP Benchmark Project (README)"),
    ("CWE-89", "PortSwigger Web Security Academy",
     "https://portswigger.net/web-security/sql-injection",
     "article", "SQL injection (Web Security Academy)"),
    ("CWE-79", "PortSwigger Web Security Academy",
     "https://portswigger.net/web-security/cross-site-scripting",
     "article", "Cross-site scripting (Web Security Academy)"),
    ("CWE-78", "PortSwigger Web Security Academy",
     "https://portswigger.net/web-security/os-command-injection",
     "article", "OS command injection (Web Security Academy)"),
]

NVD_QUERIES: list[tuple[str, str, str]] = [
    ("CWE-89", "SQL injection Java", "CVE/NVD — SQL injection (Java)"),
    ("CWE-79", "cross-site scripting Java", "CVE/NVD — XSS (Java)"),
    ("CWE-78", "command injection Java", "CVE/NVD — OS command injection (Java)"),
]



def _strip_html(raw: str) -> tuple[str, str]:
    """HTML → (title, texte). Scripts/styles retirés, entités décodées."""
    m = re.search(r"<title[^>]*>(.*?)</title>", raw, re.I | re.S)
    title = _html.unescape(re.sub(r"\s+", " ", m.group(1))).strip() if m else ""
    body = re.sub(r"<(script|style|nav|header|footer)[^>]*>.*?</\1>", " ", raw,
                  flags=re.I | re.S)
    body = re.sub(r"<br\s*/?>", "\n", body, flags=re.I)
    body = re.sub(r"</(?:p|div|h[1-6]|li|tr|table|pre|section|article|dd|dt)>",
                  "\n\n", body, flags=re.I)
    text = re.sub(r"<[^>]+>", " ", body)
    text = _html.unescape(text)
    text = re.sub(r"[ \t]+", " ", text)
    text = re.sub(r"\n\s*\n\s*\n+", "\n\n", text)
    return title, text.strip()


def fetch(url: str, timeout: int = 30) -> Optional[str]:
    try:
        req = urllib.request.Request(url, headers=UA)
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read().decode("utf-8", errors="ignore")
    except Exception as e:
        print(f"  [SKIP] {url}  ({type(e).__name__})")
        return None


def collect() -> tuple[list[dict], list[str]]:
    docs: list[dict] = []
    failed: list[str] = []
    for cwe, source, url, typ, title in SOURCES:
        raw = fetch(url)
        if raw is None:
            failed.append(f"{title} ({url})")
            continue
        if url.endswith(".md"):
            text = raw
        else:
            t, text = _strip_html(raw)
            title = t or title
            text = re.sub(r"(Jump to main content|Skip to main content|Cookie settings|"
                          r"Google Tag Manager|This is the latest version\.)", "", text)
        if len(text) < 200:
            print(f"  [THIN] {title}: {len(text)} chars — ignoré")
            failed.append(f"{title} (contenu trop court)")
            continue
        docs.append({"cwe": cwe, "source": source, "url": url, "type": typ,
                     "title": title, "text": text})
        print(f"  [OK]   {title}  ({len(text)} chars)")

    for cwe, kw, title in NVD_QUERIES:
        api = ("https://services.nvd.nist.gov/rest/json/cves/2.0"
               f"?keywordSearch={urllib.parse.quote(kw)}&resultsPerPage=6")
        raw = fetch(api, timeout=45)
        if raw is None:
            failed.append(f"{title} (NVD API)")
            continue
        try:
            data = json.loads(raw)
            items = data.get("vulnerabilities", [])
            parts = []
            for it in items[:6]:
                c = it.get("cve", {})
                cid = c.get("id", "?")
                desc = ""
                for d in c.get("descriptions", []):
                    if d.get("lang") == "en":
                        desc = d.get("value", "")
                        break
                refs = [r.get("url", "") for r in c.get("references", [])[:2]]
                parts.append(f"{cid}: {desc} Références: {' '.join(refs)}")
            if parts:
                docs.append({
                    "cwe": cwe, "source": "NVD (NIST)", "url": api,
                    "type": "cve", "title": title,
                    "text": "\n\n".join(parts),
                })
                print(f"  [OK]   {title}  ({len(parts)} CVE)")
            else:
                failed.append(f"{title} (0 résultat NVD)")
        except Exception as e:
            failed.append(f"{title} (NVD parse: {type(e).__name__})")
    return docs, failed


def main():
    import urllib.parse
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(Path(__file__).resolve().parent / "rag"))
    args = ap.parse_args()
    print("== Collecte des sources RAG ==")
    docs, failed = collect()
    print(f"\n== {len(docs)} sources collectées, {len(failed)} échecs ==")
    store = RAGStore.build(docs, args.out)
    stats = store.stats()
    print(f"\nStore construit : {stats['chunks']} chunks, backend={stats['backend']}")
    print(f"  par CWE   : {stats['per_cwe']}")
    print(f"  sources   : {stats['sources']}")
    out_meta = Path(args.out) / "build_report.json"
    out_meta.write_text(json.dumps({
        "sources_collected": len(docs), "failures": failed,
        "chunks": stats["chunks"], "per_cwe": stats["per_cwe"],
        "source_list": [{"cwe": d["cwe"], "source": d["source"], "url": d["url"],
                         "type": d["type"], "title": d["title"]} for d in docs],
    }, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"  rapport   : {out_meta}")
    if failed:
        print("\nÉchecs de collecte (sources absentes du store) :")
        for f in failed:
            print(f"  - {f}")


if __name__ == "__main__":
    main()
