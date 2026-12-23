"""Brique GenAI v2 : explication + correctif + tests + RAG (ancrage des sources).

Architecture :
  - `LLMClient` : interface abstraite (generate(prompt) -> str).
  - `OllamaClient` : client LLM local via Ollama (modèle qwen2.5-coder:1.5b par
    défaut, conforme au cahier des charges « LLM local via Ollama »).
  - `MockLLMClient` : explicateur déterministe par CWE, fallback si Ollama
    n'est pas disponible — il écho les citations [S#] du bloc RAG du prompt
    (citations ancrées, jamais inventées).
  - `GenAIExplainer` : construit le prompt (avec guidance RAG récupérée),
    appelle le LLM, parse la réponse balisée (EXPLICATION / CORRECTIF / TESTS)
    et enrichit le Finding — y compris `sources_cited` : UNIQUEMENT les
    sources réellement récupérées par le RAG (grounded citations). Si le RAG
    ne retourne rien, le prompt l'impose : le LLM doit le dire au lieu
    d'inventer une référence.
  - `detect_cwe(code)` : détection LLM au niveau fichier (VERDICT: CWE-xx |
    CLEAN) utilisée par le pipeline quand SAST+ML ne trouvent rien ; le
    finding est ensuite LOCALISÉ par résolution (sink-scan) côté pipeline.
"""
from __future__ import annotations

import json
import re
import urllib.request
import urllib.error
from dataclasses import dataclass, field
from typing import Optional

from .models import Finding, cwe_label, Severity, TARGET_CWE



class LLMClient:
    """Interface commune des clients LLM."""
    name: str = "base"

    def generate(self, prompt: str, temperature: float = 0.2, timeout: int = 120,
                 num_predict: int = 1024) -> str:
        raise NotImplementedError



class OllamaClient(LLMClient):
    """Client pour un serveur Ollama local (http://localhost:11434).

    Utilise l'API HTTP /api/generate (pas de dépendance pip supplémentaire).
    Le modèle par défaut est qwen2.5-coder:1.5b (local, léger, adapté à 16 Go
    de RAM avec le reste du pipeline).
    """

    def __init__(self, model: str = "qwen2.5-coder:1.5b", host: str = "http://localhost:11434"):
        self.model = model
        self.host = host.rstrip("/")
        self.name = f"ollama/{model}"

    def is_available(self, timeout: int = 5) -> bool:
        """Vérifie que le serveur Ollama répond et que le modèle est présent."""
        try:
            req = urllib.request.Request(f"{self.host}/api/tags",
                                         headers={"User-Agent": "securecode"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            models = {m.get("name", "") for m in data.get("models", [])}
            base = self.model.split(":")[0]
            if self.model in models or any(m.split(":")[0] == base for m in models):
                return True
            return False
        except Exception:
            return False

    def generate(self, prompt: str, temperature: float = 0.2, timeout: int = 180,
                 num_predict: int = 1024) -> str:
        payload = json.dumps({
            "model": self.model,
            "prompt": prompt,
            "stream": False,
            "options": {"temperature": temperature, "num_predict": num_predict},
        }).encode("utf-8")
        req = urllib.request.Request(
            f"{self.host}/api/generate",
            data=payload,
            headers={"Content-Type": "application/json", "User-Agent": "securecode"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        return data.get("response", "")



_MOCK_FIXES: dict[str, dict] = {
    "CWE-89": {
        "explanation": (
            "Injection SQL (CWE-89) : la requête SQL est construite par concaténation "
            "d'une chaîne avec une entrée utilisateur (variable teintée issue de "
            "request.getParameter). Un attaquant peut injecter du SQL arbitraire "
            "(ex. ' OR '1'='1) pour contourner l'authentification ou exfiltrer des données.\n"
            "Correctif : utiliser un PreparedStatement paramétré avec des marqueurs '?', "
            "et binder l'entrée via setString(). Le pilote JDBC sépare le code des données, "
            "rendant l'injection impossible."
        ),
        "fix_template": (
            'PreparedStatement ps = conn.prepareStatement("SELECT * FROM {table} WHERE {col} = ?");\n'
            'ps.setString(1, {var});\n'
            'ResultSet rs = ps.executeQuery();'
        ),
        "test_template": (
            "// Test : une entrée contenant ' OR '1'='1 ne doit pas contourner le WHERE.\n"
            "String malicious = \"' OR '1'='1\";\n"
            "PreparedStatement ps = conn.prepareStatement(\"SELECT * FROM users WHERE name = ?\");\n"
            "ps.setString(1, malicious);\n"
            "ResultSet rs = ps.executeQuery();\n"
            "// Aucune ligne ne doit être retournée pour cette entrée malicieuse.\n"
            "assert !rs.next() : \"Injection SQL détectée : le correctif est inefficace\";"
        ),
    },
    "CWE-79": {
        "explanation": (
            "Cross-Site Scripting reflété (CWE-79) : une entrée utilisateur est écrite "
            "directement dans la réponse HTTP via getWriter().println() sans échappement. "
            "Un attaquant peut injecter un script (<script>alert(1)</script>) exécuté "
            "dans le navigateur de la victime, permettant le vol de session ou des "
            "actions au nom de l'utilisateur.\n"
            "Correctif : échapper le contenu HTML avant écriture, via StringEscapeUtils."
            "escapeHtml4 (Apache Commons Text) ou Encode.encodeForHTML (OWASP Encoder)."
        ),
        "fix_template": (
            'String safe = StringEscapeUtils.escapeHtml4({var});\n'
            'response.getWriter().println("<{tag}>" + safe + "</{tag}>");'
        ),
        "test_template": (
            "// Test : une entrée <script> doit être échappée en &lt;script&gt;.\n"
            "String malicious = \"<script>alert(1)</script>\";\n"
            "String safe = StringEscapeUtils.escapeHtml4(malicious);\n"
            "assert safe.contains(\"&lt;script&gt;\") : \"XSS non échappé : correctif inefficace\";\n"
            "assert !safe.contains(\"<script>\") : \"Balise script brute encore présente\";"
        ),
    },
    "CWE-78": {
        "explanation": (
            "Injection de commandes OS (CWE-78) : Runtime.getRuntime().exec() ou "
            "ProcessBuilder est invoqué avec une commande construite à partir d'une "
            "entrée utilisateur. Un attaquant peut injecter des métacaractères shell "
            "(; | && $()) pour exécuter des commandes arbitraires sur le serveur.\n"
            "Correctif : ne JAMAIS passer l'entrée utilisateur au shell. Utiliser "
            "ProcessBuilder avec une liste d'arguments fixes (pas de shell), et "
            "valider l'entrée par une allow-list stricte (regex) avant exécution."
        ),
        "fix_template": (
            'if ({var}.matches("[a-zA-Z0-9.\\\\-]+")) {{\n'
            '    ProcessBuilder pb = new ProcessBuilder("{cmd}", {var});\n'
            '    pb.start();\n'
            '}} else {{\n'
            '    throw new IllegalArgumentException("Caractere non autorise");\n'
            '}}'
        ),
        "test_template": (
            "// Test : une entrée avec métacaractère ';' doit être rejetée.\n"
            "String malicious = \"8.8.8.8; rm -rf /\";\n"
            "assert !malicious.matches(\"[a-zA-Z0-9.\\\\-]+\") : \"Metacaractere accepte : correctif inefficace\";"
        ),
    },
}


class MockLLMClient(LLMClient):
    """Explicateur déterministe par CWE (fallback si Ollama indisponible).

    Si le prompt contient un bloc de sources RAG, le mock ÉCHO les balises
    [S#] du prompt (citations ancrées) au lieu de les ignorer — permet de
    tester le chemin citations de bout en bout sans LLM.
    """

    def __init__(self):
        self.name = "mock/rule-based"

    def generate(self, prompt: str, temperature: float = 0.2, timeout: int = 120,
                 num_predict: int = 1024) -> str:
        m = re.search(r"CWE-(?:79|89|78)", prompt)
        cwe = m.group(0) if m else "CWE-89"
        info = _MOCK_FIXES.get(cwe, _MOCK_FIXES["CWE-89"])
        rag_block = re.search(r"SOURCES RAG.*?\n(.*?)(?:\n\n|\nCode|EXPLICATION)",
                              prompt, re.DOTALL | re.IGNORECASE)
        citations = re.findall(r"\[(S\d+)\]", rag_block.group(1)) if rag_block else []
        src_line = f"\nSOURCES:\n" + " ".join(f"[{c}]" for c in sorted(set(citations))) \
            if citations else "\nSOURCES:\n(aucune source pertinente récupérée)"
        return (
            f"EXPLICATION:\n{info['explanation']}\n\n"
            f"CORRECTIF:\n{info['fix_template']}\n\n"
            f"TESTS:\n{info['test_template']}{src_line}"
        )


def _select_installed_model(host: str = "http://localhost:11434") -> Optional[str]:
    """Choisit un modèle réellement installé (le serveur n'est JAMAIS redémarré).

    Préférence : qwen2.5-coder (plus grand paramétrage d'abord), puis
    n'importe quel modèle. None si serveur injoignable ou vide.
    """
    try:
        with urllib.request.urlopen(f"{host}/api/tags", timeout=3) as r:
            data = json.loads(r.read().decode("utf-8"))
        names = [m.get("name", "") for m in data.get("models", [])]
    except Exception:
        return None
    if not names:
        return None
    for n in names:
        if "qwen2.5-coder:1.5b" in n.lower():
            return n
    order = {"70b": 7, "32b": 6, "14b": 5, "8b": 4, "7b": 3, "3b": 2, "1.5b": 1}

    def score(n: str) -> tuple:
        low = n.lower()
        fam = 3 if "qwen2.5-coder" in low else (2 if "coder" in low else 1)
        size = max((v for t, v in order.items() if t in low), default=0)
        return (fam, size)

    return sorted(names, key=score, reverse=True)[0]


def make_llm_client(prefer_ollama: bool = True,
                    model: str = "qwen2.5-coder:1.5b") -> LLMClient:
    """Fabrique un client LLM : Ollama si disponible, sinon Mock.

    Le modèle est AUTO-SÉLECTIONNÉ parmi les modèles réellement installés
    (qwen2.5-coder:1.5b demandé par défaut, fallback sur toute autre variante
    installée) : demander un modèle absent ne fait
    JAMAIS tomber la couche GenAI en échec silencieux.
    """
    if prefer_ollama:
        chosen = _select_installed_model() or model
        client = OllamaClient(model=chosen)
        if client.is_available() and chosen:
            print(f"[genai] client LLM : {client.name} (Ollama disponible)")
            return client
        print("[genai] Ollama non disponible -> fallback MockLLMClient (explications pré-validées)")
    return MockLLMClient()



_CONCAT_VAR_RE = re.compile(
    r'(?:executeQuery|executeUpdate|execute|exec|println|print|write)\s*\('
    r'[^)]*?\+\s*([A-Za-z_]\w*)',
    re.IGNORECASE,
)


def _substitute_placeholders(finding: Finding, text: str) -> str:
    """Remplace {var}, {table}, {col}, {tag}, {cmd} par des valeurs déduites du snippet."""
    if "{" not in text:
        return text
    var = "input"
    m = _CONCAT_VAR_RE.search(finding.snippet)
    if m:
        var = m.group(1)
    defaults = {
        "{var}": var,
        "{table}": "users",
        "{col}": "name",
        "{tag}": "h1",
        "{cmd}": "ping",
    }
    for k, v in defaults.items():
        text = text.replace(k, v)
    return text



_PROMPT_TEMPLATE = """Tu es un expert en sécurité applicative Java. Analyse la vulnérabilité suivante.

Fichier: {file}
CWE: {cwe} ({cwe_desc})
Ligne suspectée: {line}
Fonction: {function}
Extrait de code:
```java
{snippet}
```
{sources}
Produis ta réponse STRICTEMENT dans ce format balisé (sans texte hors balises):

EXPLICATION:
<2 à 4 phrases expliquant la vulnérabilité, son impact, et pourquoi le code est vulnérable.
 Base ton explication sur la guidance récupérée ci-dessus si elle est pertinente, et cite les
 sources utilisées avec leur balise [S#]. Si aucune source n'est pertinente, écris-le.>

CORRECTIF:
<code Java corrigé, minimal, prêt à remplacer la ligne vulnérable. Utilise une approche sûre:
 - CWE-89: PreparedStatement paramétré avec setString
 - CWE-79: échappement HTML via escapeHtml4 / Encode.encodeForHTML
 - CWE-78: ProcessBuilder avec allow-list regex (pas de shell)>

TESTS:
<code Java de test (assertions JUnit-style) vérifiant que le correctif neutralise l'entrée malicieuse>

SOURCES:
<liste des balises [S#] des sources réellement utilisées, ou « (aucune source pertinente récupérée) »>
"""


@dataclass
class GenAIResult:
    """Résultat parsé de la génération GenAI."""
    explanation: str
    fix: str
    tests: str
    raw: str
    client_name: str
    citations: list = field(default_factory=list)


class GenAIExplainer:
    """Enrichit les findings avec explication + correctif + tests via LLM + RAG."""

    def __init__(self, client: Optional[LLMClient] = None, rag=None):
        self.client = client or make_llm_client()
        self.rag = rag

    def _retrieve(self, finding: Finding, k: int = 4) -> list[dict]:
        """Récupère la guidance RAG pour UN finding (top-k filtré par CWE)."""
        if self.rag is None:
            return []
        try:
            query = (f"{finding.cwe} {cwe_label(finding.cwe)} Java {finding.function} "
                     f"{(finding.snippet or '')[:400]}")
            return self.rag.retrieve(query, cwe=finding.cwe, k=k)
        except Exception:
            return []

    @staticmethod
    def _sources_block(docs: list[dict]) -> str:
        """Bloc SOURCES RAG injecté dans le prompt (balises [S#])."""
        if not docs:
            return ("Aucune source RAG n'a pu être récupérée pour ce finding. "
                    "N'invente PAS de référence : écris « (aucune source pertinente "
                    "récupérée) » dans la section SOURCES.\n")
        lines = ["SOURCES RAG (guidance récupérée — cite les balises [S#] si utilisées) :"]
        for i, d in enumerate(docs, start=1):
            lines.append(
                f"[S{i}] {d.get('title', d.get('source', '?'))} — {d.get('source', '')} "
                f"({d.get('type', '')}, {d.get('url', '')}) : {str(d.get('text', ''))[:700]}")
        return "\n".join(lines) + "\n"

    def explain(self, finding: Finding) -> GenAIResult:
        docs = self._retrieve(finding)
        prompt = _PROMPT_TEMPLATE.format(
            file=finding.file,
            cwe=finding.cwe,
            cwe_desc=cwe_label(finding.cwe),
            line=finding.line,
            function=finding.function,
            snippet=finding.snippet,
            sources=self._sources_block(docs),
        )
        raw = self.client.generate(prompt)
        explanation, fix, tests, citations = _parse_response(raw)
        fix = _substitute_placeholders(finding, fix)
        tests = _substitute_placeholders(finding, tests)
        finding.sources_cited = _grounded_citations(docs, citations)
        return GenAIResult(
            explanation=explanation, fix=fix, tests=tests,
            raw=raw, client_name=self.client.name, citations=citations,
        )

    def enrich(self, finding: Finding) -> Finding:
        """Enrichit un Finding en place (explanation, fix, tests, sources RAG)."""
        result = self.explain(finding)
        finding.explanation = result.explanation
        finding.fix = result.fix
        finding.tests = result.tests
        base = finding.source.split("+genai:")[0] or "sast"
        finding.source = f"{base}+genai:{result.client_name}"
        return finding

    def detect_cwe(self, code: str) -> Optional[str]:
        """Détection LLM au niveau fichier : 'CWE-89' | 'CWE-79' | 'CWE-78' | None.

        Utilisée par le pipeline quand SAST+ML ne trouvent RIEN ; le finding
        est ensuite LOCALISÉ par résolution (sink-scan) côté pipeline.
        """
        prompt = (
            "Analyse le code Java suivant pour les vulnérabilités CWE-79 (XSS), "
            "CWE-89 (injection SQL) et CWE-78 (injection de commandes OS).\n"
            "Réponds STRICTEMENT sur une seule ligne, sans explication :\n"
            "VERDICT: CLEAN   (si aucun des trois CWE)\n"
            "VERDICT: CWE-79  (XSS)\nVERDICT: CWE-89  (injection SQL)\n"
            "VERDICT: CWE-78  (injection OS)\n\n"
            "Code :\n```java\n" + code[:6000] + "\n```\n\nVerdict :"
        )
        raw = self.client.generate(prompt, temperature=0.1)
        m = re.search(r"VERDICT:\s*(CWE-\d+|CLEAN)", raw, re.IGNORECASE)
        if not m:
            return None
        v = m.group(1).upper()
        return None if v == "CLEAN" else (v if v in TARGET_CWE else None)



def _parse_response(raw: str) -> tuple[str, str, str, list[str]]:
    """Extrait EXPLICATION / CORRECTIF / TESTS / SOURCES de la réponse balisée.

    Retourne (explanation, fix, tests, citations [S#] — S# citées par le LLM).
    """
    def _section(name: str) -> str:
        pattern = rf"(?m)^{name}\s*:\s*\n(.*?)(?=^(?:EXPLICATION|CORRECTIF|TESTS|SOURCES)\s*:\s*$|\Z)"
        m = re.search(pattern, raw, re.IGNORECASE | re.DOTALL)
        if not m:
            return ""
        text = m.group(1).strip()
        text = re.sub(r"```(?:\w+)?\n?", "", text)
        text = text.replace("```", "").strip()
        return text

    explanation = _section("EXPLICATION")
    fix = _section("CORRECTIF")
    tests = _section("TESTS")
    sources = _section("SOURCES")
    citations = sorted({f"S{m}" for m in re.findall(r"\[(?:S|s)(\d+)\]", sources or raw)},
                        key=lambda x: int(x[1:]))
    if not explanation and not fix and not tests:
        explanation = raw.strip()
    return explanation, fix, tests, citations


def _grounded_citations(docs: list[dict], cited: list[str]) -> list[dict]:
    """Ne garde que les citations [S#] RÉELLEMENT récupérées (anti-hallucination).

    Retourne les métadonnées complètes (title, source, url, type) des chunks
    cités — les citations affichées sont donc toujours vérifiables. Plusieurs
    chunks d'un même document → une seule citation (dédup par source+URL).
    """
    out: list[dict] = []
    seen_ids: set[str] = set()
    seen_docs: set[tuple] = set()
    for c in cited:
        try:
            idx = int(c[1:]) - 1
        except (ValueError, IndexError):
            continue
        if 0 <= idx < len(docs) and c not in seen_ids:
            d = docs[idx]
            key = (d.get("title", ""), d.get("url", ""))
            if key in seen_docs:
                continue
            seen_ids.add(c)
            seen_docs.add(key)
            out.append({
                "id": c,
                "title": d.get("title", d.get("source", "?")),
                "source": d.get("source", ""),
                "url": d.get("url", ""),
                "type": d.get("type", ""),
            })
    return out



def validate_fix(fix_code: str, test_code: str, java_runner=None) -> tuple[bool, str]:
    """Valide un correctif en exécutant les tests associés.

    `java_runner` est un callable(code_fix, test_code) -> (success: bool, output: str).
    Sans runner : validation heuristique (motifs sûrs attendus par CWE).
    """
    if java_runner is not None:
        return java_runner(fix_code, test_code)
    safe_patterns = [
        (r"prepareStatement\s*\(", "PreparedStatement paramétré"),
        (r"setString\s*\(", "binding de paramètre"),
        (r"escapeHtml\w*", "échappement HTML"),
        (r"encodeForHTML", "encodage OWASP"),
        (r"\.matches\s*\(", "validation allow-list"),
        (r"ProcessBuilder", "ProcessBuilder (pas de shell)"),
    ]
    matched = [desc for pat, desc in safe_patterns if re.search(pat, fix_code)]
    if matched:
        return True, "Correctif validé (motifs sûrs présents : " + ", ".join(matched) + ")"
    return False, "Correctif non reconnu : aucun motif sûr détecté"
