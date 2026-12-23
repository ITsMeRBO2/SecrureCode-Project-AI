"""Modèles de données partagés par les trois approches (SAST / ML / GenAI).

Un `Finding` est l'unité de résultat produite par l'analyse d'un fichier Java :
il localise précisément la ligne et la fonction vulnérable, référence le CWE,
et porte (optionnellement) l'explication, le correctif et les tests proposés
par la brique GenAI.
"""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Optional

TARGET_CWE: tuple[str, ...] = ("CWE-79", "CWE-89", "CWE-78")

CLEAN_LABEL: str = "CLEAN"

ALL_LABELS: tuple[str, ...] = TARGET_CWE + (CLEAN_LABEL,)


class Severity(str, Enum):
    """Niveaux de gravité inspirés du CVSS simplifié."""
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


@dataclass
class Finding:
    """Résultat d'analyse localisé sur un fichier Java.

    Attributes:
        cwe: identifiant CWE (ex. "CWE-89") ou "CLEAN" si aucun problème.
        file: chemin du fichier analysé.
        line: numéro de ligne (1-indexé) de la construction vulnérable.
        function: nom de la méthode/fonction englobante.
        snippet: extrait de code autour de la ligne (pour contexte).
        severity: gravité estimée.
        confidence: score de confiance [0,1] (1.0 = règle SAST certaine).
        explanation: explication textuelle (remplie par GenAI).
        fix: proposition de correctif (remplie par GenAI).
        tests: tests associés au correctif (remplie par GenAI).
        source: origine du finding ("sast", "ml", "genai", "pipeline").
        sources_cited: sources RAG citées pour CE finding (grounded —
            uniquement ce qui a été réellement récupéré, jamais inventé) :
            [{id, title, source, url, type, score}].
        location_resolved: comment la ligne a été localisée : "" (SAST direct),
            "sast" (adoption d'un finding SAST strict), "sast-relaxed",
            "sink-scan" (scan brut des sinks du source), "unresolved".
    """
    cwe: str
    file: str
    line: int
    function: str
    snippet: str
    severity: Severity = Severity.MEDIUM
    confidence: float = 1.0
    explanation: str = ""
    fix: str = ""
    tests: str = ""
    source: str = "sast"
    advisory: bool = False
    sources_cited: list = field(default_factory=list)
    location_resolved: str = ""
    sink: str = ""

    def to_dict(self) -> dict:
        d = asdict(self)
        d["severity"] = self.severity.value
        return d

    @property
    def is_clean(self) -> bool:
        return self.cwe == CLEAN_LABEL


@dataclass
class FileReport:
    """Verdict consolidé pour un fichier analysé."""
    file: str
    verdict: str
    language: str = "java"
    findings: list[Finding] = field(default_factory=list)
    unresolved: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "file": self.file,
            "verdict": self.verdict,
            "language": self.language,
            "findings": [f.to_dict() for f in self.findings],
            "unresolved": [f.to_dict() for f in self.unresolved],
        }


def cwe_label(cwe: str) -> str:
    """Retourne une description courte d'un CWE."""
    return {
        "CWE-79": "Cross-Site Scripting (XSS)",
        "CWE-89": "Injection SQL",
        "CWE-78": "Injection de commandes OS",
        CLEAN_LABEL: "Aucune vulnérabilité détectée",
    }.get(cwe, cwe)
