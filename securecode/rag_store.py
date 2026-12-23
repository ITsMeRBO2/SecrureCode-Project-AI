"""RAG store : guidance de sécurité récupérable pour ancrer le LLM (anti-hallucination).

Conception (contrainte : modèles locaux uniquement, 16 Go RAM) :
  - SOURCES : cheat sheets OWASP, OWASP Top 10, entrées CWE, CVE/NVD, SEI CERT,
    guides Oracle, javadoc des librairies (PreparedStatement, ProcessBuilder,
    OWASP Java Encoder, Commons Text), NIST SARD/Juliet, OWASP Benchmark,
    articles de référence (PortSwigger). Collectées par scripts/collect_rag_sources.py.
  - CHUNKING : ~900 caractères, chevauchement ~150, sur frontières de phrases.
  - DÉDUPLICATION : SHA-1 du texte normalisé (inter- et intra-sources).
  - MÉTADONNÉES PAR CHUNK : cwe (CWE-79/89/78 ou "general"), source, url, type,
    title — chaque sortie CITABLE et vérifiable (jamais inventée).
  - EMBEDDINGS : TF-IDF (mot 1-2 grammes + char 3-5 grammes) — déterministe,
    zéro RAM supplémentaire, fonctionne partout. OPTION : embeddings Ollama
    (nomic-embed-text, 274 Mo) — fichier sidecar `embeddings_ollama.npz`,
    ré-embeddings automatiques si Ollama + le modèle sont disponibles au
    chargement (cache persistant), sinon fallback TF-IDF silencieux.
  - VECTOR STORE PERSISTENT : chunks.json + rag_store.joblib (vecteur TF-IDF +
    matrice creuse) dans un répertoire (livré avec l'application).
  - RETRIEVAL : top-k filtré par CWE (chunks du CWE du finding d'abord, puis
    "general"), similarité cosinus. Si le store est vide/absent, retrieve()
    retourne [] — le LLM reçoit « aucune source récupérée » et le DIT au lieu
    d'inventer (prompt + parsing garantis côté genai_explainer).
"""
from __future__ import annotations

import hashlib
import html as _html
import json
import re
import urllib.request
from pathlib import Path
from typing import Optional

import numpy as np



_SENT_SPLIT_RE = re.compile(r"(?<=[.!?;:])\s+|\n{2,}")


def _norm_for_hash(text: str) -> str:
    return re.sub(r"[^a-z0-9]", "", text.lower())


def chunk_text(text: str, size: int = 900, overlap: int = 150) -> list[str]:
    """Découpe en chunks de ~size caractères (frontières de phrases, overlap)."""
    if not text:
        return []
    sentences = [s.strip() for s in _SENT_SPLIT_RE.split(text) if s.strip()]
    chunks: list[str] = []
    cur: list[str] = []
    cur_len = 0
    for s in sentences:
        if cur_len + len(s) > size and cur:
            chunks.append(" ".join(cur))
            back: list[str] = []
            back_len = 0
            for prev in reversed(cur):
                if back_len + len(prev) > overlap:
                    break
                back.insert(0, prev)
                back_len += len(prev)
            cur = list(back)
            cur_len = back_len
        cur.append(s)
        cur_len += len(s)
    if cur:
        chunks.append(" ".join(cur))
    return [c for c in chunks if len(c) >= 80]



class TfidfBackend:
    """TF-IDF mots (1-2) + caractères (3-5) — même famille de features que le
    classificateur ML (éprouvée sur ce corpus). Déterministe, ~0 RAM en plus."""

    name = "tfidf"

    def __init__(self):
        from sklearn.feature_extraction.text import TfidfVectorizer
        from sklearn.pipeline import FeatureUnion
        self.vectorizer = FeatureUnion([
            ("word", TfidfVectorizer(token_pattern=r"[A-Za-z_$][A-Za-z0-9_$]*",
                                     ngram_range=(1, 2), min_df=1, max_df=0.98,
                                     sublinear_tf=True)),
            ("char", TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5),
                                     min_df=1, max_df=0.98, sublinear_tf=True)),
        ])
        self.matrix = None

    def fit(self, texts: list[str]):
        self.matrix = self.vectorizer.fit_transform(texts)
        return self

    def embed_query(self, text: str):
        return self.vectorizer.transform([text])


class OllamaEmbedBackend:
    """Embeddings via l'API /api/embed d'Ollama (nomic-embed-text, 274 Mo).

    Utilisé uniquement si Ollama tourne ET que le modèle est présent (le
    sidecar embeddings_ollama.npz est reconstruit automatiquement une fois,
    puis mis en cache). Sinon → fallback TF-IDF silencieux.
    """

    name = "ollama"

    def __init__(self, host: str = "http://localhost:11434",
                 model: str = "nomic-embed-text"):
        self.host = host.rstrip("/")
        self.model = model
        self.matrix = None

    def is_available(self, timeout: int = 4) -> bool:
        try:
            req = urllib.request.Request(f"{self.host}/api/tags",
                                         headers={"User-Agent": "securecode"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            names = {m.get("name", "") for m in data.get("models", [])}
            return any(n.split(":")[0] == self.model.split(":")[0] for n in names)
        except Exception:
            return False

    def embed(self, texts: list[str], timeout: int = 60) -> np.ndarray:
        payload = json.dumps({"model": self.model, "input": texts}).encode("utf-8")
        req = urllib.request.Request(
            f"{self.host}/api/embed", data=payload,
            headers={"Content-Type": "application/json", "User-Agent": "securecode"},
            method="POST")
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        embs = data.get("embeddings", [])
        return np.asarray(embs, dtype=np.float32)

    def embed_query(self, text: str):
        v = self.embed([text])[0]
        n = float(np.linalg.norm(v))
        return v / (n or 1.0)



class RAGStore:
    """Store persistant de chunks + retrieval top-k filtré par CWE."""

    CHUNKS_FILE = "chunks.json"
    STORE_FILE = "rag_store.joblib"
    OLLAMA_SIDEcar = "embeddings_ollama.npz"
    VERSION = 2

    def __init__(self, path: str | Path, prefer_ollama: bool = True,
                 ollama_host: str = "http://localhost:11434",
                 ollama_model: str = "nomic-embed-text"):
        self.path = Path(path)
        self.chunks: list[dict] = []
        self.backend_name = "tfidf"
        self._tfidf: Optional[TfidfBackend] = None
        self._ollama: Optional[OllamaEmbedBackend] = None
        self._dense_matrix: Optional[np.ndarray] = None
        if self.path.is_dir() and (self.path / self.CHUNKS_FILE).exists():
            self._load(prefer_ollama, ollama_host, ollama_model)

    def _load(self, prefer_ollama, ollama_host, ollama_model):
        self.chunks = json.loads((self.path / self.CHUNKS_FILE).read_text(encoding="utf-8"))
        store_file = self.path / self.STORE_FILE
        if store_file.exists():
            import joblib
            data = joblib.load(store_file)
            self._tfidf = data.get("backend")
            if self._tfidf is not None:
                self._tfidf.matrix = data.get("matrix")
        sidecar = self.path / self.OLLAMA_SIDEcar
        if prefer_ollama and sidecar.exists():
            try:
                ob = OllamaEmbedBackend(host=ollama_host, model=ollama_model)
                if ob.is_available():
                    z = np.load(sidecar, allow_pickle=False)
                    if int(z["n_chunks"]) == len(self.chunks):
                        self._ollama = ob
                        self._dense_matrix = z["matrix"]
                        self.backend_name = "ollama"
            except Exception:
                pass
        if self._ollama is None and self._tfidf is not None:
            self.backend_name = "tfidf"

    @property
    def is_ready(self) -> bool:
        return bool(self.chunks)

    def retrieve(self, query: str, cwe: Optional[str] = None, k: int = 4) -> list[dict]:
        """Top-k chunks pour la requête, filtrés par CWE ( CWE d'abord, puis general).

        Retourne [{id: S1..Sk, cwe, source, url, type, title, text, score}].
        Store vide / requête sans support → [] (le LLM devra le dire).
        """
        if not self.is_ready or k <= 0:
            return []
        cwe = cwe if cwe in ("CWE-79", "CWE-89", "CWE-78") else None
        try:
            if self._ollama is not None and self._dense_matrix is not None:
                qv = self._ollama.embed_query(query)
                sims = self._dense_matrix @ qv
            elif self._tfidf is not None and self._tfidf.matrix is not None:
                qv = self._tfidf.embed_query(query)
                sims = np.asarray((self._tfidf.matrix @ qv.T).todense()).ravel()
            else:
                return []
        except Exception:
            try:
                if self._tfidf is not None and self._tfidf.matrix is not None:
                    qv = self._tfidf.embed_query(query)
                    sims = np.asarray((self._tfidf.matrix @ qv.T).todense()).ravel()
                else:
                    return []
            except Exception:
                return []
        order = np.argsort(-sims)
        picked: list[int] = []
        if cwe:
            picked = [int(i) for i in order
                     if self.chunks[int(i)].get("cwe") == cwe][:k]
        if len(picked) < k:
            picked += [int(i) for i in order
                       if int(i) not in picked
                       and self.chunks[int(i)].get("cwe") == "general"][:k - len(picked)]
        out = []
        for rank, idx in enumerate(picked, start=1):
            c = dict(self.chunks[idx])
            c["id"] = f"S{rank}"
            c["score"] = round(float(sims[idx]), 4)
            out.append(c)
        return out

    def retrieve_for_findings(self, findings: list, k: int = 4) -> list[dict]:
        """Guidance pour une LISTE de findings (remédiation) : requête groupée."""
        if not findings:
            return []
        cwes = sorted({f.cwe for f in findings if f.cwe in ("CWE-79", "CWE-89", "CWE-78")})
        query = " ".join(
            [f"{c} fix Java secure coding" for c in cwes]
            + [f"{f.cwe} {(f.snippet or '')[:200]}" for f in findings[:3]])
        return self.retrieve(query, cwe=(cwes[0] if len(cwes) == 1 else None), k=k)

    def upgrade_ollama_embeddings(self, ollama_host: str = "http://localhost:11434",
                                  ollama_model: str = "nomic-embed-text") -> bool:
        """Re-embed tous les chunks avec Ollama (si dispo) et cache le sidecar.

        Appelé automatiquement par build_rag_store CLI / au démarrage de l'app
        si l'utilisateur a `ollama pull nomic-embed-text`. No-op sinon.
        """
        if not self.chunks:
            return False
        try:
            ob = OllamaEmbedBackend(host=ollama_host, model=ollama_model)
            if not ob.is_available():
                return False
            texts = [c["text"] for c in self.chunks]
            embs = []
            B = 64
            for i in range(0, len(texts), B):
                embs.append(ob.embed(texts[i:i + B]))
            mat = np.concatenate(embs, axis=0).astype(np.float32)
            norms = np.linalg.norm(mat, axis=1, keepdims=True)
            mat = mat / np.where(norms == 0, 1.0, norms)
            np.savez(self.path / self.OLLAMA_SIDEcar,
                     matrix=mat, n_chunks=len(self.chunks),
                     model=ollama_model)
            self._ollama = ob
            self._dense_matrix = mat
            self.backend_name = "ollama"
            return True
        except Exception:
            return False

    def stats(self) -> dict:
        per_cwe: dict[str, int] = {}
        per_source: dict[str, int] = {}
        for c in self.chunks:
            per_cwe[c.get("cwe", "?")] = per_cwe.get(c.get("cwe", "?"), 0) + 1
            per_source[c.get("source", "?")] = per_source.get(c.get("source", "?"), 0) + 1
        return {"chunks": len(self.chunks), "per_cwe": per_cwe,
                "sources": len(per_source), "backend": self.backend_name}

    @classmethod
    def build(cls, docs: list[dict], out_dir: str | Path,
              chunk_size: int = 900, overlap: int = 150) -> "RAGStore":
        """docs = [{cwe, source, url, type, title, text}] → store persistant."""
        out_dir = Path(out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        chunks: list[dict] = []
        seen: set[str] = set()
        for d in docs:
            for piece in chunk_text(d.get("text", ""), size=chunk_size, overlap=overlap):
                h = _norm_for_hash(piece)
                if not h or h in seen:
                    continue
                seen.add(h)
                chunks.append({
                    "cwe": d.get("cwe", "general"),
                    "source": d.get("source", "?"),
                    "url": d.get("url", ""),
                    "type": d.get("type", ""),
                    "title": d.get("title", d.get("source", "?")),
                    "text": piece,
                })
        backend = TfidfBackend().fit([c["text"] for c in chunks])
        import joblib
        joblib.dump({"backend": backend, "matrix": backend.matrix},
                    out_dir / cls.STORE_FILE)
        (out_dir / cls.CHUNKS_FILE).write_text(
            json.dumps(chunks, ensure_ascii=False, indent=1), encoding="utf-8")
        store = cls(out_dir, prefer_ollama=False)
        try:
            store.upgrade_ollama_embeddings()
        except Exception:
            pass
        return store
