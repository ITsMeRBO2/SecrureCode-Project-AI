# SecureCode AI

Application locale (**Streamlit**) d'analyse et de remédiation de vulnérabilités applicatives (**CWE-89** SQLi, **CWE-79** XSS, **CWE-78** OS Command Injection) pour **Java** et **Python**, combinant :
- **SAST** : parseur AST et suivi de teinte (*taint tracking*) intra/inter-méthodes
- **Machine Learning** : classificateur `TF-IDF + SVD + MLP` (`models/large_vuln_clf.joblib`, Macro-F1 = 0.9655)
- **GenAI + RAG** : Ollama local (`qwen2.5-coder:1.5b`) ancré sur 598 chunks curatés (`rag/`) avec repli `MockLLMClient`
- **Remédiation vérifiée** : boucle correctif → re-scan → compilation `javac`

---

## 1. Ce qu'il faut installer

### Python 3.10+ et dépendances
```bash
pip install -r requirements.txt
```

### Ollama + modèle LLM local (recommandé)
Installez [Ollama](https://ollama.com/), puis téléchargez le modèle utilisé par défaut :
```bash
ollama pull qwen2.5-coder:1.5b
```
*(Optionnel, pour les embeddings sémantiques RAG : `ollama pull nomic-embed-text`)*

> Si Ollama n'est pas lancé, l'application bascule automatiquement sur `MockLLMClient`.

### JDK (`javac` dans le `PATH`, recommandé)
Nécessaire pour vérifier la compilation des correctifs Java générés :
- **Windows** : installer [Temurin JDK 17/21](https://adoptium.net/) et l'ajouter au `PATH`
- **Linux** : `sudo apt-get install default-jdk`

---

## 2. Commandes pour lancer le projet

1. **Démarrer le serveur Ollama** (dans un terminal séparé) :
   ```bash
   ollama serve
   ```

2. **Lancer l'application Streamlit** :
   - **Windows** :
     ```bat
     run.bat
     ```
   - **Linux / macOS** :
     ```bash
     chmod +x run.sh
     ./run.sh
     ```
   - **Ou directement** :
     ```bash
     streamlit run app.py
     ```

L'interface s'ouvre sur **http://localhost:8501** avec 2 onglets : **Analyse & Remédiation** (snippet, fichier `.java`/`.py`, archive `.zip` + diff côte à côte) et **Métriques**.

---

## 3. Fonctionnement du pipeline

```text
Entrée (.java / .py / .zip / snippet)
  └─▶ 1. Détection de langage & extraction multi-fichiers (.zip)
        └─▶ 2. SAST (AST + Taint Tracking)  ∪  3. ML par méthode (TF-IDF + SVD + MLP)
              └─▶ 4. Détection LLM (optionnelle) & Résolution de ligne en cascade
                    └─▶ 5. Déduplication + RAG (top-4) + GenAI (Ollama qwen2.5-coder:1.5b)
                          └─▶ 6. Remédiation vérifiée (correctif → re-scan → javac)
```

1. **Importation & routage** : l'entrée (code collé, fichier `.java`/`.py` ou archive `.zip`) est inspectée par contenu (6 000 premiers caractères) pour identifier le langage ; pour un `.zip`, les résumés inter-fichiers sont extraits avant l'analyse.
2. **Analyse SAST (AST + Taint Tracking)** : un parseur AST maison analyse chaque méthode (intra-méthode, inter-méthodes et inter-fichiers) et suit la propagation des données non fiables (*sources*) jusqu'aux fonctions sensibles (*sinks*), tout en reconnaissant les sanitizeurs et gardes allow-list.
3. **Classification ML (`TF-IDF + SVD + MLP`)** : chaque méthode extraite est classifiée indépendamment (seuil `0.40`). Une prédiction ML n'est retenue que si un sink correspondant au CWE prédit est présent dans la méthode.
4. **Détection LLM & résolution de localisation** : si SAST et ML ne remontent rien et que l'option est activée, le LLM produit un verdict global. Tout finding ML/LLM sans numéro de ligne passe par une résolution en cascade (SAST strict → SAST *relaxed* → scan brut des sinks ; sinon classé en `unresolved`).
5. **Déduplication, RAG & GenAI** : les findings identiques `(cwe, line, function, sink)` sont fusionnés. Le store RAG (`rag/`) fournit les 4 passages les plus pertinents par CWE, et **Ollama (`qwen2.5-coder:1.5b`)** (ou `MockLLMClient` hors ligne) génère l'explication, le correctif, les tests unitaires et les citations ancrées `[S#]`.
6. **Remédiation en boucle fermée** : le moteur génère le code corrigé (via LLM ou règles déterministes Java), re-scanne le résultat avec le pipeline complet, vérifie la compilation via `javac` et contrôle le périmètre du diff (`clean`, `partial` ou `failed`).

