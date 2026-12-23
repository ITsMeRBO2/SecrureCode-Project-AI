# SecureCode AI — Synthèse technique et académique du projet

## 1. Contexte et objectif

### Problème traité
Les outils classiques d'analyse statique (SAST) basés uniquement sur des expressions régulières génèrent un taux élevé de faux positifs (absence de suivi de flux de données) et manquent les vulnérabilités multi-lignes ou inter-méthodes. À l'inverse, les classificateurs de Machine Learning seuls prédisent une classe de vulnérabilité au niveau d'un fichier ou d'une méthode sans localiser précisément la ligne fautive ni produire de correctif vérifié. Enfin, les grands modèles de langage (LLM) généralistes exposent à des risques d'hallucination (références inventées, patchs qui ne compilent pas ou cassent la logique métier) et posent des contraintes de confidentialité lorsqu'ils sont appelés via des API cloud.

SecureCode AI adresse ce problème en combinant **SAST par AST et taint tracking**, **classification Machine Learning**, **RAG ancré** et **LLM local** au sein d'une station de travail unifiée dédiée à la détection et à la remédiation de vulnérabilités applicatives sur trois faiblesses critiques :
- **CWE-89** : Injection SQL
- **CWE-79** : Cross-Site Scripting (XSS reflété)
- **CWE-78** : Injection de commandes OS

### Public cible
- **Équipes de développement et AppSec / DevSecOps** souhaitant auditer du code Java (et secondairement Python) en local sans fuite de code source vers le cloud.
- **Étudiants, enseignants et chercheurs** en sécurité logicielle (contexte de laboratoire et démonstration pédagogique avec suite JUnit 5 intégrée).

### Valeur ajoutée
1. **Détection hybride complémentaire (principe d'union)** : l'AST SAST assure la localisation exacte (ligne, méthode, sink), le ML rattrape les motifs manqués par les règles, et le LLM local peut intervenir en dernier recours.
2. **Remédiation vérifiée en boucle fermée** : génération de patchs (LLM ou déterministes), re-scan par le pipeline complet, compilation réelle via `javac`, contrôle strict du périmètre du diff et détection de stagnation.
3. **Souveraineté et sobriété matérielle** : exécution 100 % locale sous un budget de 16 Go de RAM, avec mode dégradé fonctionnel hors ligne (fallback `MockLLMClient` et embeddings TF-IDF).
4. **Citations anti-hallucination** : chaque explication/correctif s'appuie sur un store RAG curaté (598 chunks, 25 sources) avec traçabilité vérifiable `[S#]`.

---

## 2. Architecture globale

### Composants principaux
- **Interface utilisateur (Streamlit + Altair)** : workstation sombre à 3 onglets (*Analyse & Remédiation*, *Démo mini-projet*, *Métriques*), affichage de diffs côte à côte et indicateurs temps réel (modèle ML, RAG, Ollama, JDK).
- **Orchestrateur (`SecureCodePipeline`)** : détecte le langage par contenu, exécute les couches SAST, ML et GenAI, résout la localisation des findings sans ligne, déduplique et produit un `FileReport` (`vulnerable`, `clean` ou `inconclusive`).
- **Moteurs SAST** :
  - *Java* : parseur AST léger sans dépendance externe + analyseur de teinte intra-méthode, inter-méthode et inter-fichiers (archives `.zip`).
  - *Python* : analyseur SAST léger par motifs et taint tracking.
- **Classificateur ML** : modèle principal `TF-IDF + SVD + MLP` (`LargeVulnClassifier`) ou repli `TF-IDF + LogisticRegression` (`VulnClassifier`), appliqué par méthode.
- **Couche GenAI & RAG (`GenAIExplainer` + `RAGStore`)** : client Ollama local (`qwen2.5-coder:1.5b`) avec repli déterministe `MockLLMClient`, alimenté par un store vectoriel persistant (TF-IDF ou `nomic-embed-text`).
- **Moteur de remédiation (`RemediationEngine`)** : boucle itérative *correctif → re-scan → compilation `javac` → contrôle de périmètre*.

### Flux de données de bout en bout

```mermaid
flowchart TD
    IN["Entrée utilisateur<br/>(Snippet, .java/.py, .zip)"] --> LANG["Détection de langage<br/>(contenu prioritaire sur extension)"]
    LANG -->|unknown| INC["Verdict: inconclusive"]
    LANG -->|Java / Python| SAST["Couche 1 : SAST<br/>(AST + Taint intra/inter-méthodes)"]
    LANG --> ML["Couche 2 : ML par méthode<br/>(TF-IDF+SVD+MLP, seuil 0.40)"]

    SAST --> MERGE["Fusion & Filtrage par famille de sink"]
    ML --> MERGE

    MERGE -->|Aucun finding & option activée| LLMDET["Couche 3 : Détection LLM<br/>(VERDICT CWE/CLEAN)"]
    MERGE -->|Findings présents| LOC
    LLMDET --> LOC["Résolution de localisation (3 couches)<br/>SAST strict → SAST relaxed → Raw sink-scan"]

    LOC --> DEDUP["Déduplication (CWE, ligne, fonction, sink)"]
    DEDUP --> RAG["Retrieval RAG top-k (k=4, filtré CWE)"]
    RAG --> GENAI["Enrichissement GenAI<br/>(Explication, Correctif, Tests, Citations [S#])"]
    GENAI --> REPORT["FileReport<br/>(vulnerable / clean / inconclusive)"]

    REPORT -->|Remédiation demandée| REM["RemediationEngine<br/>(LLM ou Rule-Based Java)"]
    REM --> VERIFY["Re-scan Pipeline + javac + Scope Check"]
    VERIFY -->|Findings restants / erreur javac| REM
    VERIFY -->|Clean / Stagnation / Max itérations| OUT["Code corrigé + Diff + Statut<br/>(clean / partial / failed)"]
```

---

## 3. Fonctionnement complet du pipeline

1. **Ingestion et routage de langage** : l'entrée (texte collé, fichier unique ou archive `.zip`) est inspectée sur ses 6 000 premiers caractères afin d'éviter les faux négatifs liés à une extension trompeuse (par exemple du code Java dans un fichier `.py`). Un contenu non reconnu renvoie immédiatement `inconclusive` (jamais `clean` par défaut). Pour les archives `.zip` ou répertoires multi-fichiers Java, des résumés inter-fichiers sont extraits au préalable.
2. **Analyse SAST** :
   - Construction d'un AST tolérant aux snippets incomplets, insensible aux commentaires et littéraux.
   - Suivi de teinte sensible au flux par CWE : propagation depuis les sources (`request.getParameter`, `getHeader`, `getenv`, `Scanner`, etc.), propagation inter-méthodes et inter-fichiers, neutralisation par sanitizeurs (`escapeHtml4`, `Encode.forHtml`, `parseInt`, etc.) ou clauses de garde allow-list (`matches(...)`, validateurs).
3. **Inférence ML par méthode** : chaque méthode extraite (≥ 25 caractères) est classifiée indépendamment pour aligner la distribution d'inférence sur celle d'entraînement. Une prédiction ML (`confidence >= 0.40`) n'est promue en finding que si la méthode contient un sink de la famille du CWE prédit (filtrage hors-distribution). En l'absence de méthodes parse-ables, le modèle s'exécute au niveau fichier.
4. **Détection LLM optionnelle** : si SAST et ML ne remontent rien et que l'option est activée, le LLM local est interrogé pour produire un verdict global (`CWE-79`, `CWE-89`, `CWE-78` ou `CLEAN`).
5. **Résolution de localisation en cascade** : tout finding ML ou LLM sans numéro de ligne passe par trois couches :
   - *Couche A* : adoption d'un finding SAST strict du même CWE dans la méthode.
   - *Couche B* : ré-analyse SAST en mode *relaxed* (`taint_params=True`).
   - *Couche C* : scan brut des sinks (`_raw_sink_scan`) vérifiant la présence d'arguments non sanitisés et teintés.
   - Si aucune couche n'aboutit, le finding bascule dans `unresolved` (avec drapeau `advisory=True` pour le ML, notamment sur Python où le modèle Java est hors distribution).
6. **Déduplication et enrichissement RAG/GenAI** : les findings partageant le même `(cwe, line, function, sink)` sont fusionnés (sources agrégées, confiance maximale conservée). Pour chaque finding, le `RAGStore` extrait jusqu'à 4 chunks pertinents et le LLM génère explication, correctif minimal, tests JUnit et citations `[S#]` filtrées pour ne retenir que les documents réellement injectés.
7. **Verdict final** : `vulnerable` si au moins un finding est localisé ; `inconclusive` en cas d'erreur d'analyse, de fichier non parse-able, de suspicion bloquante non localisable ou de confiance `CLEAN < 0.60` ; `clean` sinon.
8. **Boucle de remédiation** : le `RemediationEngine` tente d'abord un correctif via LLM local (avec contexte RAG groupé) ou bascule sur un correctif déterministe par règles AST/énoncés logiques en Java (`PreparedStatement`, échappement HTML, `ProcessBuilder` + allow-list). Chaque passe est validée par `javac` et re-scannée par le pipeline complet (sans GenAI pour la rapidité). Un contrôle de périmètre (`_scope_check`) vérifie que seuls les imports, les méthodes vulnérables et les helpers ajoutés en fin de classe ont été modifiés.

---

## 4. Stack technique

| Catégorie | Technologie / Outil | Raison du choix |
| :--- | :--- | :--- |
| **Langage principal** | Python 3.10+ | Écosystème ML/NLP natif, prototypage rapide et intégration Streamlit. |
| **Langages analysés** | Java (principal), Python | Java ciblé par le cahier des charges et les corpus NIST/OWASP ; Python ajouté pour couverture multi-langage. |
| **Interface Web** | Streamlit (`>=1.30`) + CSS custom | Déploiement local immédiat d'une interface analytique interactive sans stack frontend séparée. |
| **Visualisation** | Altair, Pandas, Matplotlib | Graphiques interactifs déclaratifs (matrices de confusion, P/R/F1) intégrés au thème sombre. |
| **Machine Learning** | scikit-learn (`>=1.3`), NumPy, Joblib | Pipeline TF-IDF/SVD/MLP léger sur CPU, sérialisation rapide et faible empreinte mémoire. |
| **Parseur SAST** | Parseur AST Java pur Python (`java_ast.py`) | Zéro dépendance externe, tolérant aux snippets incomplets, préservation exacte des numéros de ligne. |
| **LLM local** | Ollama (`http://localhost:11434`) via `urllib` | Confidentialité totale, exécution locale dans le budget 16 Go RAM, aucune dépendance pip supplémentaire. |
| **Vérification Java** | JDK (`javac` / `java`) + JUnit 5 Standalone | Preuve de compilabilité des correctifs générés et validation fonctionnelle par tests unitaires. |
| **Export / Rapports** | ReportLab, Pillow | Présents dans `requirements.txt` pour génération de rapports/visuels. |

---

## 5. LLM / IA générative

### Modèle et mode d'accès
- **Modèle principal** : `qwen2.5-coder:1.5b`, choisi pour sa spécialisation en génération/analyse de code et sa compatibilité avec un poste disposant de 16 Go de RAM.
- **Mode d'accès** : **100 % local** via l'API HTTP REST d'Ollama (`/api/generate` et `/api/tags`). Au démarrage, l'application sélectionne automatiquement le meilleur modèle `qwen2.5-coder` (ou à défaut `coder`) installé sur la machine (de `70b` à `1.5b`).
- **Mode dégradé** : si Ollama est injoignable ou absent, `MockLLMClient` prend le relais avec des explications, correctifs paramétrés et tests pré-validés par CWE, tout en conservant l'écho des citations RAG `[S#]`.

### Paramètres d'inférence
| Cas d'usage | Température | `num_predict` | Timeout | Format de sortie |
| :--- | :---: | :---: | :---: | :--- |
| **Enrichissement (`explain`)** | `0.2` | `1024` | `180 s` (défaut `OllamaClient`) | Balisé (`EXPLICATION`, `CORRECTIF`, `TESTS`, `SOURCES`) |
| **Détection (`detect_cwe`)** | `0.1` | `1024` | `180 s` | Ligne unique (`VERDICT: CWE-xx \| CLEAN`) sur 6 000 chars max |
| **Remédiation (`llm_fix`)** | Non spécifié (défaut `0.2`) | Non spécifié (défaut `1024`) | Configurable (`llm_timeout`) | Code complet corrigé + citations |

### Architecture RAG et lutte contre les hallucinations
- **Corpus (`rag/`)** : **598 chunks** extraits de **25 sources** curatées (0 échec de collecte) :
  - *Répartition par CWE* : `CWE-89` (215 chunks), `CWE-79` (183 chunks), `CWE-78` (159 chunks), `general` (41 chunks).
  - *Sources* : OWASP Cheat Sheet Series, OWASP Top 10, MITRE CWE, SEI CERT Oracle (`IDS00-J`, `IDS07-J`), Oracle Java SE Security Guide & Javadoc (`PreparedStatement`, `ProcessBuilder`), OWASP Java Encoder, Apache Commons Text, NIST SARD, OWASP Benchmark, PortSwigger Web Security Academy, et CVE réelles via l'API NVD (NIST).
- **Chunking & déduplication** : découpage sur frontières de phrases (~900 caractères, chevauchement de 150 caractères, seuil minimal 80 caractères) et déduplication par empreinte normalisée alphanumérique.
- **Embeddings et base vectorielle** :
  - *Backend par défaut* : **TF-IDF** (`FeatureUnion` mots 1-2 grammes + caractères 3-5 grammes, `sublinear_tf=True`), stocké localement dans `rag_store.joblib` + `chunks.json` (0 RAM GPU/LLM additionnelle).
  - *Backend sémantique optionnel* : **Ollama `nomic-embed-text`** (274 Mo) via `/api/embed`, mis en cache dans un sidecar `embeddings_ollama.npz` (vecteurs normalisés L2, batch de 64) avec repli silencieux vers TF-IDF en cas d'indisponibilité.
- **Retrieval et ancrage** : recherche top-`k` (`k=4`) par similarité cosinus, priorisant les chunks du CWE ciblé puis complétant par `general`. Les balises `[S1]..[S4]` sont injectées dans le prompt ; le parser `_grounded_citations` élimine toute citation qui ne correspond pas à un document réellement récupéré, et le prompt interdit explicitement d'inventer des références si le RAG ne retourne rien.

### Justification face aux alternatives
- **LLM local (Ollama `qwen2.5-coder:1.5b`) vs API cloud (OpenAI/Anthropic)** : élimine l'exfiltration de code propriétaire, supprime les coûts par requête et garantit un fonctionnement hors ligne.
- **RAG hybride TF-IDF / `nomic-embed-text` vs base vectorielle lourde (Chroma/FAISS + gros encodeurs)** : pour 598 chunks, une matrice creuse Joblib ou un tableau NumPy L2-normalisé offre une latence quasi nulle sans serveur tiers ni consommation excessive de RAM.

---

## 6. Machine Learning

### Données
- **Sources** (`models/metrics.json`) : **442 474 échantillons** Java au niveau méthode/snippet :
  - CWE-bench-java (générateur contrôlé) : **322 713** (72,9 %)
  - NIST SARD / Juliet Test Suite v1.3 : **110 301** (24,9 %)
  - OWASP Benchmark Java : **9 460** (2,1 %)
- **Distribution des classes** : quasi-équilibrée sur 4 classes : `CWE-78` (**111 721**), `CWE-79` (**111 206**), `CLEAN` (**110 835**), `CWE-89` (**108 712**).
- **Split** : entraînement = **353 982** (80 %), test held-out = **44 246** (10 %) ; les 44 246 échantillons restants (10 %) ne sont pas détaillés dans `metrics.json` (split de validation). *(Note : l'ancienne version à 2 320 échantillons documentée dans le README utilisait un split stratifié 70/15/15).*
- **Prétraitement et Feature Engineering** :
  - *Modèle principal (`LargeVulnClassifier`)* : vectorisation **TF-IDF**, réduction de dimension par **TruncatedSVD**, puis standardisation (**StandardScaler**). Les hyperparamètres exacts de vectorisation et le nombre de composantes SVD ne sont pas présents dans les scripts du dépôt (**Non spécifié**).
  - *Modèle de repli (`VulnClassifier`)* : `FeatureUnion` combinant TF-IDF sur tokens Java (identifiants et noms qualifiés `.method`, n-grammes 1-2) et TF-IDF sur n-grammes de caractères `char_wb` (3-5) avec `min_df=2`, `max_df=0.95`, `sublinear_tf=True`.

### Modèles, hyperparamètres et entraînement
- **Modèle principal (`models/large_vuln_clf.joblib`)** : architecture `TF-IDF+SVD+MLP` (Multi-Layer Perceptron scikit-learn). Les hyperparamètres internes du MLP (taille des couches cachées, fonction d'activation, optimiseur, nombre d'époques) et le script d'entraînement exact sont absents du dépôt (**Non spécifié**).
- **Modèle de repli (`models/vuln_clf.joblib`)** : `LogisticRegression(class_weight='balanced', max_iter=1000, random_state=42, C=5.0)`.

### Métriques et comparaison chiffrée

#### Performances du modèle principal (`TF-IDF+SVD+MLP`) sur le jeu de test held-out (44 246 échantillons)
| Classe | Precision | Recall | F1-score | Support |
| :--- | :---: | :---: | :---: | :---: |
| **CWE-79** | 0.9999 | 0.9385 | 0.9682 | 11 120 |
| **CWE-89** | 0.9795 | 0.9869 | 0.9832 | 10 871 |
| **CWE-78** | 1.0000 | 0.9418 | 0.9700 | 11 172 |
| **CLEAN** | 0.8929 | 0.9936 | 0.9406 | 11 083 |
| **Global (Accuracy / Macro-F1)** | **0.9650** | — | **0.9655** | **44 246** |

- **Taux de faux positifs sur code sain (`clean_fp_rate`)** : **0,64 %** (`0.0064`).
- **AUC** : **Non spécifié** (non calculé dans les rapports d'évaluation).

#### Comparaison des approches (données mesurées dans `models/metrics.json` et `models/batch_eval_report.json`)
| Approche / Modèle | Corpus d'évaluation | Accuracy | Macro-F1 | Remarques |
| :--- | :--- | :---: | :---: | :--- |
| **ML `TF-IDF+SVD+MLP`** | Held-out (44 246 samples) | **0.9650** | **0.9655** | Modèle principal actif (`large_vuln_clf.joblib`) |
| **ML `TF-IDF+LogReg`** | Test 15 % (sur 2 320 samples) | 0.9540 | 0.9570 | Modèle léger historique (`vuln_clf.joblib`) |
| **SAST baseline (historique)** | Sous-ensemble 5 000 samples | 0.6206 | 0.6369 | Ancienne baseline avant refonte AST v4 |
| **SAST AST v4** | 2 400 fichiers CWE-bench-java | — | **1.0000** | 0 crash, 33,68 s (P=1.0, R=1.0 sur 8 scénarios) |
| **Pipeline (SAST AST + ML)** | 240 fichiers stratifiés + ZIP 4 fichiers | — | **1.0000** | 0 crash, 8,5 s ; ZIP cross-file 4/4 exact |
| **Pipeline + LLM (Ollama)** | Échantillon de 3 fichiers | — | **1.0000** | 0 crash, 40,69 s |

### Justification du choix de modèle
Le pipeline `TF-IDF + SVD + MLP` surpasse nettement la régression logistique historique (`+1.10 pt` d'accuracy, `+0.85 pt` de Macro-F1 tout en passant à l'échelle sur 442k échantillons au lieu de 2,3k) et maintient un taux de faux positifs très bas (`0,64 %` sur `CLEAN`) avec une latence CPU compatible avec l'analyse interactive par méthode. Il évite le coût mémoire et GPU d'un transformer de code (type CodeBERT) tout en restant complémentaires du SAST AST qui assure la localisation exacte.

---

## 7. Sécurité, performance et limites

### Choix de conception et garde-fous
- **Principe de prudence (« fail-closed » sur le verdict)** : une erreur de parsing, un langage inconnu ou du code Java mal étiqueté `.py` produit toujours `inconclusive`, jamais `clean`.
- **Filtrage hors-distribution** : le ML par méthode est ignoré si aucun sink de la famille CWE n'est présent dans la méthode ; sur Python, le ML Java est cantonné à un rôle *advisory*.
- **Remédiation sécurisée** : vérification systématique de la compilation `javac`, conservation du meilleur candidat compilable, détection de stagnation (arrêt après 2 passes sans progrès ou patch identique), et contrôle de périmètre du diff (`_scope_check`).

### Points faibles et limites connus
- **Couverture CWE restreinte** : uniquement 3 CWE (`CWE-89`, `CWE-79`, `CWE-78`), sans couverture d'autres failles courantes (CWE-22 Path Traversal, CWE-352 CSRF, désérialisation, etc.).
- **Déséquilibre réel vs laboratoire** : 72,9 % du jeu d'entraînement ML est CWE-bench-java, et les résultats à `F1 = 1.0` du benchmark batch portent sur des fichiers générés CWE-bench-java (30+ styles) plutôt que sur de grands projets open-source industriels.
- **Limites du support Python** : pas de modèle ML entraîné sur Python (ML Java utilisé en *advisory* hors distribution) et absence de correctif déterministe *rule-based* pour Python (remédiation dépendante d'Ollama).
- **Parseur AST maison** : conçu pour être tolérant sur des snippets isolés, il peut ne pas couvrir l'intégralité de la grammaire Java moderne (réflexion complexe, annotations avancées, lambdas imbriquées).
- **Latence LLM et dépendance JDK** : l'enrichissement et la remédiation par `qwen2.5-coder:1.5b` sur CPU/RAM prennent plusieurs secondes par fichier (~13,5 s/fichier sur le benchmark 3 fichiers), et la vérification de compilation nécessite un JDK installé dans le `PATH`.

---

## 8. Résultats et perspectives

### Résultats clés
- **Détection ML** : `Macro-F1 = 0.9655`, `Accuracy = 0.9650`, `Clean FP Rate = 0.64 %` sur 44 246 échantillons held-out.
- **Détection SAST AST & Pipeline** : `Macro-F1 = 1.0` sur 2 400 fichiers Java (8 scénarios multi-CWE et clean, 3 tailles) et `4/4` sur l'archive ZIP multi-fichiers avec propagation inter-fichiers.
- **Validation fonctionnelle** : suite JUnit 5 du mini-projet passant de `4 échecs` (application vulnérable) à `4 réussites` (application corrigée).
- **Ancrage RAG** : 598 chunks indexés sur 25 sources officielles avec citations vérifiées `[S#]`.

### Perspectives et améliorations possibles
1. **Extension des CWE et des langages** : ajouter CWE-22, CWE-352, CWE-502 et entraîner un classificateur ML dédié pour Python.
2. **Exposition DevSecOps** : encapsuler `SecureCodePipeline` et `RemediationEngine` dans une API FastAPI (`POST /analyze`) et une action CI/CD (GitHub Actions / pre-commit).
3. **Évaluation sur projets réels** : benchmarker le pipeline sur des dépôts Java open-source réels (au-delà des corpus Juliet/OWASP/CWE-bench-java) et logger les hyperparamètres d'entraînement du MLP dans un script reproductible versionné.
4. **Tests de régression générés** : exécuter automatiquement les tests JUnit générés par le LLM dans un bac à sable isolé en complément de `javac`.

---

## 9. Pistes pour le PPTX (plan de présentation suggéré)

1. **Slide 1 — Titre & Problématique** : SecureCode AI : pourquoi combiner SAST, ML et GenAI local ? Limites des regex seules et des LLM cloud.
2. **Slide 2 — Objectifs & Périmètre** : 3 CWE ciblées (CWE-89, CWE-79, CWE-78), Java + Python, contrainte 100 % local (16 Go RAM).
3. **Slide 3 — Architecture globale** : Schéma du pipeline hybride (AST SAST ∪ ML méthode ∪ LLM → Résolution de ligne → RAG → Remédiation).
4. **Slide 4 — Moteur SAST AST** : Parseur Java sans dépendance, taint tracking intra/inter-méthode et inter-fichiers, gestion des sanitizeurs.
5. **Slide 5 — Brique Machine Learning** : Corpus de 442 474 échantillons (Juliet, OWASP, CWE-bench-java), architecture `TF-IDF+SVD+MLP`, résultats (`Macro-F1 = 0.9655`, `FP = 0.64 %`).
6. **Slide 6 — GenAI & RAG anti-hallucination** : Ollama `qwen2.5-coder:1.5b`, store de 598 chunks / 25 sources (TF-IDF + `nomic-embed-text`), citations ancrées `[S#]`.
7. **Slide 7 — Boucle de remédiation vérifiée** : Correctifs LLM / rule-based, re-scan complet, compilation `javac`, contrôle de périmètre du diff.
8. **Slide 8 — Démonstration & Benchmarks** : Mini-projet Servlet + JUnit 5 (4 échecs → 4 succès), benchmark 2 400 fichiers (`F1 = 1.0`), interface Streamlit.
9. **Slide 9 — Limites & Perspectives** : 3 CWE, dépendance au CWE-bench-java, support Python partiel ; ouverture vers FastAPI, CI/CD et nouvelles CWE.
