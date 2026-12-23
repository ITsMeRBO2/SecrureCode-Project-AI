#!/usr/bin/env bash
# Lance l'application SecureCode AI (interface Streamlit).
set -e
cd "$(dirname "$0")"
echo "=== SecureCode AI - démarrage ==="
echo "Vérification des dépendances..."
python3 -c "import streamlit, sklearn, pandas, matplotlib, reportlab" 2>/dev/null || {
    echo "Installation des dépendances..."
    pip install -r requirements.txt
}
echo "Lancement de Streamlit sur http://localhost:8501"
echo "(Ctrl+C pour arrêter)"
streamlit run app.py --server.port 8501 --server.headless true
