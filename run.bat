@echo off
REM Lance l'application SecureCode AI (interface Streamlit) sur Windows.
cd /d "%~dp0"
echo === SecureCode AI - demarrage ===
python -c "import streamlit, sklearn, pandas, matplotlib, reportlab" 2>nul
if errorlevel 1 (
    echo Installation des dependances...
    pip install -r requirements.txt
)
echo Lancement de Streamlit sur http://localhost:8501
echo (Ctrl+C pour arreter)
streamlit run app.py --server.port 8501 --server.headless true
