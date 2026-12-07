@echo off
cd /d "%~dp0"
echo ====================================================================
echo  KHOI DONG UNIGUARD-ACL STREAMLIT DEMO WEB (PYTHON 3.12)
echo ====================================================================
"C:\Users\ADMIN\AppData\Local\Programs\Python\Python312\python.exe" -m streamlit run app_streamlit.py --server.port 8501
pause
