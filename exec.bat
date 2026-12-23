@echo off
if exist ".venv\Scripts\python.exe" (
    .venv\Scripts\python.exe -m app.gui
) else (
    python -m app.gui
)
pause