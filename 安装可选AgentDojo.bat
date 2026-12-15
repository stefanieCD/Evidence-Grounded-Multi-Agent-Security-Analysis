@echo off
setlocal EnableExtensions DisableDelayedExpansion
chcp 65001 >nul
pushd "%~dp0"
if errorlevel 1 goto failed
py -3.12 -c "import sys; assert sys.version_info[:2] == (3,12)" >nul 2>&1
if errorlevel 1 goto missing_python
git --version >nul 2>&1
if errorlevel 1 goto missing_git
echo Installing pinned AgentDojo into the local .tools folder.
echo This requires Internet access. No model calls will be made.
py -3.12 -X utf8 scripts\setup_agentdojo.py
if errorlevel 1 goto failed
echo AgentDojo installation completed. Refresh dependencies in the workbench.
popd
pause
exit /b 0
:missing_python
echo Install full Python 3.12 with the Python launcher first.
echo https://www.python.org/downloads/windows/
goto failed
:missing_git
echo Install Git for Windows first: https://git-scm.com/downloads/win
:failed
echo Setup did not complete. The core workbench can still start.
popd
pause
exit /b 1
