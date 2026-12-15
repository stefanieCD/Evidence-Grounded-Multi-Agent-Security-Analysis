@echo off
setlocal EnableExtensions DisableDelayedExpansion
chcp 65001 >nul
pushd "%~dp0"
if errorlevel 1 goto directory_error
if exist "runtime\python\python.exe" goto bundled
py -3 -c "import sys; sys.exit(0 if sys.version_info >= (3,9) else 1)" >nul 2>&1
if not errorlevel 1 goto python_launcher
python -c "import sys; sys.exit(0 if sys.version_info >= (3,9) else 1)" >nul 2>&1
if not errorlevel 1 goto system_python
echo Install Python 3.9 or later, then reopen this BAT file.
echo See WINDOWS_README.md for startup instructions.
set "AGENTGUARD_EXIT_CODE=1"
goto finish

:bundled
"runtime\python\python.exe" -X utf8 "scripts\launch.py" %*
set "AGENTGUARD_EXIT_CODE=%ERRORLEVEL%"
goto finish

:python_launcher
py -3 -X utf8 "scripts\launch.py" %*
set "AGENTGUARD_EXIT_CODE=%ERRORLEVEL%"
goto finish

:system_python
python -X utf8 "scripts\launch.py" %*
set "AGENTGUARD_EXIT_CODE=%ERRORLEVEL%"
goto finish

:directory_error
echo Cannot access the extracted project directory.
echo Extract the complete ZIP to a writable local folder first.
pause
endlocal
exit /b 1

:finish
if "%AGENTGUARD_EXIT_CODE%"=="0" goto successful_exit
echo.
echo Startup failed. See the message above. No files were deleted.
pause
:successful_exit
popd
endlocal & exit /b %AGENTGUARD_EXIT_CODE%
