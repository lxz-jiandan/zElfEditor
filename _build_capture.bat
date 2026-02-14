@echo off
call "%~dp0build_run.bat" %* > "%~dp0_build_log.txt" 2>&1
echo EXIT_CODE=%ERRORLEVEL% >> "%~dp0_build_log.txt"
