@echo off
rem ===================================================================
rem  Ysy.security - atalho de compatibilidade.
rem  Um .cmd SEMPRE abre um console por um instante (o Windows cria antes
rem  de rodar o arquivo). Por isso a entrega é imediata para o .vbs, que
rem  roda em wscript e não tem console nenhum.
rem  Para zero piscada: use "Iniciar Ysy.security.vbs" ou o atalho criado
rem  por "Criar Atalho.vbs".
rem ===================================================================
setlocal

if exist "%~dp0Iniciar Ysy.security.vbs" (
  start "" wscript.exe //nologo "%~dp0Iniciar Ysy.security.vbs"
  exit /b 0
)

start "" powershell.exe -STA -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "%~dp0Ysy.Security.ps1"
exit /b 0
