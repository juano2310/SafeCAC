@echo off
rem The SafeCAC bridge for the hosted demo: the card in your reader, linked
rem to the sign-in screen. SAFECAC_URL picks another service.
set "URL=https://try.safecac.com"
if not "%SAFECAC_URL%"=="" set "URL=%SAFECAC_URL%"
title SafeCAC Bridge
"%~dp0pqbridge.exe" --hosted %URL% --reader auto --save-pki "%LOCALAPPDATA%\SafeCAC\hosted-pki" %*
pause
