@echo off
set count=0
if exist shop.exe (
  set count=5
  echo Found %count% files
)
goto finish
