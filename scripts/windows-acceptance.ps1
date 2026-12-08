# Windows acceptance test: silent per-user install, launch, database creation, uninstall.
# Run on a real Windows 10/11 machine or CI runner. Writes test-results/windows/acceptance.json.
$ErrorActionPreference = 'Stop'
$out = Join-Path $PWD 'test-results/windows'; New-Item -ItemType Directory -Force $out | Out-Null
$results = [ordered]@{}
function Record($name, [scriptblock]$body) {
  try { & $body; $results[$name] = 'PASS' } catch { $results[$name] = "FAIL: $($_.Exception.Message)" }
}
$setup = Get-ChildItem -Recurse -Filter 'LogMind_*_x64-setup.exe' target | Select-Object -First 1
if (-not $setup) { throw 'installer not found' }
$installDir = Join-Path $env:LOCALAPPDATA 'LogMind'

Record 'silent install' { $p = Start-Process $setup.FullName -ArgumentList '/S' -Wait -PassThru; if ($p.ExitCode -ne 0) { throw "exit $($p.ExitCode)" } }
Record 'executable installed' { if (-not (Test-Path (Join-Path $installDir 'logmind-app.exe'))) { throw 'missing exe' } }
Record 'start menu shortcut' { $lnk = Get-ChildItem "$env:APPDATA\Microsoft\Windows\Start Menu\Programs" -Recurse -Filter 'LogMind*.lnk'; if (-not $lnk) { throw 'no shortcut' } }
Record 'webview2 runtime present' {
  $k = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}'
  if (-not (Test-Path $k) -and -not (Test-Path 'HKCU:\Software\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}')) { throw 'WebView2 not registered' }
}
Record 'launch and create database' {
  $app = Start-Process (Join-Path $installDir 'logmind-app.exe') -PassThru
  $db = Join-Path $env:APPDATA 'com.logmind.app\logmind.db'
  $deadline = (Get-Date).AddSeconds(40)
  while (-not (Test-Path $db) -and (Get-Date) -lt $deadline) { Start-Sleep 1 }
  Start-Sleep 3
  if ($app.HasExited) { throw "process exited with $($app.ExitCode)" }
  if (-not (Test-Path $db)) { throw 'database not created' }
  $results['memory_working_set_mb'] = [math]::Round((Get-Process -Id $app.Id).WorkingSet64 / 1MB, 1)
  Stop-Process -Id $app.Id
}
Record 'silent uninstall' {
  $un = Join-Path $installDir 'uninstall.exe'
  $p = Start-Process $un -ArgumentList '/S' -Wait -PassThru
  Start-Sleep 3
  if (Test-Path (Join-Path $installDir 'logmind-app.exe')) { throw 'files remain after uninstall' }
}
$results['os'] = (Get-CimInstance Win32_OperatingSystem).Caption
$results | ConvertTo-Json | Set-Content (Join-Path $out 'acceptance.json')
$results | Format-Table -AutoSize | Out-String | Write-Host
if ($results.Values -match '^FAIL') { exit 1 }
