# Standalone Project Doomsday + Cloudflare Tunnel Launcher
# Runs server.py independently of Antigravity so restarts never stop your server.

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $Root

$listening = netstat -ano | Select-String ":8050\s+.*LISTENING"
if (-not $listening) {
    $pythonw = Get-Command pythonw -ErrorAction SilentlyContinue
    if ($pythonw) {
        Start-Process -FilePath $pythonw.Source -ArgumentList "`"$Root\server.py`"" -WorkingDirectory $Root -WindowStyle Hidden
    } else {
        Start-Process -FilePath "python" -ArgumentList "`"$Root\server.py`"" -WorkingDirectory $Root -WindowStyle Minimized
    }
    Start-Sleep -Seconds 2
    Write-Host "[OK] Started Project Doomsday server in standalone background mode at http://127.0.0.1:8050" -ForegroundColor Green
} else {
    Write-Host "[OK] Project Doomsday server already listening on port 8050." -ForegroundColor Cyan
}

$cf = Get-Command cloudflared -ErrorAction SilentlyContinue
if (-not $cf) {
    $cfPath = "C:\Program Files (x86)\cloudflared\cloudflared.exe"
    if (Test-Path $cfPath) { $cf = $cfPath }
} else {
    $cf = $cf.Source
}

if (-not $cf) {
    Write-Host "[ERROR] cloudflared not found. Install via: winget install --id Cloudflare.cloudflared -e" -ForegroundColor Red
    exit 1
}

Write-Host ""
Write-Host "Starting Cloudflare Tunnel -> http://127.0.0.1:8050" -ForegroundColor Yellow
Write-Host "Keep this window open while sharing remotely. Copy the https://....trycloudflare.com URL below:" -ForegroundColor Yellow
Write-Host ""
& $cf tunnel --url http://127.0.0.1:8050
