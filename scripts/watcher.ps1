param (
    [string]$WatchPath = "E:\xampp\htdocs\cerberus\cerberus",
    [string]$ApiUrl = "http://localhost/cerberus/cerberus/api/realtime_scan.php",
    [string]$Token = "cerberus_watcher_secret"
)

$watcher = New-Object System.IO.FileSystemWatcher
$watcher.Path = (Resolve-Path $WatchPath).Path
$watcher.Filter = "*.*"
$watcher.IncludeSubdirectories = $true
$watcher.EnableRaisingEvents = $true

Write-Host "Starting Cerberus Real-Time Watcher..."
Write-Host "Monitoring $($watcher.Path)"
Write-Host "Sending events to $ApiUrl"

# Note: In a real system, you'd handle authentication.
# Here we are assuming localhost access might be bypassed or using a token.

$action = {
    $path = $Event.SourceEventArgs.FullPath
    $changeType = $Event.SourceEventArgs.ChangeType
    Write-Host "$changeType : $path"

    # Avoid scanning temporary files or git files
    if ($path -match "\.git" -or $path -match "tmpOut") { return }

    try {
        $body = @{
            file = $path
            token = $Token
        }
        $response = Invoke-RestMethod -Method Post -Uri $ApiUrl -Body $body
        Write-Host "Scan triggered for $path. Status: $($response.status)"
    } catch {
        Write-Host "Failed to trigger scan: $_"
    }
}

Register-ObjectEvent $watcher "Changed" -Action $action
Register-ObjectEvent $watcher "Created" -Action $action

# Keep the script running
while ($true) { Start-Sleep -Seconds 1 }
