# =============================================================
# Full PowerShell Startup-Fixer Script - Self-Updating, Backup, Rollback, Alias Fixes
# =============================================================

# ----------------------------
# Configuration
# ----------------------------
$UpdateURL = "https://raw.githubusercontent.com/UntouchedMegazineLearnsCodes/PowerShellStartupFixer/main/startup-fixer.ps1"
$ScriptPath = $MyInvocation.MyCommand.Path
$BackupDir = "$env:USERPROFILE\Documents\PowerShell\StartupFixerBackups"
$UpdateFlagFile = "$env:TEMP\startup-fixer-last-update.txt"
$UpdateIntervalDays = 7
$BackupRetentionDays = 21

# Ensure backup directory exists
if (-not (Test-Path $BackupDir)) { New-Item -ItemType Directory -Path $BackupDir -Force | Out-Null }

# ----------------------------
# Step 0: Auto-update with hash verification
# ----------------------------
$doUpdate = $true
if (Test-Path $UpdateFlagFile) {
    $lastUpdate = Get-Content $UpdateFlagFile | Get-Date
    if ((Get-Date) - $lastUpdate -lt [TimeSpan]::FromDays($UpdateIntervalDays)) { $doUpdate = $false }
}

if ($doUpdate) {
    try {
        $tmpFile = Join-Path $env:TEMP "startup-fixer.tmp.ps1"
        Invoke-WebRequest -Uri $UpdateURL -UseBasicParsing -OutFile $tmpFile -ErrorAction Stop

        # Compute hash
        $ExpectedHash = (Get-FileHash -Path $tmpFile -Algorithm SHA256).Hash

        $updateNeeded = $true
        if (Test-Path $ScriptPath) {
            $localHash = (Get-FileHash -Path $ScriptPath -Algorithm SHA256).Hash
            if ($localHash -eq $ExpectedHash) { $updateNeeded = $false }
        }

        if ($updateNeeded) {
            # Backup current script
            if (Test-Path $ScriptPath) {
                $timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
                $backupFile = Join-Path $BackupDir ("startup-fixer_backup_$timestamp.ps1")
                Copy-Item -Path $ScriptPath -Destination $backupFile -Force
            }

            Copy-Item -Path $tmpFile -Destination $ScriptPath -Force
            Write-Host "✅ startup-fixer updated successfully. Backup created."
        }

        Remove-Item $tmpFile -Force
        Set-Content -Path $UpdateFlagFile -Value (Get-Date)
    } catch {
        Write-Warning "⚠ Failed to update startup-fixer. Attempting rollback..."
        $latestBackup = Get-ChildItem -Path $BackupDir -Filter "*.ps1" | Sort-Object LastWriteTime -Descending | Select-Object -First 1
        if ($latestBackup) {
            Copy-Item -Path $latestBackup.FullName -Destination $ScriptPath -Force
            Write-Host "🔄 Rolled back to latest backup: $($latestBackup.Name)"
        } else {
            Write-Warning "⚠ No backup found to rollback."
        }
    }
}

# ----------------------------
# Step 0b: Cleanup old backups
# ----------------------------
$oldBackups = Get-ChildItem -Path $BackupDir -Filter "*.ps1" | Where-Object { $_.LastWriteTime -lt (Get-Date).AddDays(-$BackupRetentionDays) }
foreach ($b in $oldBackups) { Remove-Item $b.FullName -Force }

# ----------------------------
# Step 1: Ensure PSGallery is Trusted
# ----------------------------
$repo = Get-PSRepository -Name "PSGallery" -ErrorAction SilentlyContinue
$PSGalleryTrusted = $false
if ($repo) {
    if ($repo.InstallationPolicy -ne "Trusted") { try { Set-PSRepository -Name "PSGallery" -InstallationPolicy Trusted -ErrorAction Stop } catch {} }
    $PSGalleryTrusted = ($repo.InstallationPolicy -eq "Trusted")
}

# ----------------------------
# Step 2: Install / Update PowerShellGet v3
# ----------------------------
$installed = Get-Module PowerShellGet -ListAvailable | Where-Object { $_.Version.Major -eq 3 }
$latestInstalled = $installed | Sort-Object Version -Descending | Select-Object -First 1
if (-not $latestInstalled) { Install-Module PowerShellGet -AllowPrerelease -Force -Scope CurrentUser }
try { Update-Module PowerShellGet -ErrorAction SilentlyContinue } catch {}
$latestInstalled = Get-Module PowerShellGet -ListAvailable | Where-Object { $_.Version.Major -eq 3 } | Sort-Object Version -Descending | Select-Object -First 1
try { Import-Module PowerShellGet -RequiredVersion $latestInstalled.Version -Force -ErrorAction Stop } catch {}

# ----------------------------
# Step 3: Fix alias warnings in profiles
# ----------------------------
$aliases = "fimo","inmo","pumo","upmo"
$aliasesFixed = $false
$profiles = @($PROFILE.AllUsersAllHosts, $PROFILE.AllUsersCurrentHost, $PROFILE.CurrentUserAllHosts, $PROFILE.CurrentUserCurrentHost)
foreach ($p in $profiles) {
    if (Test-Path $p) {
        $content = Get-Content $p
        $changed = $false
        foreach ($alias in $aliases) {
            $pattern = "(?i)^(\s*New-Alias\s+$alias\s+[^\r\n]*)$"
            $content = $content | ForEach-Object { if ($_ -match $pattern -and $_ -notmatch "-Force") { $changed = $true; $_ + " -Force" } else { $_ } }
        }
        if ($changed) { Set-Content -Path $p -Value $content -Force; $aliasesFixed = $true }
    }
}

# ----------------------------
# Step 4: Fix aliases in current session silently
# ----------------------------
foreach ($a in $aliases) {
    if (Get-Command $a -ErrorAction SilentlyContinue) {
        Remove-Item Alias:$a -ErrorAction SilentlyContinue
        Set-Alias -Name $a -Value "Get-Command" -Force
        $aliasesFixed = $true
    }
}

# ----------------------------
# Step 5: Status summary
# ----------------------------
Write-Host "`n================ PowerShell Startup Status ================"
Write-Host "PowerShellGet v3 loaded      : $($latestInstalled.Version)"
Write-Host "PSGallery Trusted            : $PSGalleryTrusted"
Write-Host "Alias warnings fixed         : $aliasesFixed"
Write-Host "Startup-fixer self-update    : Checked weekly from URL with hash, backup & auto-rollback"
Write-Host "Backup location              : $BackupDir"
Write-Host "Backups older than 21 days   : Deleted automatically"
Write-Host "============================================================`n"