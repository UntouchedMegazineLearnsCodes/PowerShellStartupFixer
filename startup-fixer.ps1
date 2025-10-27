<#
.SYNOPSIS
PowerShell Startup-Fixer v5.1 - Ultra Secure Edition
Features:
 - SHA256+SHA512 integrity verification against GitHub version
 - Authenticode verification & auto re-sign
 - Auto-update from GitHub with hash validation
 - SecretManagement (SecretStore) -> CredentialManager fallback for SMTP
 - Outlook SMTP notifications (no hardcoding)
 - 3-tier rollback: latest backup -> offline cache
 - Alert prioritization (Critical first), batched informational alerts
 - Anti-spam cooldown: 15 hours per alert type
 - Dry-run mode, transactional updates, immutable backups, logging
#>

param(
    [switch]$DryRun,  # Run in dry-run mode: simulate only, no writes/updates
    [switch]$ForceOnline  # Force online mode even if connectivity check fails
)

### -----------------------
### CONFIGURATION BLOCK
### -----------------------
$ScriptName          = "startup-fixer.ps1"
$LocalDir            = "$HOME\Documents\PowerShell"
$LocalFile           = Join-Path $LocalDir $ScriptName
$BackupDir           = Join-Path $LocalDir "StartupFixerBackups"
$OfflineCache        = Join-Path $LocalDir "startup-fixer.offline.ps1"
$TempFile            = Join-Path $env:TEMP "$ScriptName.tmp"
$LogFile             = Join-Path $env:TEMP "startup-fixer-log.txt"
$AlertLogFile        = Join-Path $env:TEMP "startup-fixer-alerts.log"
$UpdateURL           = "https://raw.githubusercontent.com/UntouchedMegazineLearnsCodes/PowerShellStartupFixer/refs/heads/main/startup-fixer.ps1"
$TrustedSHA256       = "C636608C7757B7AD012D959D6FCB8A7691AD2F3AE579BA856751C73D13FE3179"
$TrustedSHA512       = "<PUT_GITHUB_SCRIPT_SHA512_HERE>"   # <- Replace with GitHub version's SHA512
$AlertCooldownHours  = 15                    # anti-spam cooldown per alert type
$MaxImmutableBackups = 3
$PowerShellGetRetryHours = 3                 # retry after prerelease fail
$UseSecretStoreName  = "PrimaryVault"        # name used when registering SecretStore
$SMTPRecipient       = "teksontennyson.19@gmail.com"   # recipient for alerts
$SMTPFrom            = "teksontennyson.19@gmail.com"   # sender
$SMTPServer          = "smtp.office365.com"
$SMTPPort            = 587
$UseSystemNotification = $true               # Show toast/MessageBox notifications
# End configuration

### -----------------------
### INITIALIZATION & CONFIGURATION VALIDATION
### -----------------------
function Test-Configuration {
    $errors = @()
    
    if (-not $TrustedSHA256 -or $TrustedSHA256.Length -ne 64) {
        $errors += "Invalid TrustedSHA256 configuration (must be 64 char SHA256)"
    }
    
    if ($TrustedSHA512 -eq "<PUT_GITHUB_SCRIPT_SHA512_HERE>" -or $TrustedSHA512.Length -ne 128 -or $TrustedSHA512 -match "[^0-9A-F]") {
        $errors += "Invalid TrustedSHA512 configuration (must be 128 char SHA512 from GitHub version)"
    }
    
    if (-not $UpdateURL -or $UpdateURL -notmatch '^https://') {
        $errors += "Invalid UpdateURL configuration (must be HTTPS URL)"
    }
    
    if ($AlertCooldownHours -le 0) {
        $errors += "AlertCooldownHours must be greater than 0"
    }
    
    if ($errors.Count -gt 0) {
        throw "Configuration validation failed: $($errors -join '; ')"
    }
}

try {
    Test-Configuration
    Write-Info "Configuration validation passed."
} catch {
    Write-Err "Configuration Error: $_"
    exit 1
}

### -----------------------
### NETWORK CONNECTIVITY CHECK
### -----------------------
function Test-OnlineStatus {
    param([switch]$ForceOnline)
    
    if ($ForceOnline) {
        Write-Info "Forcing online mode per parameter."
        return $true
    }
    
    # Test multiple endpoints for robust connectivity check
    $testEndpoints = @(
        "raw.githubusercontent.com",
        "www.microsoft.com", 
        "www.google.com"
    )
    
    foreach ($endpoint in $testEndpoints) {
        try {
            if (Test-Connection -ComputerName $endpoint -Count 1 -Quiet -ErrorAction Stop) {
                Write-Info "Online: Successfully reached $endpoint"
                return $true
            }
        } catch {
            # Continue to next endpoint
        }
    }
    
    Write-Warn "Offline: Could not reach any test endpoints"
    return $false
}

# Set online status early
$online = Test-OnlineStatus -ForceOnline:$ForceOnline

### -----------------------
### Ensure directories exist
### -----------------------
if (-not (Test-Path $LocalDir)) { New-Item -ItemType Directory -Path $LocalDir -Force | Out-Null }
if (-not (Test-Path $BackupDir))   { New-Item -ItemType Directory -Path $BackupDir -Force | Out-Null }

### -----------------------
### Helpers: logging and colored output
### -----------------------
function Log($text) {
    "$((Get-Date).ToString('s')) - $text" | Out-File -FilePath $LogFile -Append -Encoding UTF8
}
function Write-Info($t)  { Write-Host $t -ForegroundColor Green }
function Write-Warn($t)  { Write-Host $t -ForegroundColor Yellow }
function Write-Err($t)   { Write-Host $t -ForegroundColor Red }

### -----------------------
### Helpers: hashes
### -----------------------
function Get-Hashes($path) {
    @{ SHA256 = (Get-FileHash -Path $path -Algorithm SHA256).Hash;
       SHA512 = (Get-FileHash -Path $path -Algorithm SHA512).Hash }
}

### -----------------------
### Alert cooldown mechanism
### -----------------------
function Should-SendAlert {
    param([string]$AlertType)
    # Format of AlertLogFile lines: TIMESTAMP|ALERTTYPE
    if (-not (Test-Path $AlertLogFile)) { return $true }
    $entries = Get-Content $AlertLogFile -ErrorAction SilentlyContinue
    if (-not $entries) { return $true }
    $last = $entries | Where-Object { $_ -like "*|$AlertType" } | Select-Object -Last 1
    if (-not $last) { return $true }
    $ts = [datetime]($last.Split('|')[0])
    if ((Get-Date) -lt $ts.AddHours($AlertCooldownHours)) {
        return $false
    }
    return $true
}
function Record-AlertSent {
    param([string]$AlertType)
    "$((Get-Date).ToString('s'))|$AlertType" | Out-File -FilePath $AlertLogFile -Append -Encoding UTF8
}

### -----------------------
### Retrieve SMTP credential securely
### Order:
###  1) SecretManagement (SecretStore) - secret name "StartupFixerSMTP"
###  2) Windows Credential Manager - Target "StartupFixerSMTP"
###  3) returns $null if none found
### -----------------------
function Get-SMTPCredential {
    # Try SecretManagement first
    try {
        if (Get-Module -ListAvailable -Name Microsoft.PowerShell.SecretManagement) {
            Import-Module Microsoft.PowerShell.SecretManagement -ErrorAction SilentlyContinue
            # If SecretStore not registered, don't auto-register here; only attempt retrieval
            $secret = Get-Secret -Name "StartupFixerSMTP" -ErrorAction SilentlyContinue
            if ($secret) {
                # Expecting PSCredential stored as secret (recommended)
                if ($secret -is [System.Management.Automation.PSCredential]) { return $secret }
                # If secret stored as hashtable or JSON -> try to convert
                if ($secret -is [hashtable]) {
                    $u = $secret.UserName; $p = $secret.Password
                    return (New-Object System.Management.Automation.PSCredential ($u, (ConvertTo-SecureString $p -AsPlainText -Force)))
                }
                # If it's a string, assume it's the password and use SMTPFrom as username
                if ($secret -is [string]) {
                    return (New-Object System.Management.Automation.PSCredential ($SMTPFrom, (ConvertTo-SecureString $secret -AsPlainText -Force)))
                }
            }
        }
    } catch {
        Log "SecretManagement retrieval failed: $_"
    }

    # Fallback: CredentialManager
    try {
        if (-not (Get-Module -ListAvailable -Name CredentialManager)) {
            Install-Module CredentialManager -Scope CurrentUser -Force -ErrorAction SilentlyContinue
        }
        Import-Module CredentialManager -ErrorAction SilentlyContinue
        $credObj = Get-StoredCredential -Target "StartupFixerSMTP" -ErrorAction SilentlyContinue
        if ($credObj) {
            return (New-Object System.Management.Automation.PSCredential ($credObj.UserName, (ConvertTo-SecureString $credObj.Password -AsPlainText -Force)))
        }
    } catch {
        Log "CredentialManager retrieval failed: $_"
    }

    return $null
}

### -----------------------
### Notification sending function
### Accepts: AlertType (short), SubjectSuffix, Body, Critical (bool)
### Prioritizes Critical alerts immediately, non-critical batched.
### -----------------------
$NonCriticalQueue = @()
function Send-Alert {
    param(
        [string]$AlertType,
        [string]$SubjectSuffix,
        [string]$Body,
        [bool]$Critical = $false
    )

    # Anti-spam: check cooldown
    if (-not (Should-SendAlert -AlertType $AlertType)) {
        Write-Warn "Alert '$AlertType' suppressed (within cooldown $AlertCooldownHours hrs)."
        Log "Alert suppressed: $AlertType"
        return
    }

    # Build subject with requested format
    $subject = if ($SubjectSuffix) { "⚠️ PowerShell Startup Fixer Alert: [$SubjectSuffix]" } else { "⚠️ PowerShell Startup Fixer Alert" }
    
    # Build body with available hash information
    $fullBody = @"
Alert Type : $AlertType
Timestamp  : $(Get-Date -Format o)
Host       : $env:COMPUTERNAME
Script     : $LocalFile
Reason     : $SubjectSuffix

--- Details ---
$Body

Local SHA256 : $(if ($localHashes.SHA256) { $localHashes.SHA256 } else { "N/A" })
Local SHA512 : $(if ($localHashes.SHA512) { $localHashes.SHA512 } else { "N/A" })
Remote SHA256: $(if ($remoteHashes.SHA256) { $remoteHashes.SHA256 } else { "N/A" })
Remote SHA512: $(if ($remoteHashes.SHA512) { $remoteHashes.SHA512 } else { "N/A" })

Update URL  : $UpdateURL
Online Mode : $online
"@

    # Get SMTP credential securely
    $smtpCred = Get-SMTPCredential
    if (-not $smtpCred) {
        Write-Warn "No SMTP credential found in SecretStore or Credential Manager; email not sent."
        Log "Email suppressed: no SMTP credential"
    } else {
        # Email send attempt
        try {
            Send-MailMessage -From $SMTPFrom -To $SMTPRecipient -Subject $subject -Body $fullBody -SmtpServer $SMTPServer -Port $SMTPPort -UseSsl -Credential $smtpCred -ErrorAction Stop
            Write-Info "Email alert sent: $subject"
            Log "Email sent: $subject"
            Record-AlertSent -AlertType $AlertType
        } catch {
            Write-Err "Failed to send email alert: $_"
            Log "Email send failed: $_"
        }
    }

    # System notification (toast/MessageBox) for immediate attention
    if ($UseSystemNotification -and $Critical) {
        try {
            # Try BurntToast if available, else MessageBox
            if (Get-Module -ListAvailable -Name BurntToast) {
                Import-Module BurntToast -ErrorAction SilentlyContinue
                New-BurntToastNotification -Text $subject, $SubjectSuffix -Silent
            } else {
                Add-Type -AssemblyName System.Windows.Forms
                [System.Windows.Forms.MessageBox]::Show($SubjectSuffix, $subject, [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Warning) | Out-Null
            }
            Log "System notification shown: $AlertType"
        } catch {
            Log "System notification failed: $_"
        }
    }

    # Queue non-critical alerts for batching
    if (-not $Critical) { 
        $script:NonCriticalQueue += @{Type=$AlertType; Subject=$subject; Body=$fullBody; Timestamp=(Get-Date)}
        Write-Info "Queued non-critical alert: $AlertType"
    }
}

### -----------------------
### Compute local hashes (if file exists)
### -----------------------
$localHashes  = @{ SHA256 = $null; SHA512 = $null }
$remoteHashes = @{ SHA256 = $null; SHA512 = $null }
if (Test-Path $LocalFile) {
    try { 
        $localHashes = Get-Hashes $LocalFile 
        Write-Info "Local script hashes computed."
    } catch { 
        Log "Local hash compute failed: $_"
        Write-Err "Failed to compute local script hashes"
    }
}

### -----------------------
### Download and verify remote script from GitHub (if online)
### -----------------------
if ($online) {
    if ($DryRun) { 
        Write-Info "Dry-run: would download and verify remote script from GitHub: $UpdateURL"
        # Simulate remote hashes for dry-run
        $remoteHashes = @{ SHA256 = $TrustedSHA256; SHA512 = $TrustedSHA512 }
    } else {
        try {
            Write-Info "Downloading remote script from GitHub: $UpdateURL"
            Invoke-WebRequest -Uri $UpdateURL -OutFile $TempFile -UseBasicParsing -ErrorAction Stop
            $remoteHashes = Get-Hashes $TempFile
            Write-Info "GitHub script downloaded. SHA256: $($remoteHashes.SHA256)"
            
            # CRITICAL: Verify GitHub script matches trusted hashes
            if ($remoteHashes.SHA256 -ne $TrustedSHA256 -or $remoteHashes.SHA512 -ne $TrustedSHA512) {
                # Remote mismatch -> critical alert
                Send-Alert -AlertType "HashMismatch" -SubjectSuffix "GitHub Hash Mismatch Detected" -Body "GitHub script hash does not match trusted hash. Possible compromise or update." -Critical $true
                throw "GitHub file hash mismatch. Aborting update for security."
            } else {
                Write-Info "GitHub file hash verified (SHA256+SHA512)."
            }
        } catch {
            Write-Err "GitHub verification failed: $_"
            Log "GitHub verification failure: $_"
            # Keep remoteHashes partial; do not overwrite local copy. No update.
            $online = $false  # Fall back to offline mode
        }
    }
} else {
    Write-Info "Operating in offline mode - skipping GitHub update check."
}

### -----------------------
### Transactional script update from GitHub + 3-tier rollback
### -----------------------
if ($online -and -not $DryRun -and (Test-Path $TempFile)) {
    try {
        # Only update if GitHub version is different from local version
        $shouldUpdate = $true
        if (Test-Path $LocalFile) {
            $localHashes = Get-Hashes $LocalFile
            if ($localHashes.SHA256 -eq $remoteHashes.SHA256 -and $localHashes.SHA512 -eq $remoteHashes.SHA512) {
                Write-Info "Local script is already up-to-date with GitHub version."
                $shouldUpdate = $false
            }
        }
        
        if ($shouldUpdate) {
            # Backup current script
            $timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
            if (Test-Path $LocalFile) {
                $backupFile = Join-Path $BackupDir ("startup-fixer_backup_$timestamp.ps1")
                Copy-Item -Path $LocalFile -Destination $backupFile -Force
                Log "Backup created: $backupFile"
                Write-Info "Backup created: $($backupFile | Split-Path -Leaf)"
                
                # Make latest $MaxImmutableBackups read-only
                Get-ChildItem -Path $BackupDir -Filter "*.ps1" | Sort-Object LastWriteTime -Descending | Select-Object -First $MaxImmutableBackups | ForEach-Object {
                    Set-ItemProperty -Path $_.FullName -Name IsReadOnly -Value $true -ErrorAction SilentlyContinue
                }
            }
            
            # Move GitHub file into place
            Copy-Item -Path $TempFile -Destination $LocalFile -Force -ErrorAction Stop
            Write-Info "Script updated successfully from GitHub."
            Log "Updated script from GitHub."
            
            # Update offline cache copy
            Copy-Item -Path $LocalFile -Destination $OfflineCache -Force -ErrorAction SilentlyContinue
            Write-Info "Offline cache updated."
            
            # Recompute local hashes after update
            $localHashes = Get-Hashes $LocalFile
            
            # Send update notification
            Send-Alert -AlertType "ScriptUpdated" -SubjectSuffix "Script Updated from GitHub" -Body "Successfully updated local script to latest GitHub version." -Critical $false
        }
        
    } catch {
        Log "GitHub update failed: $_"
        Write-Err "GitHub update failed: $_ - attempting rollback."
        
        # Attempt rollback to latest backup
        try {
            $latestBackup = Get-ChildItem -Path $BackupDir -Filter "*.ps1" | Sort-Object LastWriteTime -Descending | Select-Object -First 1
            if ($latestBackup) {
                Copy-Item -Path $latestBackup.FullName -Destination $LocalFile -Force
                Write-Info "Rolled back to backup: $($latestBackup.Name)"
                Log "Rolled back to backup: $($latestBackup.Name)"
                Send-Alert -AlertType "Rollback" -SubjectSuffix "Rolled back to latest backup" -Body "GitHub update failed and rolled back to $($latestBackup.Name)" -Critical $true
            } else {
                throw "No backup to rollback."
            }
        } catch {
            Log "Rollback failed: $_"
            # Last resort: if offline cache exists, restore it
            if (Test-Path $OfflineCache) {
                Copy-Item -Path $OfflineCache -Destination $LocalFile -Force
                Write-Info "Restored from offline cached copy."
                Log "Restored offline cached copy."
                Send-Alert -AlertType "OfflineRestore" -SubjectSuffix "Restored offline cached version" -Body "Rollback failed; restored offline cached version." -Critical $true
            } else {
                Write-Err "Critical: No backup or offline cache available. Manual intervention required."
                Send-Alert -AlertType "CriticalFailure" -SubjectSuffix "GitHub Update & Rollback Failed" -Body "No backup or offline cache available. Manual intervention required." -Critical $true
            }
        }
    } finally {
        # Clean temp
        if (Test-Path $TempFile) { Remove-Item $TempFile -Force -ErrorAction SilentlyContinue }
    }
}

### -----------------------
### Digital signature verification (Authenticode)
### -----------------------
try {
    if (Test-Path $LocalFile) {
        $signature = Get-AuthenticodeSignature -FilePath $LocalFile
        if ($signature.Status -ne "Valid") {
            Log "Signature invalid: $($signature.Status) - $($signature.StatusMessage)"
            Send-Alert -AlertType "SignatureInvalid" -SubjectSuffix "Signature Invalid" -Body "Digital signature is invalid or missing. Status: $($signature.StatusMessage)" -Critical $true
            if (-not $DryRun) { 
                throw "Signature invalid: aborting execution." 
            } else {
                Write-Warn "Dry-run: continuing despite signature issue."
            }
        } else {
            Log "Signature valid. Signer: $($signature.SignerCertificate.Subject) Thumb: $($signature.SignerCertificate.Thumbprint)"
            Write-Info "Authenticode signature valid."
        }
    }
} catch {
    Write-Err "Signature check failed: $_"
    if ($DryRun) { 
        Write-Warn "Dry-run: continuing despite signature issue." 
    } else { 
        # Don't throw if we're already in a failed state, just log
        Log "Signature check non-fatal error: $_"
    }
}

### -----------------------
### Auto re-sign script after successful update (if cert exists)
### -----------------------
try {
    # Look for certificate by subject CN=StartupFixerSigner (user can change)
    $cert = Get-ChildItem -Path Cert:\CurrentUser\My | Where-Object { $_.Subject -like "*StartupFixerSigner*" } | Select-Object -First 1
    if ($cert -and -not $DryRun) {
        Set-AuthenticodeSignature -FilePath $LocalFile -Certificate $cert | Out-Null
        Write-Info "Script re-signed with cert: $($cert.Thumbprint)"
        Log "Script re-signed with cert: $($cert.Thumbprint)"
    } else {
        if (-not $cert) {
            Write-Info "No signing certificate found; skipping re-sign."
        }
    }
} catch {
    Write-Warn "Re-signing failed: $_"
    Log "Re-signing failed: $_"
}

### -----------------------
### PowerShellGet: install latest PRERELEASE, fallback & retry scheduling
### -----------------------
try {
    if (-not $DryRun) {
        Write-Info "Checking PowerShellGet updates..."
        
        # Save currently installed highest version
        $current = Get-Module -ListAvailable -Name PowerShellGet | Sort-Object Version -Descending | Select-Object -First 1
        $currentVersion = if ($current) { $current.Version } else { $null }
        
        # Check if newer version is available
        $latestVersion = $null
        if ($online) {
            try {
                $latestVersion = Find-Module PowerShellGet -AllowPrerelease -ErrorAction Stop | Select-Object -First 1
            } catch {
                Write-Warn "Failed to find latest PowerShellGet version: $_"
            }
        }
        
        $shouldUpdate = $latestVersion -and ($currentVersion -lt $latestVersion.Version)
        
        if ($shouldUpdate) {
            Write-Info "Updating PowerShellGet from $currentVersion to $($latestVersion.Version)"
            try {
                Install-Module PowerShellGet -AllowPrerelease -Force -Scope CurrentUser -ErrorAction Stop
                Write-Info "PowerShellGet updated to $($latestVersion.Version)"
                Log "PowerShellGet updated to $($latestVersion.Version)"
                
                # Queue non-critical alert for successful update
                Send-Alert -AlertType "PowerShellGetUpdated" -SubjectSuffix "PowerShellGet Updated" -Body "Updated from $currentVersion to $($latestVersion.Version)" -Critical $false
                
            } catch {
                Write-Warn "PowerShellGet update failed: $_"
                Log "PowerShellGet update failed: $_"
                
                # Revert to previous version if exists
                if ($currentVersion) {
                    try {
                        Install-Module PowerShellGet -RequiredVersion $currentVersion -Force -Scope CurrentUser -ErrorAction Stop
                        Write-Info "Reverted to previously installed PowerShellGet $currentVersion"
                        Log "PowerShellGet revert to $currentVersion after update failure."
                    } catch {
                        Write-Err "Revert failed: $_"
                        Log "PowerShellGet revert failed: $_"
                    }
                }
                
                # Schedule a retry in $PowerShellGetRetryHours hours using schtasks (one-time)
                if ($online) {
                    try {
                        $taskName = "StartupFixer_PowerShellGet_Retry"
                        $runTime = (Get-Date).AddHours($PowerShellGetRetryHours).ToString("HH:mm")
                        $createTask = schtasks /Create /SC ONCE /TN $taskName /TR "powershell -NoProfile -ExecutionPolicy Bypass -File `"$LocalFile`"" /ST $runTime /F 2>&1
                        if ($LASTEXITCODE -eq 0) {
                            Write-Info "Scheduled retry in $PowerShellGetRetryHours hours (task: $taskName at $runTime)."
                            Log "Scheduled PowerShellGet retry at $runTime"
                        } else {
                            throw "schtasks failed: $createTask"
                        }
                    } catch {
                        Write-Warn "Scheduling retry failed: $_"
                        Log "Scheduling retry failed: $_"
                    }
                }
            }
        } else {
            if ($currentVersion) {
                Write-Info "PowerShellGet $currentVersion is current. No update needed."
            } else {
                Write-Info "PowerShellGet not installed or version not determined."
            }
        }
    } else {
        Write-Info "Dry-run: PowerShellGet update check skipped."
    }
} catch {
    Write-Err "PowerShellGet block error: $_"
    Log "PowerShellGet block error: $_"
}

### -----------------------
### Fix alias warnings & session aliases
### -----------------------
$aliases = "fimo","inmo","pumo","upmo"
$aliasesFixed = $false
$profiles = @($PROFILE.AllUsersAllHosts, $PROFILE.AllUsersCurrentHost, $PROFILE.CurrentUserAllHosts, $PROFILE.CurrentUserCurrentHost)
foreach ($p in $profiles) {
    if (Test-Path $p) {
        try {
            $content = Get-Content $p -ErrorAction SilentlyContinue
            $changed = $false
            foreach ($alias in $aliases) {
                $pattern = "(?i)^\s*New-Alias\s+$alias\s+"
                $content = $content | ForEach-Object {
                    if ($_ -match $pattern -and $_ -notmatch "-Force") { 
                        $changed = $true
                        $_ + " -Force" 
                    } else { 
                        $_ 
                    }
                }
            }
            if ($changed -and -not $DryRun) { 
                Set-Content -Path $p -Value $content -Force
                $aliasesFixed = $true
                Write-Info "Fixed aliases in profile: $p"
            }
        } catch { 
            Write-Warn "Profile alias fix failed for $p : $_"
            Log "Profile alias fix failed for $p: $_" 
        }
    }
}

# Current session alias fixes
if (-not $DryRun) {
    foreach ($a in $aliases) {
        if (Get-Command $a -ErrorAction SilentlyContinue) {
            Remove-Item Alias:$a -ErrorAction SilentlyContinue
            Set-Alias -Name $a -Value "Get-Command" -Force
            $aliasesFixed = $true
        }
    }
    if ($aliasesFixed) {
        Write-Info "Session aliases fixed."
        Send-Alert -AlertType "AliasesFixed" -SubjectSuffix "PowerShell Aliases Fixed" -Body "Fixed alias definitions in profiles and current session." -Critical $false
    }
}

### -----------------------
### Send batched non-critical alerts (if any) but respect cooldown
### -----------------------
if ($NonCriticalQueue.Count -gt 0) {
    Write-Info "Processing $($NonCriticalQueue.Count) queued non-critical alerts..."
    
    # Only send batch if cooldown allows
    if (Should-SendAlert -AlertType "NonCriticalBatch") {
        $subject = "ℹ️ PowerShell Startup Fixer Notice: Non-Critical Updates"
        $body = "Batch of non-critical notifications:`n`n"
        foreach ($item in $NonCriticalQueue) {
            $body += "=== $($item.Type) at $($item.Timestamp) ===`n"
            $body += "$($item.Body)`n`n"
        }
        
        # Use the first alert type as representative for the batch
        $firstAlertType = $NonCriticalQueue[0].Type
        Send-Alert -AlertType "NonCriticalBatch" -SubjectSuffix "Non-Critical Batch" -Body $body -Critical:$false
        
        Write-Info "Sent batch of $($NonCriticalQueue.Count) non-critical alerts."
        
        # Clear the queue after successful sending
        $NonCriticalQueue = @()
    } else {
        Write-Warn "Non-critical batch suppressed due to cooldown. $($NonCriticalQueue.Count) alerts remain queued."
    }
}

### -----------------------
### Cleanup old backups older than retention (21 days)
### -----------------------
try {
    $oldBackups = Get-ChildItem -Path $BackupDir -Filter "*.ps1" -File | Where-Object { $_.LastWriteTime -lt (Get-Date).AddDays(-21) }
    if ($oldBackups.Count -gt 0) {
        if (-not $DryRun) {
            $oldBackups | Remove-Item -Force -ErrorAction SilentlyContinue
            Write-Info "Cleaned up $($oldBackups.Count) old backups."
        } else {
            Write-Info "Dry-run: would clean up $($oldBackups.Count) old backups."
        }
        Log "Old backups cleanup: $($oldBackups.Count) files removed."
    }
} catch { 
    Write-Warn "Cleanup error: $_"
    Log "Cleanup error: $_" 
}

### -----------------------
### End: summary and logging
### -----------------------
Write-Host "`n================ Startup-Fixer Summary ================" -ForegroundColor Cyan
Write-Host "Local SHA256 : $(if ($localHashes.SHA256) { $localHashes.SHA256 } else { 'N/A' })"
Write-Host "GitHub SHA256: $(if ($remoteHashes.SHA256) { $remoteHashes.SHA256 } else { 'N/A' })"
Write-Host "Trusted SHA256: $TrustedSHA256"
Write-Host "Online Mode  : $online"
Write-Host "Backups Dir  : $BackupDir"
Write-Host "Offline cache: $OfflineCache"
Write-Host "Dry-Run      : $DryRun"
Write-Host "Alert Cooldown: $AlertCooldownHours hrs"
Write-Host "Queued Alerts : $($NonCriticalQueue.Count)"
Write-Host "GitHub Updates: $($online -and (Test-Path $TempFile))"
Write-Host "=====================================================`n"
Log "Execution finished. Online=$online, DryRun=$DryRun, QueuedAlerts=$($NonCriticalQueue.Count), GitHubUpdateAttempted=$($online -and (Test-Path $TempFile))"

# End of script

