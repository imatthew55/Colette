#Requires -Version 5.1
<#
.SYNOPSIS
Share an implementer's sandbox commits with reviewers through local Git.
.DESCRIPTION
This is the Windows host script used for Colette, with the practice settings
removed. It requires Git, BAND Desktop, sbx and a running Codex sandbox.
Use a fresh result repository with an initial main commit. Give each seat
a private clone of that repository. Docker must have registered the sandbox
Git remote on the host. Run this script from a separate tools folder.

The script fetches the implementer's main into refs/colette/forge on the
host. It refuses divergent history and never pushes, checks out a branch
or writes to the BAND room. A reviewer in a private clone can run

    git fetch --no-tags origin refs/colette/forge
    git rev-parse FETCH_HEAD

Compare the full hash with the handoff in BAND before testing that revision.
.PARAMETER Repository
Path to the host result repository shared by the sandboxes.
.PARAMETER Room
BAND room ID for this run.
.PARAMETER SeatName
Local BAND session name of the implementing Codex seat, without @.
.PARAMETER Minutes
Use 0 for one check (default). A positive duration polls every ten seconds.
.PARAMETER StopFile
Optional path. The loop ends when the file exists.
.PARAMETER BandExe
Path to band.exe if installed outside the default location.
.EXAMPLE
$roomId = Read-Host 'BAND room ID'
.\Sync-Colette.ps1 -Repository .\result -Room $roomId -SeatName forgex -Minutes 480
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$Repository,
    [Parameter(Mandatory)][Guid]$Room,
    [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$SeatName,
    [ValidateRange(0,720)][int]$Minutes = 0,
    [string]$BandExe = "$env:LOCALAPPDATA\Band\band.exe",
    [string]$StopFile
)
$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path -LiteralPath $Repository).Path
$seat = & $BandExe --session $SeatName status --json | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw 'BAND status failed' }
$sessions = @($seat.data.peer.host_sessions | Where-Object {
    $_.room -eq $Room.ToString() -and $_.provider -eq 'codex' -and $_.runtime_host_id
})
if ($sessions.Count -ne 1) { throw 'Expected one Codex runtime for this seat in this room' }
$owner = [guid]$sessions[0].runtime_host_id
$state = "$env:LOCALAPPDATA\jam\runtime-hosts\$owner\provider-state\codex"
$ref = 'refs/colette/forge'
$base = git -C $repo rev-parse --verify refs/heads/main
if ($LASTEXITCODE -ne 0) { throw 'Missing local main' }
$until = (Get-Date).AddMinutes($Minutes)
$last = ''
$misses = 0
function Wait-ColetteGitRetry([string]$reason) {
    if (!$Minutes -or $script:misses -ge 5) { throw $reason }
    $script:misses++
    Write-Warning "$(Get-Date -Format s) $reason. Checking the sandbox again in 10 seconds."
    Start-Sleep -Seconds 10
}
do {
    if ($StopFile -and (Test-Path -LiteralPath $StopFile)) { break }
    $boxes = sbx ls --format json | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0) { throw 'Cannot list sandboxes' }
    $selected = @($boxes | Where-Object {
        $_.agent -eq 'codex' -and $_.name -match '^jam-runtime-[a-f0-9]+$' -and
        $_.workspaces -contains $repo -and $_.workspaces -contains $state
    })
    if ($selected.Count -ne 1) { throw 'Cannot identify a unique Codex sandbox for this checkout' }
    $box = $selected[0]
    if ($box.status -eq 'running') {
        $remote = "sandbox-$($box.name)"
        $url = git -C $repo remote get-url $remote
        if ($LASTEXITCODE -ne 0 -or $url -ne "/sandbox/$($box.name)") { throw 'Unexpected Docker Git remote' }
        $result = git -C $repo ls-remote --exit-code $remote refs/heads/main
        if ($LASTEXITCODE -ne 0) {
            Wait-ColetteGitRetry 'Sandbox main is unavailable'
            continue
        }
        $sha = ($result -split '\s+')[0]
        if ($sha -notmatch '^[a-f0-9]{40}$') { throw 'Invalid revision' }
        if ($last -ne $sha) {
            git -C $repo fetch --quiet --no-tags --no-recurse-submodules --no-write-fetch-head --refmap= $remote refs/heads/main
            if ($LASTEXITCODE -ne 0) {
                Wait-ColetteGitRetry 'Fetch failed'
                continue
            }
            git -C $repo merge-base --is-ancestor $base $sha
            if ($LASTEXITCODE -ne 0) { throw 'Sandbox main must descend from the starting revision' }
            $old = git -C $repo rev-parse --verify --quiet $ref
            if ($LASTEXITCODE -eq 1) { $old = '0' * 40 }
            elseif ($LASTEXITCODE -ne 0) { throw 'Cannot read relay ref' }
            else {
                git -C $repo merge-base --is-ancestor $old $sha
                if ($LASTEXITCODE -ne 0) { throw 'Refusing divergent history' }
            }
            git -C $repo update-ref $ref $sha $old
            if ($LASTEXITCODE -ne 0) { throw 'Concurrent relay update' }
            Write-Output "$(Get-Date -Format s) $ref $sha"
            $last = $sha
        }
    } elseif (!$Minutes) { throw 'The selected sandbox is not running' }
    $misses = 0
    if (!$Minutes -or (Get-Date) -ge $until) { break }
    Start-Sleep -Seconds 10
} while ((Get-Date) -lt $until)
