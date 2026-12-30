<#
.SYNOPSIS
    Tracks upstream anomalyco/blood releases for fang-blood parity sync.

.DESCRIPTION
    Checks GitHub Releases for the repository configured in upstream-blood.json,
    compares semantic versions against synced_tag (or -SinceTag), optionally
    writes a Markdown parity report, caches reference files, or marks a tag synced.
    Compatible with both Windows PowerShell 5.1 and cross-platform PowerShell 7+.
#>
[CmdletBinding()]
param(
    [string]$ManifestPath = '',
    [string]$SinceTag = '',
    [string]$WriteReport = '',
    [string]$MarkSynced = '',
    [switch]$FetchFiles,
    [switch]$Json,
    [switch]$FailOnUpdates
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ([string]::IsNullOrWhiteSpace($ManifestPath)) {
    $repoRoot = Split-Path -Parent $PSScriptRoot
    $ManifestPath = Join-Path $repoRoot 'upstream-blood.json'
}
$resolvedManifest = (Resolve-Path -LiteralPath $ManifestPath).Path
$projectRoot = Split-Path -Parent $resolvedManifest
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

function Write-Utf8NoBom {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Content
    )
    $parent = Split-Path -Parent $Path
    if (-not [string]::IsNullOrWhiteSpace($parent) -and -not (Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Force -Path $parent | Out-Null
    }
    [System.IO.File]::WriteAllText($Path, $Content, $utf8NoBom)
}

function Get-GitHubHeaders {
    $headers = @{
        'User-Agent' = 'fang-blood-upstream-sync'
        'Accept'     = 'application/vnd.github+json'
    }
    if (-not [string]::IsNullOrWhiteSpace($env:GITHUB_TOKEN)) {
        $headers['Authorization'] = "Bearer $($env:GITHUB_TOKEN)"
    }
    return $headers
}

function ConvertTo-SemVerTuple {
    param([Parameter(Mandatory = $true)][string]$Tag)
    $clean = $Tag.Trim()
    if ($clean.StartsWith('v') -or $clean.StartsWith('V')) {
        $clean = $clean.Substring(1)
    }
    $dashIdx = $clean.IndexOf('-')
    if ($dashIdx -ge 0) {
        $clean = $clean.Substring(0, $dashIdx)
    }
    $plusIdx = $clean.IndexOf('+')
    if ($plusIdx -ge 0) {
        $clean = $clean.Substring(0, $plusIdx)
    }
    $parts = $clean.Split('.')
    if ($parts.Count -lt 3) {
        throw "Unsupported release tag format (expected vX.Y.Z): '$Tag'"
    }
    $major = 0
    $minor = 0
    $patch = 0
    if (-not [int]::TryParse($parts[0], [ref]$major) -or
        -not [int]::TryParse($parts[1], [ref]$minor) -or
        -not [int]::TryParse($parts[2], [ref]$patch)) {
        throw "Non-numeric SemVer components in tag: '$Tag'"
    }
    return @($major, $minor, $patch)
}

function Compare-SemVer {
    param(
        [Parameter(Mandatory = $true)][string]$Left,
        [Parameter(Mandatory = $true)][string]$Right
    )
    $lt = ConvertTo-SemVerTuple -Tag $Left
    $rt = ConvertTo-SemVerTuple -Tag $Right
    for ($i = 0; $i -lt 3; $i++) {
        if ($lt[$i] -lt $rt[$i]) { return -1 }
        if ($lt[$i] -gt $rt[$i]) { return 1 }
    }
    return 0
}

function Get-ReleaseExcerpt {
    param([string]$Body, [int]$MaxChars = 600)
    if ([string]::IsNullOrWhiteSpace($Body)) {
        return '_No release notes provided._'
    }
    $text = $Body.Replace("`r`n", "`n").Trim()
    $marker = '## Highlights'
    $idx = $text.IndexOf($marker)
    if ($idx -ge 0) {
        $text = $text.Substring($idx).Trim()
    }
    if ($text.Length -gt $MaxChars) {
        $cut = $text.Substring(0, $MaxChars)
        $lastNewline = $cut.LastIndexOf("`n")
        if ($lastNewline -gt [int]($MaxChars * 0.5)) {
            $cut = $cut.Substring(0, $lastNewline)
        }
        return ($cut.TrimEnd() + "`n...")
    }
    return $text
}

function Format-ManifestJson {
    param([Parameter(Mandatory = $true)]$ManifestObject)
    # PowerShell 5.1 emits 4-space indented JSON; normalize leading indent to 2 spaces.
    $raw = $ManifestObject | ConvertTo-Json -Depth 10
    $lines = $raw -split "\r?\n"
    $formatted = foreach ($line in $lines) {
        if ($line -match '^(\s+)(.*)$') {
            $spaces = $matches[1].Length
            if ($spaces -ge 4 -and ($spaces % 4) -eq 0) {
                (' ' * [int]($spaces / 2)) + $matches[2]
            } else {
                $line
            }
        } else {
            $line
        }
    }
    return ($formatted -join "`n") + "`n"
}

$manifestText = [System.IO.File]::ReadAllText($resolvedManifest, [System.Text.Encoding]::UTF8)
$manifest = $manifestText | ConvertFrom-Json
$repo = [string]$manifest.upstream_repo
$headers = Get-GitHubHeaders
$nowUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')

if (-not [string]::IsNullOrWhiteSpace($MarkSynced)) {
    $tagUri = "https://api.github.com/repos/$repo/releases/tags/$MarkSynced"
    $release = Invoke-RestMethod -Uri $tagUri -Headers $headers -Method Get
    $pub = $release.published_at
    if ($pub -is [datetime]) {
        $pubStr = $pub.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    } else {
        $pubStr = [string]$pub
    }
    $manifest.synced_tag = [string]$release.tag_name
    $manifest.synced_published_at = $pubStr
    $manifest.last_checked_at = $nowUtc
    Write-Utf8NoBom -Path $resolvedManifest -Content (Format-ManifestJson -ManifestObject $manifest)
    Write-Output "Updated $resolvedManifest -> synced_tag=$($manifest.synced_tag) (published_at=$pubStr)"
    exit 0
}

$baseTag = [string]$manifest.synced_tag
if (-not [string]::IsNullOrWhiteSpace($SinceTag)) {
    $baseTag = $SinceTag.Trim()
}

$releasesUri = "https://api.github.com/repos/$repo/releases?per_page=25"
$rawReleases = Invoke-RestMethod -Uri $releasesUri -Headers $headers -Method Get
$allReleases = if ($rawReleases -is [System.Array]) {
    $rawReleases
} elseif ($null -eq $rawReleases) {
    @()
} else {
    @($rawReleases)
}

$validReleases = @()
foreach ($rel in $allReleases) {
    if ($rel.draft) { continue }
    try {
        $null = ConvertTo-SemVerTuple -Tag ([string]$rel.tag_name)
        $validReleases += $rel
    } catch {
        continue
    }
}

$newerReleases = @()
foreach ($rel in $validReleases) {
    if ((Compare-SemVer -Left ([string]$rel.tag_name) -Right $baseTag) -gt 0) {
        $newerReleases += $rel
    }
}

# Sort ascending (oldest new release first) using SemVer tuples.
$newerReleases = @($newerReleases | Sort-Object -Property @{
    Expression = {
        $t = ConvertTo-SemVerTuple -Tag ([string]$_.tag_name)
        '{0:D6}.{1:D6}.{2:D6}' -f $t[0], $t[1], $t[2]
    }
})

$latestTag = $baseTag
if ($newerReleases.Count -gt 0) {
    $latestTag = [string]$newerReleases[$newerReleases.Count - 1].tag_name
}

$hasUpdates = $newerReleases.Count -gt 0
$compareUrl = "https://github.com/$repo/compare/$baseTag...$latestTag"

$releaseSummaries = @()
foreach ($rel in $newerReleases) {
    $pub = $rel.published_at
    if ($pub -is [datetime]) {
        $pubStr = $pub.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    } else {
        $pubStr = [string]$pub
    }
    $releaseSummaries += [PSCustomObject]@{
        tag_name     = [string]$rel.tag_name
        published_at = $pubStr
        html_url     = [string]$rel.html_url
        excerpt      = Get-ReleaseExcerpt -Body ([string]$rel.body) -MaxChars 600
    }
}

$reportLines = New-Object System.Collections.Generic.List[string]
if ($hasUpdates) {
    $reportLines.Add("# Upstream Blood Sync: $baseTag -> $latestTag")
    $reportLines.Add('')
    $reportLines.Add("- **Upstream repo:** https://github.com/$repo")
    $reportLines.Add("- **Compare:** $compareUrl")
    $reportLines.Add("- **Checked at:** $nowUtc")
    $reportLines.Add("- **New releases:** $($releaseSummaries.Count)")
    $reportLines.Add('')
    $reportLines.Add('## Release Summaries')
    $reportLines.Add('')
    foreach ($item in $releaseSummaries) {
        $reportLines.Add("### [$($item.tag_name)]($($item.html_url)) ($($item.published_at))")
        $reportLines.Add('')
        $reportLines.Add($item.excerpt)
        $reportLines.Add('')
    }
    $reportLines.Add('## Parity Checklist')
    $reportLines.Add('')
    $reportLines.Add('- [ ] Review breaking changes / `UPGRADE.md` / `skills/blood/SKILL.md`')
    $reportLines.Add('- [ ] Port relevant effect/language/CLI/stdlib updates into verified `fang_core/*.fg` kernels (`fang check` + `fang cert`)')
    $reportLines.Add('- [ ] Update Rust implementation and pass `cargo clippy --no-deps --all-targets -- -D warnings` & `cargo test`')
    $reportLines.Add("- [ ] Run ``pwsh -File scripts/sync_blood_upstream.ps1 -MarkSynced $latestTag``")
} else {
    $reportLines.Add("# Upstream Blood Sync: Up to date ($baseTag)")
    $reportLines.Add('')
    $reportLines.Add("No releases newer than ``$baseTag`` found on ``$repo`` at $nowUtc.")
}
$reportText = ($reportLines -join "`n") + "`n"

if (-not [string]::IsNullOrWhiteSpace($WriteReport)) {
    Write-Utf8NoBom -Path $WriteReport -Content $reportText
}

$fetchedFiles = @()
if ($FetchFiles) {
    $cacheDir = Join-Path (Join-Path $projectRoot '.blood-upstream-cache') $latestTag
    $filesToFetch = @('README.md', 'skills/blood/SKILL.md')
    foreach ($relPath in $filesToFetch) {
        $rawUrl = "https://raw.githubusercontent.com/$repo/$latestTag/$relPath"
        $localPath = Join-Path $cacheDir ($relPath.Replace('/', [System.IO.Path]::DirectorySeparatorChar))
        $resp = Invoke-RestMethod -Uri $rawUrl -Headers $headers -Method Get
        Write-Utf8NoBom -Path $localPath -Content ([string]$resp)
        $fetchedFiles += $localPath
    }
}

$summary = [PSCustomObject]@{
    upstream_repo = $repo
    synced_tag    = $baseTag
    latest_tag    = $latestTag
    has_updates   = $hasUpdates
    new_count     = $releaseSummaries.Count
    compare_url   = $compareUrl
    checked_at    = $nowUtc
    releases      = $releaseSummaries
    fetched_files = $fetchedFiles
}

if ($Json) {
    Write-Output ($summary | ConvertTo-Json -Depth 6)
} else {
    if ($hasUpdates) {
        Write-Output "Updates found: $baseTag -> $latestTag ($($releaseSummaries.Count) release(s))"
        Write-Output "Compare: $compareUrl"
        foreach ($item in $releaseSummaries) {
            Write-Output "  - $($item.tag_name) ($($item.published_at)): $($item.html_url)"
        }
    } else {
        Write-Output "Up to date: $repo is at $baseTag (checked $nowUtc)"
    }
    if (-not [string]::IsNullOrWhiteSpace($WriteReport)) {
        Write-Output "Report written: $WriteReport"
    }
    if ($fetchedFiles.Count -gt 0) {
        Write-Output "Cached $($fetchedFiles.Count) file(s) under .blood-upstream-cache/$latestTag/"
    }
}

if ($FailOnUpdates -and $hasUpdates) {
    exit 2
}
exit 0
