<#
Downloads the analysis tools the installer bundles, into -Destination:
  ghidra_<version>_PUBLIC\   Ghidra (NSA, Apache-2.0)            from its official GitHub releases
  jdk-<version>\             Eclipse Temurin JDK (Ghidra needs it) from the Adoptium API
  die\                       Detect It Easy console (MIT)          from its official GitHub releases
  ghidra_scripts\            this project's Ghidra export script
Published checksums are verified where the publisher provides them, and every download's
SHA-256 is written to TOOLS-VERSIONS.txt.
#>
param(
    [Parameter(Mandatory = $true)][string]$Destination,
    [string]$ScriptsSource = (Join-Path $PSScriptRoot '..\tools\ghidra_scripts')
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$headers = @{ 'User-Agent' = 'build-script'; 'Accept' = 'application/vnd.github+json' }
if ($env:GITHUB_TOKEN) { $headers['Authorization'] = "Bearer $env:GITHUB_TOKEN" }

New-Item -ItemType Directory -Force -Path $Destination | Out-Null
$Destination = (Resolve-Path $Destination).Path
$downloads = Join-Path $Destination '_downloads'
New-Item -ItemType Directory -Force -Path $downloads | Out-Null
$record = [System.Collections.Generic.List[string]]::new()
$record.Add("Bundled tools, downloaded $(Get-Date -Format u)")

function Get-Tool([string]$Url, [string]$Name, [string]$ExpectedSha256, [string]$Label) {
    $file = Join-Path $downloads $Name
    Write-Host "Downloading $Label : $Url"
    Invoke-WebRequest -Uri $Url -OutFile $file -Headers @{ 'User-Agent' = 'build-script' }
    $actual = (Get-FileHash -Algorithm SHA256 $file).Hash.ToLowerInvariant()
    if ($ExpectedSha256) {
        if ($actual -ne $ExpectedSha256.ToLowerInvariant()) { throw "$Label : SHA-256 mismatch. Expected $ExpectedSha256, got $actual." }
        $record.Add("$Label | $Name | sha256 $actual | verified against the publisher's checksum | $Url")
    } else {
        $record.Add("$Label | $Name | sha256 $actual | publisher gave no checksum to verify against | $Url")
    }
    return $file
}

function Expand-Zip([string]$Zip, [string]$Into) {
    New-Item -ItemType Directory -Force -Path $Into | Out-Null
    & tar.exe -xf $Zip -C $Into
    if ($LASTEXITCODE -ne 0) { throw "Could not extract $Zip" }
}

# ---- Ghidra
$release = Invoke-RestMethod -Uri 'https://api.github.com/repos/NationalSecurityAgency/ghidra/releases/latest' -Headers $headers
$asset = $release.assets | Where-Object { $_.name -match '^ghidra_.*_PUBLIC_.*\.zip$' } | Select-Object -First 1
if (-not $asset) { throw 'No Ghidra release archive was found.' }
$expected = $null
if ($asset.digest -and $asset.digest -match '^sha256:([0-9a-fA-F]{64})$') { $expected = $Matches[1] }
elseif ($release.body -match '(?i)SHA-?256[^0-9a-fA-F]{0,40}([0-9a-fA-F]{64})') { $expected = $Matches[1] }
$zip = Get-Tool $asset.browser_download_url $asset.name $expected "Ghidra $($release.tag_name)"
Expand-Zip $zip $Destination
$ghidra = Get-ChildItem -Directory $Destination | Where-Object { $_.Name -like 'ghidra_*' -and $_.Name -ne 'ghidra_scripts' } | Select-Object -First 1
if (-not $ghidra -or -not (Test-Path (Join-Path $ghidra.FullName 'support\analyzeHeadless.bat'))) { throw 'Ghidra did not extract as expected.' }
Remove-Item -Recurse -Force (Join-Path $ghidra.FullName 'docs') -ErrorAction SilentlyContinue   # help files only; not needed headless

$javaMajor = 21
$props = Join-Path $ghidra.FullName 'Ghidra\application.properties'
if ((Test-Path $props) -and ((Get-Content $props -Raw) -match '(?m)^application\.java\.min=(\d+)')) { $javaMajor = [int]$Matches[1] }
Write-Host "Ghidra $($release.tag_name) needs Java $javaMajor"

# ---- Eclipse Temurin JDK
$jdkInfo = Invoke-RestMethod -Uri "https://api.adoptium.net/v3/assets/latest/$javaMajor/hotspot?architecture=x64&image_type=jdk&os=windows&vendor=eclipse" -Headers @{ 'User-Agent' = 'build-script' }
$package = @($jdkInfo)[0].binary.package
if (-not $package.link) { throw "No Temurin JDK $javaMajor package was found." }
$zip = Get-Tool $package.link $package.name $package.checksum "Eclipse Temurin JDK $(@($jdkInfo)[0].release_name)"
Expand-Zip $zip $Destination
$jdk = Get-ChildItem -Directory $Destination | Where-Object { $_.Name -like 'jdk*' } | Select-Object -First 1
if (-not $jdk -or -not (Test-Path (Join-Path $jdk.FullName 'bin\java.exe'))) { throw 'The JDK did not extract as expected.' }
Remove-Item -Recurse -Force (Join-Path $jdk.FullName 'jmods') -ErrorAction SilentlyContinue      # only used to build custom runtimes
Remove-Item -Force (Join-Path $jdk.FullName 'lib\src.zip') -ErrorAction SilentlyContinue         # JDK library sources

# ---- Detect It Easy
$release = Invoke-RestMethod -Uri 'https://api.github.com/repos/horsicq/DIE-engine/releases/latest' -Headers $headers
$asset = $null
foreach ($pattern in '^die_win64_portable_.*\.zip$', '^die_win64_\d[\d.]*\.zip$', '^die_win64_qt6_.*\.zip$') {
    $asset = $release.assets | Where-Object { $_.name -match $pattern } | Select-Object -First 1
    if ($asset) { break }
}
if (-not $asset) { throw "No Detect It Easy win64 portable archive was found. Assets: $(($release.assets | ForEach-Object name) -join ', ')" }
$expected = $null
if ($asset.digest -and $asset.digest -match '^sha256:([0-9a-fA-F]{64})$') { $expected = $Matches[1] }
$zip = Get-Tool $asset.browser_download_url $asset.name $expected "Detect It Easy $($release.tag_name)"
$dieTemp = Join-Path $downloads 'die'
Expand-Zip $zip $dieTemp
$diec = Get-ChildItem -Recurse -File -Filter 'diec.exe' $dieTemp | Select-Object -First 1
if (-not $diec) { throw 'diec.exe was not found in the Detect It Easy archive.' }
$die = Join-Path $Destination 'die'
if (Test-Path $die) { Remove-Item -Recurse -Force $die }
Move-Item $diec.Directory.FullName $die

# ---- This project's Ghidra script
$scripts = Join-Path $Destination 'ghidra_scripts'
New-Item -ItemType Directory -Force -Path $scripts | Out-Null
Copy-Item (Join-Path $ScriptsSource '*.java') $scripts -Force

Remove-Item -Recurse -Force $downloads
$record | Set-Content -Encoding UTF8 (Join-Path $Destination 'TOOLS-VERSIONS.txt')
Get-Content (Join-Path $Destination 'TOOLS-VERSIONS.txt')
$size = (Get-ChildItem -Recurse -File $Destination | Measure-Object Length -Sum).Sum
Write-Host ("Tools folder: {0:N0} MB" -f ($size / 1MB))
