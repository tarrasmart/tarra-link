# Installs tarra-link, the desktop connector of Tarrasmart AI Code, on Windows.
# It downloads the archive, SHA256SUMS and SHA256SUMS.sig from GitHub Releases, checks the signature with the release
# key below (ssh-keygen -Y verify, part of Windows' OpenSSH client), checks the archive's SHA-256 with Get-FileHash,
# and only then unpacks the binary to %LOCALAPPDATA%\Programs\tarra-link.
# With -Version it installs exactly that release (the app shows this script's SHA-256 and its version); the
# signed SHA256SUMS names the version in every archive name, so another release's files never match it.
#   Invoke-WebRequest https://github.com/tarrasmart/tarra-link/releases/download/connector-v<version>/install.ps1 -OutFile install.ps1
#   powershell -ExecutionPolicy Bypass -File install.ps1 -Version <version>
param([string]$Version = '')
$ErrorActionPreference = 'Stop'

# The release key's allowed_signers line, the same in install.sh and on code.tarrasmart.com/link.
$ReleaseSigner = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDuo4Rl0QNGKeU6M6eW+0D+phIw5owhDIU1WnBC5gWG7'
$Namespace = 'tarra-link-release@tarrasmart.com'
$Repo = 'tarrasmart/tarra-link'

function Fail([string]$Message) {
    Write-Host $Message -ForegroundColor Red
    exit 1
}

if ($ReleaseSigner -eq '') {
    Fail "This install script carries no release key. Download tarra-link from https://github.com/$Repo/releases and check its checksum as code.tarrasmart.com/link shows."
}
$sshKeygen = Get-Command ssh-keygen -ErrorAction SilentlyContinue
if (-not $sshKeygen) {
    Fail 'ssh-keygen is needed to check the signature. Add the OpenSSH Client in Settings > System > Optional features.'
}
switch ($env:PROCESSOR_ARCHITECTURE) {
    'AMD64' { $arch = 'amd64' }
    'ARM64' { $arch = 'arm64' }
    default { Fail 'tarra-link is built for x64 and ARM64 only.' }
}

if ($Version -ne '') {
    if ($Version -notmatch '^[0-9]+\.[0-9]+\.[0-9]+$') { Fail 'The version must look like 1.2.3.' }
    $tag = "connector-v$Version"
} else {
    $release = Invoke-RestMethod -UseBasicParsing "https://api.github.com/repos/$Repo/releases/latest"
    $tag = $release.tag_name
    if (-not $tag) { Fail "Couldn't find the latest release. Try again later." }
}
$version = $tag -replace '^connector-v', ''
$asset = "tarra-link_${version}_windows_${arch}.zip"
$base = "https://github.com/$Repo/releases/download/$tag"

$work = Join-Path ([System.IO.Path]::GetTempPath()) ("tarra-link-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $work | Out-Null
try {
    Write-Host "Downloading tarra-link $version for windows/$arch"
    foreach ($name in @($asset, 'SHA256SUMS', 'SHA256SUMS.sig')) {
        Invoke-WebRequest -UseBasicParsing "$base/$name" -OutFile (Join-Path $work $name)
    }
    $assetPath = Join-Path $work $asset
    function Mismatch {
        Remove-Item -Force $assetPath -ErrorAction SilentlyContinue
        Fail "The download doesn't match its checksum. Don't run it."
    }

    $signers = Join-Path $work 'allowed_signers'
    Set-Content -Path $signers -Value "release@tarrasmart.com $ReleaseSigner" -Encoding ascii
    $sums = Join-Path $work 'SHA256SUMS'
    $sig = Join-Path $work 'SHA256SUMS.sig'
    # The file goes to ssh-keygen byte for byte (a PowerShell pipe would re-encode it).
    $verify = Start-Process -FilePath $sshKeygen.Source -NoNewWindow -Wait -PassThru `
        -ArgumentList @('-Y', 'verify', '-f', "`"$signers`"", '-I', 'release@tarrasmart.com', '-n', $Namespace, '-s', "`"$sig`"") `
        -RedirectStandardInput $sums -RedirectStandardOutput (Join-Path $work 'verify.out') -RedirectStandardError (Join-Path $work 'verify.err')
    if ($verify.ExitCode -ne 0) { Mismatch }

    $expected = (Get-Content $sums | Where-Object { ($_ -split '\s+')[1] -in @($asset, "*$asset") } | ForEach-Object { ($_ -split '\s+')[0] }) | Select-Object -First 1
    $actual = (Get-FileHash -Algorithm SHA256 $assetPath).Hash.ToLowerInvariant()
    if (-not $expected -or $expected.ToLowerInvariant() -ne $actual) { Mismatch }

    $dest = Join-Path $env:LOCALAPPDATA 'Programs\tarra-link'
    New-Item -ItemType Directory -Force -Path $dest | Out-Null
    Expand-Archive -Force -Path $assetPath -DestinationPath $work
    Copy-Item -Force (Join-Path $work 'tarra-link.exe') (Join-Path $dest 'tarra-link.exe')
    $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    if (($userPath -split ';') -notcontains $dest) {
        [Environment]::SetEnvironmentVariable('Path', "$userPath;$dest", 'User')
        Write-Host "Added $dest to your PATH; open a new terminal to use it."
    }
    Write-Host "Installed $dest\tarra-link.exe (checksum and signature checked)."
    Write-Host 'Next: tarra-link pair'
}
finally {
    Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
}
