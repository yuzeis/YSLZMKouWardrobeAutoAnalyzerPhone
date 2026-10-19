param(
    [ValidatePattern('^[A-Za-z]$')]
    [string]$DriveLetter = 'X'
)

$ErrorActionPreference = 'Stop'

$projectRoot = (Resolve-Path -LiteralPath $PSScriptRoot).Path
$driveName = $DriveLetter.ToUpperInvariant()
$drive = "${driveName}:"
$mapped = $false

if (Get-PSDrive -Name $driveName -PSProvider FileSystem -ErrorAction SilentlyContinue) {
    throw "Drive ${drive} is already in use. Choose another drive letter."
}

try {
    & subst.exe $drive $projectRoot
    if ($LASTEXITCODE -ne 0) {
        throw "Could not map ${drive} to the project directory."
    }
    $mapped = $true

    Push-Location "${drive}\"
    try {
        & .\gradlew.bat --no-daemon `
            --project-cache-dir "${drive}\.yka-gradle-cache" `
            "-PykaAsciiBuildRoot=${drive}/.yka-build" `
            :app:assembleStandardRelease
        $gradleExitCode = $LASTEXITCODE
    } finally {
        Pop-Location
    }

    if ($gradleExitCode -ne 0) {
        throw "Standard release build failed with exit code ${gradleExitCode}."
    }
} finally {
    if ($mapped) {
        & subst.exe $drive /d | Out-Null
    }
}

$apk = Join-Path $projectRoot '.yka-build\app\outputs\apk\standard\release\app-standard-release-unsigned.apk'
if (-not (Test-Path -LiteralPath $apk -PathType Leaf)) {
    throw "Gradle completed without producing the expected APK: ${apk}"
}

Write-Output "Unsigned APK: ${apk}"
