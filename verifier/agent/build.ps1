# Builds the ARTEX IAST Java agent and the smoke-test application.
# Requires: JDK (any 11+; --release 8 output, runs on Java 8+).
param(
    [switch]$SkipApp
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$src = Join-Path $root 'src'
$lib = Join-Path $root 'lib'
$asmJar = Join-Path $lib 'asm-9.7.1.jar'
if (-not (Test-Path $asmJar)) {
    New-Item -ItemType Directory -Path $lib -Force | Out-Null
    Write-Output 'Downloading ASM 9.7.1 from maven.aliyun.com ...'
    Invoke-WebRequest -Uri 'https://maven.aliyun.com/repository/public/org/ow2/asm/asm/9.7.1/asm-9.7.1.jar' -OutFile $asmJar -TimeoutSec 60 -UseBasicParsing
}
$build = Join-Path $root 'build'
$out = Join-Path $root 'out'
$testapp = Join-Path $root 'testapp'

foreach ($d in @($build, $out, $testapp)) {
    if (Test-Path $d) { Remove-Item $d -Recurse -Force }
}
New-Item -ItemType Directory -Path $build, $out, $testapp -Force | Out-Null

# 1. compile agent classes (target Java 8 bytecode)
$javaFiles = Get-ChildItem -Path (Join-Path $src 'com') -Filter '*.java' -Recurse | ForEach-Object { $_.FullName }
& javac -encoding UTF-8 --release 8 -cp (Join-Path $lib 'asm-9.7.1.jar') -d (Join-Path $build 'classes') $javaFiles
if ($LASTEXITCODE -ne 0) { throw 'javac agent failed' }

# 2. fold ASM classes into the agent jar (fat jar; ASM 9.7.1 is a single jar with no deps)
Push-Location (Join-Path $build 'classes')
& jar xf (Join-Path $lib 'asm-9.7.1.jar')
Pop-Location

# 2b. embed the rule-derived sink manifest at the jar root so the agent can
# load /verifier-sinks.tsv at premain (scripts/gen-verifier-sink-manifest.py).
$sinksTsv = Join-Path $src 'verifier-sinks.tsv'
if (Test-Path $sinksTsv) {
    Copy-Item $sinksTsv (Join-Path $build 'classes\verifier-sinks.tsv') -Force
} else {
    Write-Output 'WARN: verifier-sinks.tsv missing; agent uses bootstrap sink table only'
}

# 3. manifest + agent jar
$manifest = Join-Path $build 'MANIFEST.MF'
@'
Manifest-Version: 1.0
Premain-Class: com.artex.verifier.agent.Agent
Agent-Class: com.artex.verifier.agent.Agent
Can-Retransform-Classes: true
Main-Class: com.artex.verifier.agent.Agent
'@ | Set-Content -Path $manifest -Encoding ascii
Push-Location (Join-Path $build 'classes')
& jar cfm (Join-Path $out 'verifier-agent.jar') $manifest .
Pop-Location

# 3b. minimal bootstrap jar: VerifierProbe ONLY, with package layout (see Agent.premain)
$bootRoot = Join-Path $build 'bootclasses'
$bootPkg = Join-Path $bootRoot 'com\artex\verifier\agent'
New-Item -ItemType Directory -Path $bootPkg -Force | Out-Null
Copy-Item (Join-Path $build 'classes\com\artex\verifier\agent\VerifierProbe.class') $bootPkg
Push-Location $bootRoot
& jar cf (Join-Path $out 'verifier-boot.jar') .
Pop-Location

# 4. smoke-test app
if (-not $SkipApp) {
    $appSrc = Join-Path $src 'testapp\TestApp.java'
    New-Item -ItemType Directory -Path (Join-Path $build 'appclasses') -Force | Out-Null
    & javac -encoding UTF-8 --release 8 -d (Join-Path $build 'appclasses') $appSrc
    if ($LASTEXITCODE -ne 0) { throw 'javac testapp failed' }
    $appManifest = Join-Path $build 'APP.MF'
    "Main-Class: TestApp`r`n" | Set-Content -Path $appManifest -Encoding ascii
    Push-Location (Join-Path $build 'appclasses')
    & jar cfm (Join-Path $out 'testapp.jar') $appManifest .
    Pop-Location
}

Get-ChildItem $out | Select-Object Name, Length
Write-Output 'BUILD OK'
