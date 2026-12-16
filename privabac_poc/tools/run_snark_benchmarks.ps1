param(
    [int]$Iterations = 20
)

$ErrorActionPreference = "Stop"
$Root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path

function Assert-NativeSuccess {
    if ($LASTEXITCODE -ne 0) {
        throw "Native command failed with exit code $LASTEXITCODE"
    }
}

Push-Location (Join-Path $Root "snark")
try {
    cargo build --workspace --release
    Assert-NativeSuccess
    cargo run --release -p privabac-snark-cli -- `
        bench --all --iters $Iterations --out ..\benchmarks\snark_groth16.json
    Assert-NativeSuccess
    Copy-Item ..\benchmarks\snark_groth16.json ..\benchmarks\snark_groth16_20.json -Force
}
finally {
    Pop-Location
}
