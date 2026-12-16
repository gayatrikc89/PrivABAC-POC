param(
    [string]$Python = "python"
)

$ErrorActionPreference = "Stop"
$Root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$Snark = Join-Path $Root "snark"

function Assert-NativeSuccess {
    if ($LASTEXITCODE -ne 0) {
        throw "Native command failed with exit code $LASTEXITCODE"
    }
}

Push-Location $Root
try {
    & $Python -m pytest -q
    Assert-NativeSuccess

    Push-Location $Snark
    try {
        cargo fmt --all -- --check
        Assert-NativeSuccess
        cargo test --workspace --release
        Assert-NativeSuccess
        cargo run --release -p privabac-snark-cli -- fixtures --out ..\fixtures\snark
        Assert-NativeSuccess
    }
    finally {
        Pop-Location
    }

    & $Python tools\augment_snark_fixtures.py --fixtures fixtures\snark
    Assert-NativeSuccess

    foreach ($Circuit in @("match", "grant", "use", "release")) {
        $Artifact = Join-Path "artifacts\snark" $Circuit
        cargo run --manifest-path snark\Cargo.toml --release -p privabac-snark-cli -- `
            setup --circuit $Circuit --out $Artifact
        Assert-NativeSuccess
        cargo run --manifest-path snark\Cargo.toml --release -p privabac-snark-cli -- `
            prove --circuit $Circuit --fixture "fixtures\snark\${Circuit}_valid.json" `
            --pk "$Artifact\proving.key" --proof "$Artifact\proof.bin" `
            --public "$Artifact\public.json"
        Assert-NativeSuccess
        cargo run --manifest-path snark\Cargo.toml --release -p privabac-snark-cli -- `
            verify --circuit $Circuit --vk "$Artifact\verifying.key" `
            --proof "$Artifact\proof.bin" --public "$Artifact\public.json"
        Assert-NativeSuccess
    }

    & $Python -m privabac_poc.bench `
        --fixture fixtures\aa_income_tlsnotary_presentation.json `
        --profile profiles\aa_income_demo_profile.json `
        --mode raw-field --iterations 20 --out benchmarks\control_path.json
    Assert-NativeSuccess
    & $Python -m privabac_poc.vertical_slice `
        --iterations 20 --out benchmarks\controlled_vertical_slice.json
    Assert-NativeSuccess
    & (Join-Path $PSScriptRoot "run_snark_benchmarks.ps1") -Iterations 20
    & $Python tools\run_groth16_demo.py --out demo_groth16_output.json
    Assert-NativeSuccess
    & $Python tools\make_graphs.py
    Assert-NativeSuccess
}
finally {
    Pop-Location
}
