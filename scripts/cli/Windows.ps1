param([Parameter(Mandatory)][string]$Version, [switch]$Fixture)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$recipe = (Resolve-Path 'packaging/cli').Path
$output = Join-Path $PWD 'windows-output'
$work = Join-Path $env:RUNNER_TEMP 'cli-native'
New-Item -ItemType Directory -Force $work, $output | Out-Null
$name = "decionis-windows-x64-$Version.zip"
$zip = Join-Path $output $name
$tag = "decionis-cli-v$Version"
$assets = @()
if (!$Fixture) {
  $assets = @(gh api --paginate 'repos/decionis/agent-safe-pipeline/releases?per_page=100' --jq ".[] | select(.tag_name == `"$tag`") | .assets[].name")
}
if ($assets -contains $name) {
  gh release download $tag --repo decionis/agent-safe-pipeline --pattern $name --dir $output
} else {
  $archive = Join-Path $recipe 'decionis.tgz'
  if ($Fixture) {
    $archive = Join-Path $work 'fixture.tgz'
    Invoke-WebRequest 'https://registry.npmjs.org/decionis/-/decionis-0.1.0.tgz' -OutFile $archive
    $digest = [Convert]::ToBase64String([Security.Cryptography.SHA512]::HashData([IO.File]::ReadAllBytes($archive)))
    if ($digest -cne 'YRCIcJbT/TbiD993LO3IiSuNqczApufLccVk6T2cELLQOz8VDeGj2DtTSbuMlb36ZAfYAGEMsbzOWWxopZdMHw==') { throw 'Unexpected fixture bytes.' }
  }
  pnpm --filter decionis-cli-native-runtime install --frozen-lockfile --ignore-scripts
  $stage = Join-Path $work 'archive/decionis'
  New-Item -ItemType Directory -Force "$stage/bin" | Out-Null
  Push-Location "$recipe/runtime"
  try {
    # Read only the two named files from the reviewed npm distribution.
    tar -xzf $archive package/dist/index.js package/LICENSE
    Copy-Item package/LICENSE "$stage/LICENSE"
    $numeric = ($Version -split '-')[0] + '.0'
    bun build package/dist/index.js --compile --target=bun-windows-x64-baseline --packages=bundle --minify `
      --external '@decionis/policy-kernel/testing' --no-compile-autoload-dotenv --no-compile-autoload-bunfig `
      --no-compile-autoload-tsconfig --no-compile-autoload-package-json "--windows-version=$numeric" `
      '--windows-title=Decionis CLI' '--windows-publisher=Decionis' --outfile "$stage/bin/decionis.exe"
    Compress-Archive -Path $stage -DestinationPath $zip
  } finally { Pop-Location }
}
# Test the actual download layout in a new directory without a system Node on PATH.
$smoke = Join-Path $work 'smoke'
Expand-Archive $zip -DestinationPath $smoke
$exe = Join-Path $smoke 'decionis/bin/decionis.exe'
$savedPath = $env:Path
Push-Location $smoke
try {
  $env:Path = "$env:SystemRoot/system32"
  if ((& $exe --version).Trim() -cne $Version) { throw 'Wrong packaged CLI version.' }
  if ((& $exe --help | Out-String) -notmatch 'decionis') { throw 'CLI help failed.' }
  & $exe install --project windows-package-smoke
} finally { $env:Path = $savedPath; Pop-Location }
$sha = (Get-FileHash $zip -Algorithm SHA256).Hash
$manifests = Join-Path $output 'manifests'
New-Item -ItemType Directory -Force $manifests | Out-Null
Get-ChildItem "$recipe/winget/*.yaml" | ForEach-Object {
  (Get-Content $_.FullName -Raw).Replace('__VERSION__', $Version).Replace('__ZIP_SHA256__', $sha) |
    Set-Content (Join-Path $manifests $_.Name) -NoNewline -Encoding utf8NoBOM
}
[ordered]@{ version = $Version; archive = $name; sha256 = $sha; platform = 'win32-x64'; checks = @('--version', '--help', 'install --project windows-package-smoke') } |
  ConvertTo-Json | Set-Content "$output/windows-smoke-results.json" -Encoding utf8NoBOM
