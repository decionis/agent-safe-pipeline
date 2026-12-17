param([Parameter(Mandatory)][string]$Version)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
if (!$env:WINGET_GITHUB_TOKEN) { throw 'WINGET_GITHUB_TOKEN is required for submission.' }
$tag = "decionis-cli-v$Version"
$name = "decionis-windows-x64-$Version.zip"
$root = Join-Path $env:RUNNER_TEMP 'winget-review'
New-Item -ItemType Directory $root, "$root/manifests" | Out-Null
$public = "https://github.com/decionis/agent-safe-pipeline/releases/download/$tag"
Invoke-WebRequest "$public/$name" -OutFile "$root/$name"
$hash = (Get-FileHash "$root/$name" -Algorithm SHA256).Hash
foreach ($file in 'Decionis.CLI.yaml', 'Decionis.CLI.installer.yaml', 'Decionis.CLI.locale.en-US.yaml') {
  Invoke-WebRequest "$public/$file" -OutFile "$root/manifests/$file"
}
$installer = Get-Content "$root/manifests/Decionis.CLI.installer.yaml" -Raw
if (!$installer.Contains("InstallerSha256: $hash") -or !$installer.Contains("InstallerUrl: $public/$name")) { throw 'Public WinGet installer identity mismatch.' }
$catalog = "https://raw.githubusercontent.com/microsoft/winget-pkgs/master/manifests/d/Decionis/CLI/$Version/Decionis.CLI.installer.yaml"
$indexed = Invoke-WebRequest $catalog -SkipHttpErrorCheck
if ($indexed.StatusCode -eq 200) {
  $manifest = if ($indexed.Content -is [byte[]]) { [Text.Encoding]::UTF8.GetString($indexed.Content) } else { [string]$indexed.Content }
  if (!$manifest.Contains($hash)) { throw 'WinGet has different bytes for this version.' }
  Write-Output "WinGet already indexes Decionis.CLI $Version."
  exit 0
}
if ($indexed.StatusCode -ne 404) { throw "WinGet catalog returned HTTP $($indexed.StatusCode)." }
$title = "Decionis.CLI version $Version"
$env:GH_TOKEN = $env:WINGET_GITHUB_TOKEN
$login = gh api user --jq .login
function Find-Submission {
  $pulls = gh pr list --repo microsoft/winget-pkgs --author $login --state open --search "Decionis.CLI $Version in:title" --json title,number | ConvertFrom-Json
  return ($pulls | Where-Object { $_.title -ceq $title } | Select-Object -First 1).number
}
$number = Find-Submission
if (!$number) {
  $tool = Join-Path $root 'wingetcreate.exe'
  Invoke-WebRequest 'https://github.com/microsoft/winget-create/releases/download/v1.28.1.0/wingetcreate.exe' -OutFile $tool
  if ((Get-FileHash $tool -Algorithm SHA256).Hash -ne '63D980BA79E97042395BD6EB5992C2DB9E01E9E7A8A22958A95C288F27310413') { throw 'Unexpected WingetCreate executable.' }
  & $tool submit --no-open --prtitle $title --token $env:WINGET_GITHUB_TOKEN "$root/manifests"
  # GitHub search indexes new PRs asynchronously. Submit only once.
  for ($attempt = 0; $attempt -lt 12 -and !$number; $attempt++) {
    Start-Sleep -Seconds 5
    $number = Find-Submission
  }
  if (!$number) { throw 'WinGet submitted the manifests but the PR is not visible in search yet. Use the Microsoft PR number to run the CLA check.' }
}
Write-Output "WinGet submission https://github.com/microsoft/winget-pkgs/pull/$number"
if ($env:GITHUB_OUTPUT) { "pull_number=$number" >> $env:GITHUB_OUTPUT }
