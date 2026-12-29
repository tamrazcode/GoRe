# Windows x64, PowerShell 5.1+, Rust MSVC, Tauri CLI 2
param([string]$Tauri='tauri',[string]$Key="$env:LOCALAPPDATA\GoReSigning\release.key",[switch]$PackageOnly)
$ErrorActionPreference='Stop'
Set-Location -LiteralPath $PSScriptRoot
$target=Join-Path $PSScriptRoot 'target'
if((Test-Path $target) -and ((Get-Item -LiteralPath $target).Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Invalid target directory'}
$env:CARGO_TARGET_DIR=$target
$env:CARGO_INCREMENTAL='0'
$cfg=Get-Content tauri.conf.json -Raw | ConvertFrom-Json
$v=$cfg.version
if(!(Test-Path -LiteralPath $Key)){throw 'Set -Key to your Tauri signing key. Never commit it.'}
if((Get-Content -LiteralPath "$Key.pub" -Raw).Trim() -ne $cfg.plugins.updater.pubkey){throw 'Wrong public key'}
$env:TAURI_SIGNING_PRIVATE_KEY=$Key
if(!$env:TAURI_SIGNING_PRIVATE_KEY_PASSWORD){$env:TAURI_SIGNING_PRIVATE_KEY_PASSWORD=''}
try{
 if(!(Test-Path dist/sing-box.exe)){
  $archive=Join-Path $target 'core.zip'
  New-Item -ItemType Directory -Force $target,dist | Out-Null
  Invoke-WebRequest 'https://github.com/Leadaxe/sing-box-lx/releases/download/v1.14.11-lx.62/sing-box-1.14.11-lx.62-windows-amd64.zip' -OutFile $archive
  if((Get-FileHash $archive).Hash -ne 'a4ed08af83c293c1c2b6a735a89030f81a023461f6108538e17ccd64b6ffe900'){throw 'Invalid sing-box checksum'}
  Expand-Archive $archive "$target/core" -Force
  Copy-Item "$target/core/sing-box-1.14.11-lx.62-windows-amd64/*" dist -Force
 }
 if(!(Test-Path dist/wgcf.exe)){Invoke-WebRequest 'https://github.com/ViRb3/wgcf/releases/download/v2.3.1/wgcf_2.3.1_windows_amd64.exe' -OutFile dist/wgcf.exe}
 if((Get-FileHash dist/wgcf.exe).Hash -ne 'e222fd9443d7cb3264d825a3e86967797fc9c938507c5d93e3cc21e4aed11dcc'){throw 'Invalid wgcf checksum'}
 if(!(Test-Path dist/wgcf-LICENSE)){Invoke-WebRequest 'https://raw.githubusercontent.com/ViRb3/wgcf/v2.3.1/LICENSE' -OutFile dist/wgcf-LICENSE}
 if(!(Test-Path dist/xray.exe)){
  $archive=Join-Path $target 'xray.zip'
  New-Item -ItemType Directory -Force $target,dist | Out-Null
  Invoke-WebRequest 'https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-windows-64.zip' -OutFile $archive
  if((Get-FileHash $archive).Hash -ne '1262522266337b824f07beb8e1375786b437683b3890105469088f8e17e0a69d'){throw 'Invalid Xray checksum'}
  Expand-Archive $archive "$target\xray" -Force
  Copy-Item "$target/xray/xray.exe" dist -Force
 }
 if(!(Test-Path dist/xray-LICENSE)){Invoke-WebRequest 'https://raw.githubusercontent.com/XTLS/Xray-core/v26.11.9/LICENSE' -OutFile dist/xray-LICENSE}
 if(!$PackageOnly){
  cargo test --release --locked -- --test-threads=1
  if($LASTEXITCODE){throw 'Tests failed'}
  & $Tauri build --ci --bundles nsis -- --locked
  if($LASTEXITCODE){throw 'Build failed'}
 }
 $name="GoRe_$($v)_x64-setup.exe"
 $exe=Join-Path $target "release/bundle/nsis/$name"
 $sig=(Get-Content -LiteralPath "$exe.sig" -Raw).Trim()
 if(!$sig){throw 'Missing signature'}
 New-Item -ItemType Directory -Force release | Out-Null
 Copy-Item -LiteralPath $exe,"$exe.sig" -Destination release -Force
 Copy-Item -LiteralPath "$target/release/gore.exe" -Destination dist/GoRe.exe -Force
 $url="https://github.com/tamrazcode/GoRe/releases/download/v$v/$name"
 $json=@{version=$v;url=$url;signature=$sig;notes="GoRe $v";pub_date=[DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')} | ConvertTo-Json
 [IO.File]::WriteAllText((Join-Path $PSScriptRoot 'release/latest.json'),$json,(New-Object System.Text.UTF8Encoding($false)))
 Get-FileHash "release/$name"
}finally{
 if((Test-Path -LiteralPath $target) -and ((Resolve-Path -LiteralPath $target).Path -eq (Join-Path $PSScriptRoot 'target')) -and !((Get-Item -LiteralPath $target).Attributes -band [IO.FileAttributes]::ReparsePoint)){
  cargo clean --target-dir $target
  if($LASTEXITCODE){throw 'Cargo cleanup failed'}
 }
}

