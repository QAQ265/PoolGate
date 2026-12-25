# 打包 PoolGate 主控 EXE（目录式）。
#
#   .\build-exe.ps1            完整构建（PyInstaller + 生成配置）
#   .\build-exe.ps1 -ConfigOnly  只重新生成 dist 里的配置（改了配置不用重打包时用）
#
# 产物：dist\PoolGate\PoolGate.exe（+ _internal 依赖目录）
# 双击 PoolGate.exe 即可：自动拉起 Trae/WorkBuddy/签到三个后端、打开面板，
# 关掉窗口时后台进程会被 Windows Job Object 连带清掉。
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $root

if ($args -notcontains '-ConfigOnly') {
    Write-Host '[1/2] PyInstaller 构建……'
    python -B -m PyInstaller --noconfirm --clean `
        --distpath "$root\dist" --workpath "$root\build" "$root\poolgate.spec"
    if ($LASTEXITCODE -ne 0) { throw "PyInstaller 构建失败（退出码 $LASTEXITCODE）" }
} else {
    Write-Host '[1/2] 跳过构建（只生成配置）'
}

Write-Host '[2/2] 生成 dist 配置……'
python -B "$root\tools_make_dist_config.py"
if ($LASTEXITCODE -ne 0) { throw "生成 dist 配置失败（退出码 $LASTEXITCODE）" }

Write-Host ''
Write-Host '完成。产物：'
Get-ChildItem "$root\dist\PoolGate" | Select-Object Mode, Length, Name | Format-Table -AutoSize
Write-Host "双击 $root\dist\PoolGate\PoolGate.exe 即可使用。"