<#
Build a patched Capstone 5.0.6 shared library (BTST, $FF branches and ignored immediate high bytes) from the pinned
upstream commit, into a new project-local directory. Never touches an installed Capstone or any existing DLL.

  pwsh -NoProfile -File build-capstone-btst.ps1 -Source <capstone git checkout> -OutDir <new dir> [-Cmake <cmake.exe>]

-Source must be a clean git checkout (repository root) whose HEAD is exactly the 5.0.6 tag
commit accf4df62f1fba6f92cae692985d27063552601c; anything else is rejected, including plain
source trees, because only the commit hash verifies the content. The build uses `git archive`
of that commit (no .git, no working-tree files), so the checkout is never modified. -OutDir
must be empty or absent and must not be, or lie inside, -Source (or contain it), after
resolving links. All of this is checked before anything is written. Needs MSVC x64, CMake
(PATH or -Cmake), Ninja and git.

Result: <OutDir>/capstone/ (the Python bindings from the checkout with lib/capstone.dll replaced
by the patched build) and <OutDir>/capstone.dll.sha256. Use it with PYTHONPATH=<OutDir>.
-ExpectedCommit and -ValidateOnly exist for tests of the checks above.
#>
param(
    [Parameter(Mandatory)][string]$Source,
    [Parameter(Mandatory)][string]$OutDir,
    [string]$Cmake = 'cmake',
    [string]$ExpectedCommit = 'accf4df62f1fba6f92cae692985d27063552601c',
    [switch]$ValidateOnly
)
$ErrorActionPreference = 'Stop'
$Patches = @('capstone-5.0.6-btst.patch', 'capstone-5.0.6-branch-ff.patch', 'capstone-5.0.6-imm-high-byte.patch')

# Full path with every existing component's links/junctions resolved; the tail may not exist yet.
function Get-RealPath([string]$Path) {
    $full = [IO.Path]::GetFullPath($Path)
    $root = [IO.Path]::GetPathRoot($full)
    $current = $root
    foreach ($part in $full.Substring($root.Length).Split([char[]]@('\', '/'), [StringSplitOptions]::RemoveEmptyEntries)) {
        $next = Join-Path $current $part
        $item = Get-Item -LiteralPath $next -Force -ErrorAction SilentlyContinue
        if ($item -and $item.LinkTarget) {
            $target = $item.ResolveLinkTarget($true)
            if ($target) { $next = $target.FullName }
        }
        $current = $next
    }
    return [IO.Path]::GetFullPath($current)
}
function Test-Inside([string]$Path, [string]$Parent) {
    $p = $Path.TrimEnd('\', '/') + '\'
    $q = $Parent.TrimEnd('\', '/') + '\'
    return $p.StartsWith($q, [StringComparison]::OrdinalIgnoreCase)
}

if (-not (Test-Path -LiteralPath $Source -PathType Container)) { throw "Source '$Source' is not a directory" }
$realSource = Get-RealPath $Source
$realOut = Get-RealPath $OutDir
if ((Test-Inside $realOut $realSource) -or (Test-Inside $realSource $realOut)) {
    throw "OutDir '$realOut' equals, is inside, or contains Source '$realSource'"
}
if ((Test-Path -LiteralPath $realOut) -and (Get-ChildItem -LiteralPath $realOut -Force | Select-Object -First 1)) {
    throw "OutDir '$realOut' exists and is not empty; refusing to overwrite"
}

$top = git -C $realSource rev-parse --show-toplevel 2>$null
if ($LASTEXITCODE -or -not $top) { throw 'Source is not a git checkout; it cannot be verified as the pinned commit' }
if ((Get-RealPath $top) -ne $realSource) { throw "Source must be the repository root, not a subdirectory of '$top'" }
$head = (git -C $realSource rev-parse HEAD).Trim()
if ($head -ne $ExpectedCommit) { throw "Source HEAD $head is not the pinned commit $ExpectedCommit" }
if (git -C $realSource status --porcelain) { throw 'Source checkout is not clean' }
if ($ValidateOnly) { Write-Host 'Source and OutDir checks passed'; return }

New-Item -ItemType Directory -Force $realOut | Out-Null
$work = Join-Path $realOut 'work'
New-Item -ItemType Directory $work | Out-Null
$zip = Join-Path $work 'source.zip'
git -C $realSource archive --format=zip -o $zip $ExpectedCommit
if ($LASTEXITCODE) { throw 'git archive failed' }
$src = Join-Path $work 'source'
Expand-Archive -LiteralPath $zip -DestinationPath $src
# A throwaway repo in the extracted copy makes `git apply` treat the patch paths as relative to
# the copy's root, even when OutDir sits inside some other repository.
git -C $src init -q
if ($LASTEXITCODE) { throw 'git init failed' }
foreach ($name in $Patches) {
    $patch = Join-Path $PSScriptRoot $name
    git -C $src apply --check $patch
    if ($LASTEXITCODE) { throw "$name does not apply to the pinned source" }
    git -C $src apply $patch
    if ($LASTEXITCODE) { throw "git apply failed for $name" }
}

$vswhere = "${env:ProgramFiles(x86)}/Microsoft Visual Studio/Installer/vswhere.exe"
$vs = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (-not $vs) { throw 'MSVC toolchain not found' }
& (Join-Path $vs 'Common7/Tools/Launch-VsDevShell.ps1') -Arch amd64 -HostArch amd64 -SkipAutomaticLocation
$build = Join-Path $work 'build'
& $Cmake -S $src -B $build -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_C_COMPILER=cl -DBUILD_SHARED_LIBS=ON -DBUILD_STATIC_LIBS=OFF -DCAPSTONE_BUILD_TESTS=OFF -DCAPSTONE_BUILD_CSTOOL=OFF -DCAPSTONE_BUILD_CSTEST=OFF
if ($LASTEXITCODE) { exit $LASTEXITCODE }
& $Cmake --build $build -j 8
if ($LASTEXITCODE) { exit $LASTEXITCODE }

$pkg = Join-Path $realOut 'capstone'
Copy-Item (Join-Path $src 'bindings/python/capstone') $pkg -Recurse
New-Item -ItemType Directory -Force (Join-Path $pkg 'lib') | Out-Null
$dll = Get-ChildItem $build -Filter capstone.dll -Recurse | Select-Object -First 1
if (-not $dll) { throw 'capstone.dll was not produced' }
Copy-Item $dll.FullName (Join-Path $pkg 'lib/capstone.dll')
$hash = (Get-FileHash (Join-Path $pkg 'lib/capstone.dll') -Algorithm SHA256).Hash.ToLower()
"$hash  capstone/lib/capstone.dll" | Set-Content (Join-Path $realOut 'capstone.dll.sha256')
Write-Host "Built $pkg (sha256 $hash). Use: PYTHONPATH=$realOut"
