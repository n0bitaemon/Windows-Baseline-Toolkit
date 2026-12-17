#Requires -Version 5.1
<#
    Export-GpoBackup.ps1
    --------------------
    Dong goi MOT BO GPO HOAN CHINH, san sang import vao domain, cho dung role
    (mode) da chon: GPO baseline cua Microsoft + GPO delta cua to chuc.

    Vi sao can script nay: GPMC chi nhan GPO backup folder, KHONG nhan file
    .PolicyRules (dinh dang cua Policy Analyzer). Cac GPO cua Microsoft trong
    baseline_template\<goi>\GPOs\{GUID}\ VON DA la GPO backup; thieu duy nhat
    phan delta cua to chuc -> script nay tao no, roi gom CA HAI vao mot cho.

    KET QUA LA MOT "BACKUP STORE": mot thu muc duy nhat chua DU moi GPO can
    import cho role do, nen chi phai tro GPMC vao mot duong dan:
        - cac GPO baseline cua Microsoft thuoc role do, copy NGUYEN VEN tu
          baseline_template\<goi>\GPOs\ (byte-for-byte, khong sua gi)
        - GPO delta cua to chuc, build tu deltas\
        - manifest.xml sinh lai cho DUNG tap GPO co trong thu muc
          -> GPMC "Import Settings" liet ke day du, khong thieu cai nao
        - Import-AllGpos.ps1: import tat ca theo dung thu tu, trong 1 lenh

    Bo GPO cua tung role duoc chon bang DUNG logic cua ApplyBaselinev2.ps1
    (Get-GpoScope / Get-AutoModes / baseline.psd1), vi du:
        client-domain   : GPO cua Windows 11 + GPO dung chung (IE11)
        server-member   : bo GPO co ten chua "Domain Controller"
        server-dc       : bo GPO co ten chua "Member Server"
    -> bo GPO import vao domain GIONG bo GPO ApplyBaselinev2.ps1 ap o local.

    THU TU UU TIEN (giong thu tu ap local cua ApplyBaselinev2.ps1):
        baseline cua Microsoft truoc, delta cua to chuc sau (ghi de).
        Trong domain: link GPO delta voi Link Order 1 (uu tien CAO NHAT).

    CHI ho tro mode domain-joined: client-domain, server-member, server-dc.
    Cac mode *-nondomain khong co y nghia voi domain GPO (domain GPO chi toi
    may da join domain), nen bi tu choi.

    CAU TRUC SINH RA (<OutDir>\<goi>_<mode>\):
        manifest.xml                 danh muc backup cho GPMC (sinh lai)
        Import-AllGpos.ps1           import tat ca, dung thu tu
        BUILD-INFO.txt               nguon + payload + ket qua self-check
        {GUID-1}\ ... {GUID-n}\      GPO baseline cua Microsoft (copy nguyen ven)
        {GUID-delta}\                GPO delta, gom:
            Backup.xml / bkupInfo.xml
            DomainSysvol\GPO\Machine\registry.pol             <- tu delta *.txt
            DomainSysvol\GPO\User\registry.pol                <- neu delta co muc "User"
            DomainSysvol\GPO\Machine\microsoft\windows nt\SecEdit\GptTmpl.inf
                                                              <- tu delta *.inf
            DomainSysvol\GPO\Machine\microsoft\windows nt\Audit\audit.csv
                                                              <- tu delta *.csv

    AI TAO FILE NAO (chi trong GPO delta; GPO cua Microsoft la copy nguyen ven):
        registry.pol  : LGPO.exe /r /w  (cong cu CUA MICROSOFT, khong tu dung tay)
        GptTmpl.inf   : script nay merge cac file .inf (text INI, de kiem tra)
        audit.csv     : script nay merge cac file .csv
        Backup.xml    : script nay sinh, theo DUNG template nhung trong chinh
                        LGPO.exe va doi chieu voi Backup.xml that cua baseline
                        (cung thu tu element, cung 3 khoi GroupPolicyExtension)
        manifest.xml  : script nay sinh; moi muc <BackupInst> doc lai tu
                        bkupInfo.xml cua chinh GPO do

    QUY UOC GUID (theo dung cach Microsoft lam):
        ten thu muc backup = backup ID  = <ID> trong bkupInfo.xml / manifest.xml
                                        = tham so -BackupId cua Import-GPO
        <ID> trong Backup.xml           = GUID cua BAN THAN GPO (GPOGuid), la
                                          mot GUID KHAC
    (kiem chung: baseline_template\<goi>\Scripts\Tools\MapGuidsToGpoNames.ps1
     lay -BackupId tu TEN THU MUC chua backup.xml)

    SELF-CHECK: sau khi build, script chay "LGPO.exe /parse /m registry.pol"
    - tuc la de LGPO doc lai chinh file no vua ghi - roi so voi danh sach
    setting mong doi. Lech thi bao do.

    !!! BAT BUOC KIEM TRA TRUOC KHI DUNG THAT !!!
    Loi dinh dang Backup.xml KHONG bao loi khi import: GPMC bao thanh cong
    nhung AM THAM bo setting. Vi vay luon lam buoc nay trong domain test /
    tren mot GPO rac truoc:
        Import-GPO -BackupId '{GUID-delta}' -Path '<OutDir>\<goi>_<mode>' `
                   -TargetName 'TEST Delta' -CreateIfNeeded
        Get-GPOReport -Name 'TEST Delta' -ReportType Html -Path .\test.html
    Mo test.html, doi chieu TUNG setting voi exports\<goi>_<mode>_delta_report.txt
    (sinh boi ApplyBaselinev2.ps1 -Export). Chi khi khop het moi dung that.

    Tham so:
        -Baseline <ten thu muc>  goi trong baseline_template\ (bo qua menu)
        -Mode <mode>             client-domain | server-member | server-dc
        -Name <ten GPO>          ten hien thi cua GPO DELTA
                                 (mac dinh: "ORG Delta - <goi> <mode>")
        -Exclude <tu khoa,...>   bo cac GPO baseline co ten chua tu khoa
                                 (vd 'Credential Guard','BitLocker') - giong
                                 -Exclude cua ApplyBaselinev2.ps1
        -DeltaOnly               chi build GPO delta, KHONG copy GPO Microsoft
        -OutDir <thu muc>        mac dinh .\exports\gpo
        -All                     xuat moi to hop goi x mode domain
        -List                    chi liet ke (GPO theo role + delta), khong tao file

    Yeu cau: LGPO.exe trong .\LGPO\. KHONG can quyen Administrator.
    Script nay KHONG doc va KHONG sua policy cua may dang chay.
#>
[CmdletBinding()]
param(
    [string]$Baseline,
    [ValidateSet('client-domain', 'server-member', 'server-dc')]
    [string]$Mode,
    [string]$Name,
    [string]$OutDir,
    [string[]]$Exclude,
    [switch]$DeltaOnly,
    [switch]$All,
    [switch]$List
)

$ErrorActionPreference = 'Stop'

# ============================================================
# 1. Duong dan + hang so
# ============================================================
$ScriptRoot   = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
$LgpoExe      = Join-Path $ScriptRoot 'LGPO\LGPO.exe'
$BaselineRoot = Join-Path $ScriptRoot 'baseline_template'
$DeltaRoot    = Join-Path $ScriptRoot 'deltas'

# Chi mode domain-joined moi co nghia voi domain GPO
$DomainModes     = @('client-domain', 'server-member', 'server-dc')
$DeltaExtensions = @('.txt', '.inf', '.csv')

# Tat ca mode ApplyBaselinev2.ps1 biet - can cho baseline.psd1
$ModeKeys = @('client-domain', 'client-nondomain', 'server-member', 'server-nondomain', 'server-dc')

$ManifestNs = 'http://www.microsoft.com/GroupPolicy/GPOOperations/Manifest'

# Client Side Extension (CSE) GUID -> ghi vao MachineExtensionGuids cua Backup.xml.
# GUID dau moi nhom [] la CSE (quyet dinh client co xu ly setting hay khong),
# cac GUID sau la tool/snap-in (chi mang tinh thong tin).
# Lay tu Backup.xml that cua baseline va tu template trong LGPO.exe.
$CseRegistry = '[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}{D02B1F72-3407-48AE-BA88-E8213C6761F1}]'
$CseSecurity = '[{827D319E-6EAC-11D2-A4EA-00C04F79F83A}{803E14A0-B4FB-11D0-A0D0-00A0C90F574B}]'
$CseAudit    = '[{F3CCC681-B74C-4060-9F26-CD84525DCA2A}{0F3F3735-573D-9804-99E4-AB2A69BA5FD4}{803E14A0-B4FB-11D0-A0D0-00A0C90F574B}]'

# ============================================================
# 2. Ham dung chung
# ============================================================
function Format-Token([string]$s) {
    return ($s -replace '[\\/:*?"<>|\s]', '-')
}

# Ten GPO do nguoi dung nhap (-Name) di vao CDATA -> phai chong dong CDATA som
function Protect-Cdata([string]$s) {
    if ($null -eq $s) { return '' }
    return ($s -replace '\]\]>', ']]]]><![CDATA[>')
}

function Select-FromList {
    param([Parameter(Mandatory)][string]$Title, [Parameter(Mandatory)][string[]]$Items)
    Write-Host $Title -ForegroundColor Cyan
    for ($i = 0; $i -lt $Items.Count; $i++) {
        Write-Host ("  [{0}] {1}" -f ($i + 1), $Items[$i])
    }
    do {
        $sel = (Read-Host ("Select a number [1-{0}]" -f $Items.Count)).Trim()
        $ok = ($sel -match '^\d+$') -and ([int]$sel -ge 1) -and ([int]$sel -le $Items.Count)
        if (-not $ok) { Write-Host "    Invalid choice, please try again." -ForegroundColor Yellow }
    } until ($ok)
    return ([int]$sel - 1)
}

# Chay LGPO.exe, tra ve @{ Code; Out; Err }
function Invoke-Lgpo {
    param([Parameter(Mandatory)][string[]]$Arguments)
    $o = [IO.Path]::GetTempFileName()
    $e = [IO.Path]::GetTempFileName()
    $code = 1
    try {
        $argLine = ($Arguments | ForEach-Object { if ($_ -match '\s') { '"' + $_ + '"' } else { $_ } }) -join ' '
        $p = Start-Process -FilePath $LgpoExe -ArgumentList $argLine -NoNewWindow -Wait -PassThru `
                -RedirectStandardOutput $o -RedirectStandardError $e
        $code = $p.ExitCode
        return [pscustomobject]@{
            Code = $code
            Out  = (Get-Content -LiteralPath $o -Raw -ErrorAction SilentlyContinue)
            Err  = (Get-Content -LiteralPath $e -Raw -ErrorAction SilentlyContinue)
        }
    } finally {
        Remove-Item -LiteralPath $o, $e -Force -ErrorAction SilentlyContinue
    }
}

# Ghi text thuan UTF-8 KHONG BOM (dinh dang LGPO text, giong cac file delta *.txt)
function Write-PlainText([string]$Path, [string[]]$Lines) {
    $enc = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, (($Lines -join "`r`n") + "`r`n"), $enc)
}

# XML cua GPO backup: UTF-8 KHONG BOM, khong newline (giong file that)
function Write-XmlFile([string]$Path, [string]$Xml) {
    $enc = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $Xml, $enc)
}

# ============================================================
# 3. Phat hien goi baseline + delta
#    Get-DeltaFiles PHAI giong het logic trong ApplyBaselinev2.ps1, neu khong
#    GPO sinh ra se khac voi baseline tham chieu (.PolicyRules). Khi sua mot
#    ben, sua ca ben kia.
# ============================================================
function Get-BaselinePackages {
    $names = @()
    foreach ($root in @($BaselineRoot, $DeltaRoot)) {
        if (Test-Path -LiteralPath $root -PathType Container) {
            $names += @(Get-ChildItem -LiteralPath $root -Directory |
                        Where-Object { $_.Name -ne 'common' -and $DomainModes -notcontains $_.Name } |
                        ForEach-Object { $_.Name })
        }
    }
    return @($names | Sort-Object -Unique)
}

function New-DeltaRef([string]$Layer, [string]$Path) {
    $kind = switch ([IO.Path]::GetExtension($Path).ToLowerInvariant()) {
        '.txt' { 'text' } '.inf' { 'inf' } '.csv' { 'audit' } default { 'unknown' }
    }
    $disp = $Path
    if ($Path.StartsWith($ScriptRoot, [StringComparison]::OrdinalIgnoreCase)) {
        $disp = $Path.Substring($ScriptRoot.Length).TrimStart('\')
    }
    return [pscustomobject]@{ Layer = $Layer; Path = $Path; Kind = $kind; Display = $disp }
}

# Cac lop delta - KHONG co lop 'microsoft' (DeltaForNonDomainJoined) vi script
# nay chi lam mode domain-joined.
function Get-DeltaFiles([string]$PkgName, [string]$ModeKey) {
    $out = New-Object System.Collections.Generic.List[object]
    $layers = @(
        @{ L = 'common';                 D = (Join-Path $DeltaRoot 'common') },
        @{ L = $ModeKey;                 D = (Join-Path $DeltaRoot $ModeKey) },
        @{ L = "$PkgName\common";        D = (Join-Path (Join-Path $DeltaRoot $PkgName) 'common') },
        @{ L = "$PkgName\$ModeKey";      D = (Join-Path (Join-Path $DeltaRoot $PkgName) $ModeKey) }
    )
    foreach ($ly in $layers) {
        if (-not (Test-Path -LiteralPath $ly.D -PathType Container)) { continue }
        $files = @(Get-ChildItem -LiteralPath $ly.D -File |
                   Where-Object { $DeltaExtensions -contains $_.Extension.ToLowerInvariant() } |
                   Sort-Object Name)
        foreach ($f in $files) { $out.Add((New-DeltaRef $ly.L $f.FullName)) }
    }
    return $out.ToArray()
}

# ============================================================
# 3b. Phat hien GPO cua Microsoft va chon bo GPO cho tung role
#     TOAN BO phan nay PHAI giong het ApplyBaselinev2.ps1, neu khong bo GPO
#     import vao domain se khac bo GPO ap o local. Sua mot ben -> sua ca hai.
# ============================================================

# Ten GPO doc tu Backup.xml (fallback bkupInfo.xml)
function Get-GpoDisplayName([string]$GpoDir) {
    $backup = Join-Path $GpoDir 'Backup.xml'
    if (Test-Path -LiteralPath $backup -PathType Leaf) {
        try {
            $x = [xml](Get-Content -LiteralPath $backup -Raw)
            $n = $x.GroupPolicyBackupScheme.GroupPolicyObject.GroupPolicyCoreSettings.DisplayName.InnerText
            if ($n) { return $n.Trim() }
        } catch { }
    }
    $info = Join-Path $GpoDir 'bkupInfo.xml'
    if (Test-Path -LiteralPath $info -PathType Leaf) {
        try {
            $x = [xml](Get-Content -LiteralPath $info -Raw)
            $n = $x.BackupInst.GPODisplayName.InnerText
            if ($n) { return $n.Trim() }
        } catch { }
    }
    return $null
}

# Phan loai 1 GPO theo ten:
#   Server : ten chua "Member Server" / "Domain Controller", hoac chi nhac toi Server
#   Client : chi nhac toi Windows 10/11
#   Shared : khong nhac toi OS nao (IE11) hoac nhac ca hai
function Get-GpoScope([string]$Name) {
    if ($Name -match 'Member Server|Domain Controller') { return 'Server' }
    $isServer = $Name -match '\bServer\b'
    $isClient = $Name -match '\bWindows 1\d\b'
    if ($isServer -and -not $isClient) { return 'Server' }
    if ($isClient -and -not $isServer) { return 'Client' }
    return 'Shared'
}

# Tat ca GPO backup trong 1 goi (quet de quy, bo trung theo GUID thu muc)
function Get-BaselineGpos([string]$Dir) {
    $seen = @{}
    $out = New-Object System.Collections.Generic.List[object]
    $files = @(Get-ChildItem -LiteralPath $Dir -Recurse -File -Filter 'backup.xml' -ErrorAction SilentlyContinue |
               Sort-Object FullName)
    foreach ($f in $files) {
        $g = $f.Directory
        if ($g.Name -notmatch '^\{[0-9A-Fa-f\-]{36}\}$') { continue }
        $k = $g.Name.ToUpperInvariant()
        if ($seen.ContainsKey($k)) { continue }
        $seen[$k] = $true
        $name = Get-GpoDisplayName $g.FullName
        if (-not $name) { $name = $g.Name }
        $out.Add([pscustomobject]@{ Name = $name; Guid = $g.Name; Path = $g.FullName; Scope = (Get-GpoScope $name) })
    }
    return @($out | Sort-Object Name)
}

# Suy ra mode tu ten GPO
function Get-AutoModes($Gpos) {
    $modes  = [ordered]@{}
    $client = @($Gpos | Where-Object { $_.Scope -eq 'Client' })
    $server = @($Gpos | Where-Object { $_.Scope -eq 'Server' })
    $shared = @($Gpos | Where-Object { $_.Scope -eq 'Shared' })

    if ($client.Count -gt 0) {
        $set = @(($client + $shared) | Sort-Object Name)
        $modes['client-domain']    = $set
        $modes['client-nondomain'] = $set
    }
    if ($server.Count -gt 0) {
        if (@($server | Where-Object { $_.Name -match 'Member Server' }).Count -gt 0) {
            $set = @((@($server | Where-Object { $_.Name -notmatch 'Domain Controller' }) + $shared) | Sort-Object Name)
            $modes['server-member']    = $set
            $modes['server-nondomain'] = $set
        }
        if (@($server | Where-Object { $_.Name -match 'Domain Controller' }).Count -gt 0) {
            $modes['server-dc'] = @((@($server | Where-Object { $_.Name -notmatch 'Member Server' }) + $shared) | Sort-Object Name)
        }
    }
    return $modes
}

# Mode khai bao tay trong baseline.psd1 (cho goi dat ten khac thuong)
function Get-OverrideModes($Gpos, [string]$File) {
    $data = Import-PowerShellDataFile -LiteralPath $File
    if (-not $data.ContainsKey('Modes')) { throw "$File : missing 'Modes' table" }
    foreach ($k in $data.Modes.Keys) {
        if ($ModeKeys -notcontains $k) { throw ("{0} : unknown mode '{1}' (valid: {2})" -f $File, $k, ($ModeKeys -join ', ')) }
    }
    $modes = [ordered]@{}
    foreach ($m in $ModeKeys) {
        if (-not $data.Modes.ContainsKey($m)) { continue }
        $set = @()
        foreach ($n in @($data.Modes[$m])) {
            $g = $Gpos | Where-Object { $_.Name -eq $n } | Select-Object -First 1
            if (-not $g) { throw ("{0} : GPO '{1}' (mode {2}) not found in this package" -f $File, $n, $m) }
            $set += $g
        }
        $modes[$m] = @($set | Sort-Object Name)
    }
    return $modes
}

# -> @{ Modes; Source; Error }  (Modes rong neu goi khong co baseline_template)
function Get-PackageGpoModes([string]$PkgName) {
    $dir = Join-Path $BaselineRoot $PkgName
    if (-not (Test-Path -LiteralPath $dir -PathType Container)) {
        return [pscustomobject]@{ Modes = [ordered]@{}; Source = 'none'; Error = 'no baseline_template folder for this package' }
    }
    $gpos = @(Get-BaselineGpos $dir)
    if ($gpos.Count -eq 0) {
        return [pscustomobject]@{ Modes = [ordered]@{}; Source = 'none'; Error = 'no GPO backup found under this package' }
    }
    $override = Join-Path $dir 'baseline.psd1'
    try {
        if (Test-Path -LiteralPath $override -PathType Leaf) {
            return [pscustomobject]@{ Modes = (Get-OverrideModes $gpos $override); Source = 'baseline.psd1'; Error = $null }
        }
        return [pscustomobject]@{ Modes = (Get-AutoModes $gpos); Source = 'auto-detected'; Error = $null }
    } catch {
        return [pscustomobject]@{ Modes = [ordered]@{}; Source = 'error'; Error = $_.Exception.Message }
    }
}

# Ap -Exclude vao danh sach GPO -> @{ Gpos; Excluded; Unmatched }
function Split-GposByExclude {
    param($Gpos, [string[]]$Keywords)
    if (-not $Keywords -or $Keywords.Count -eq 0) {
        return [pscustomobject]@{ Gpos = @($Gpos); Excluded = @(); Unmatched = @() }
    }
    $kept = @(); $gone = @()
    foreach ($g in @($Gpos)) {
        $n = $g.Name
        if (@($Keywords | Where-Object { $n -like "*$_*" }).Count -gt 0) { $gone += $g.Name } else { $kept += $g }
    }
    $unmatched = @($Keywords | Where-Object {
        $kw = $_
        @(@($Gpos) | Where-Object { $_.Name -like "*$kw*" }).Count -eq 0
    })
    return [pscustomobject]@{ Gpos = $kept; Excluded = $gone; Unmatched = $unmatched }
}

# ============================================================
# 4. Doc / gop cac file delta
# ============================================================

# LGPO text: moi muc 4 dong (Configuration / Key / Value / Action)
function Read-LgpoTextRecords([string]$Path) {
    $lines = @(Get-Content -LiteralPath $Path |
               Where-Object { $_.Trim() -ne '' -and -not $_.TrimStart().StartsWith(';') })
    if ($lines.Count % 4 -ne 0) {
        throw ("{0}: LGPO text entries must have 4 lines each; found {1} non-comment lines" -f $Path, $lines.Count)
    }
    $recs = New-Object System.Collections.Generic.List[object]
    for ($i = 0; $i -lt $lines.Count; $i += 4) {
        $recs.Add([pscustomobject]@{
            Config = $lines[$i].Trim()
            Key    = $lines[$i + 1].Trim()
            Value  = $lines[$i + 2].Trim()
            Action = $lines[$i + 3].Trim()
        })
    }
    return $recs.ToArray()
}

# Gop nhieu file LGPO text; muc trung (Config|Key|Value) thi file SAU thang.
# Tra ve @{ Machine; User; Unsupported }
function Merge-LgpoText($TextDeltas) {
    $map = [ordered]@{}
    $unsupported = New-Object System.Collections.Generic.List[string]
    foreach ($d in $TextDeltas) {
        foreach ($r in (Read-LgpoTextRecords $d.Path)) {
            if ($r.Config -ne 'Computer' -and $r.Config -ne 'User') {
                $unsupported.Add(("{0}: configuration '{1}' (MLGPO) is local-only, skipped" -f $d.Display, $r.Config))
                continue
            }
            if ($r.Action -eq 'CLEAR' -or $r.Action -eq 'DELETEKEYS') {
                $unsupported.Add(("{0}: action '{1}' on {2} cannot be represented in registry.pol, skipped" -f `
                    $d.Display, $r.Action, $r.Key))
                continue
            }
            $id = ('{0}|{1}|{2}' -f $r.Config, $r.Key, $r.Value).ToLowerInvariant()
            $map[$id] = $r
        }
    }
    $all = @($map.Values)
    return [pscustomobject]@{
        Machine     = @($all | Where-Object { $_.Config -eq 'Computer' })
        User        = @($all | Where-Object { $_.Config -eq 'User' })
        Unsupported = $unsupported.ToArray()
    }
}

function ConvertTo-LgpoTextLines($Records) {
    $lines = New-Object System.Collections.Generic.List[string]
    foreach ($r in $Records) {
        $lines.Add($r.Config); $lines.Add($r.Key); $lines.Add($r.Value); $lines.Add($r.Action)
        $lines.Add('')
    }
    return $lines.ToArray()
}

# Security template: gop theo section, key trung thi file SAU thang.
# Giong semantics khi LGPO /s ap lan luot tung file.
function Merge-InfFiles($InfDeltas) {
    $sections = [ordered]@{}           # section -> ordered{ keyLower -> 'Key = Value' }
    $skip = @('unicode', 'version', 'profile description')
    foreach ($d in $InfDeltas) {
        $section = $null
        foreach ($raw in @(Get-Content -LiteralPath $d.Path)) {
            $l = $raw.Trim()
            if ($l -eq '' -or $l.StartsWith(';')) { continue }
            if ($l -match '^\[(.+)\]$') { $section = $Matches[1].Trim(); continue }
            if (-not $section -or $skip -contains $section.ToLowerInvariant()) { continue }
            if (-not $sections.Contains($section)) { $sections[$section] = [ordered]@{} }

            $eq = $l.IndexOf('=')
            if ($eq -ge 0) {
                $k = $l.Substring(0, $eq).Trim()
                $v = $l.Substring($eq + 1).Trim()
                # Giu dung quy uoc khoang trang cua Microsoft: [Registry Values]
                # viet sat "key=type,data" (ca 32/32 dong trong GptTmpl.inf cua
                # baseline), con [System Access] / [Privilege Rights] viet
                # "key = value". INI parser cua Windows cat khoang trang nen ca
                # hai deu doc duoc, nhung bam sat dinh dang cua Microsoft cho chac.
                $fmt = if ($section -eq 'Registry Values') { '{0}={1}' } else { '{0} = {1}' }
                $sections[$section][$k.ToLowerInvariant()] = ($fmt -f $k, $v)
            } else {
                $sections[$section][$l.ToLowerInvariant()] = $l
            }
        }
    }
    if ($sections.Count -eq 0) { return $null }

    $out = New-Object System.Collections.Generic.List[string]
    $out.Add('[Unicode]'); $out.Add('Unicode=yes')
    foreach ($s in $sections.Keys) {
        $out.Add(('[{0}]' -f $s))
        foreach ($line in $sections[$s].Values) { $out.Add($line) }
    }
    $out.Add('[Version]'); $out.Add('signature="$CHICAGO$"'); $out.Add('Revision=1')
    return $out.ToArray()
}

# Advanced audit: gop theo "Subcategory GUID", dong trung thi file SAU thang.
function Merge-AuditCsv($CsvDeltas) {
    $header = $null
    $rows = [ordered]@{}
    foreach ($d in $CsvDeltas) {
        $lines = @(Get-Content -LiteralPath $d.Path | Where-Object { $_.Trim() -ne '' })
        if ($lines.Count -eq 0) { continue }
        if (-not $header) { $header = $lines[0] }
        $parsed = @(Import-Csv -LiteralPath $d.Path)
        if ($parsed.Count -gt 0 -and -not ($parsed[0].PSObject.Properties.Name -contains 'Subcategory GUID')) {
            throw ("{0}: not an audit.csv (missing 'Subcategory GUID' column)" -f $d.Display)
        }
        for ($i = 1; $i -lt $lines.Count; $i++) {
            $cols = $lines[$i].Split(',')
            $guid = if ($cols.Count -ge 4) { $cols[3].Trim().ToLowerInvariant() } else { $lines[$i] }
            $rows[$guid] = $lines[$i]
        }
    }
    if (-not $header -or $rows.Count -eq 0) { return $null }
    return @($header) + @($rows.Values)
}

# ============================================================
# 5. Sinh Backup.xml / bkupInfo.xml / manifest.xml
#    Cau truc lay tu template nhung trong LGPO.exe, da doi chieu voi
#    Backup.xml that cua baseline: cung thu tu element trong
#    GroupPolicyCoreSettings (ID, Domain, SecurityDescriptor, DisplayName,
#    Options, UserVersionNumber, MachineVersionNumber, MachineExtensionGuids,
#    UserExtensionGuids, WMIFilter) va cung 3 khoi GroupPolicyExtension.
# ============================================================

# Security descriptor dang hex, sinh tu SDDL chi dung SID well-known ->
# khong phu thuoc domain nao. GPMC "Import Settings" khong ap SD nay (SD chi
# dung cho Restore), nhung schema cua Backup.xml van yeu cau co.
function New-GpoSecurityDescriptorHex {
    $sddl = 'O:BAG:BAD:PAI(A;CI;LCRPLORC;;;AU)(A;CI;LCRPLORC;;;ED)' +
            '(A;CI;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;CI;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)'
    $sd = New-Object System.Security.AccessControl.RawSecurityDescriptor($sddl)
    $bytes = New-Object byte[] $sd.BinaryLength
    $sd.GetBinaryForm($bytes, 0)
    return (($bytes | ForEach-Object { $_.ToString('x2') }) -join ' ')
}

function New-BackupXml {
    param(
        [Parameter(Mandatory)][string]$GpoGuid,
        [Parameter(Mandatory)][string]$DisplayName,
        [Parameter(Mandatory)][string]$Domain,
        [Parameter(Mandatory)][bool]$HasMachineRegistry,
        [Parameter(Mandatory)][bool]$HasUserRegistry,
        [Parameter(Mandatory)][bool]$HasSecurity,
        [Parameter(Mandatory)][bool]$HasAudit
    )
    $sdHex = New-GpoSecurityDescriptorHex

    # --- MachineExtensionGuids: chi khai bao CSE co payload, sap xep tang dan ---
    $cses = @()
    if ($HasMachineRegistry -or $HasUserRegistry) { $cses += $CseRegistry }
    if ($HasSecurity)                             { $cses += $CseSecurity }
    if ($HasAudit)                                { $cses += $CseAudit }
    $machineExt = ($cses | Sort-Object) -join ''

    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('<?xml version="1.0" encoding="utf-8"?>')
    [void]$sb.Append('<!-- Generated by Export-GpoBackup.ps1 -->')
    [void]$sb.Append('<GroupPolicyBackupScheme bkp:version="2.0" bkp:type="GroupPolicyBackupTemplate"')
    [void]$sb.Append(' xmlns:bkp="http://www.microsoft.com/GroupPolicy/GPOOperations"')
    [void]$sb.Append(' xmlns="http://www.microsoft.com/GroupPolicy/GPOOperations">')
    [void]$sb.Append('<GroupPolicyObject><SecurityGroups/><FilePaths/><GroupPolicyCoreSettings>')
    [void]$sb.Append(('<ID><![CDATA[{0}]]></ID>' -f $GpoGuid))
    [void]$sb.Append(('<Domain><![CDATA[{0}]]></Domain>' -f (Protect-Cdata $Domain)))
    [void]$sb.Append(('<SecurityDescriptor>{0}</SecurityDescriptor>' -f $sdHex))
    [void]$sb.Append(('<DisplayName><![CDATA[{0}]]></DisplayName>' -f (Protect-Cdata $DisplayName)))
    [void]$sb.Append('<Options><![CDATA[0]]></Options>')
    [void]$sb.Append('<UserVersionNumber><![CDATA[0]]></UserVersionNumber>')
    [void]$sb.Append('<MachineVersionNumber><![CDATA[1]]></MachineVersionNumber>')
    [void]$sb.Append(('<MachineExtensionGuids><![CDATA[{0}]]></MachineExtensionGuids>' -f $machineExt))
    [void]$sb.Append('<UserExtensionGuids/><WMIFilter/></GroupPolicyCoreSettings>')

    # --- Registry extension ---
    if ($HasMachineRegistry -or $HasUserRegistry) {
        [void]$sb.Append('<GroupPolicyExtension bkp:ID="{35378EAC-683F-11D2-A89A-00C04FBBCFA2}" bkp:DescName="Registry">')
        if ($HasMachineRegistry) {
            [void]$sb.Append('<FSObjectFile bkp:Path="%GPO_MACH_FSPATH%\registry.pol"' +
                             ' bkp:Location="DomainSysvol\GPO\Machine\registry.pol"/>')
        }
        if ($HasUserRegistry) {
            [void]$sb.Append('<FSObjectFile bkp:Path="%GPO_USER_FSPATH%\registry.pol"' +
                             ' bkp:Location="DomainSysvol\GPO\User\registry.pol"/>')
        }
        [void]$sb.Append('</GroupPolicyExtension>')
    }

    # --- Security extension (GptTmpl.inf) ---
    if ($HasSecurity) {
        [void]$sb.Append('<GroupPolicyExtension bkp:ID="{827D319E-6EAC-11D2-A4EA-00C04F79F83A}" bkp:DescName="Security">')
        [void]$sb.Append('<FSObjectFile bkp:Path="%GPO_MACH_FSPATH%\microsoft\windows nt\SecEdit\GptTmpl.inf"' +
                         ' bkp:ReEvaluateFunction="SecurityValidateSettings"' +
                         ' bkp:Location="DomainSysvol\GPO\Machine\microsoft\windows nt\SecEdit\GptTmpl.inf"/>')
        [void]$sb.Append('</GroupPolicyExtension>')
    }

    # --- audit.csv: GPMC/LGPO dat trong khoi "Unknown Extension" ---
    if ($HasAudit) {
        [void]$sb.Append('<GroupPolicyExtension bkp:ID="{F15C46CD-82A0-4C2D-A210-5D0D3182A418}" bkp:DescName="Unknown Extension">')
        foreach ($d in @('Microsoft', 'Microsoft\Windows NT', 'Microsoft\Windows NT\Audit')) {
            [void]$sb.Append(('<FSObjectDir bkp:Path="%GPO_MACH_FSPATH%\{0}" bkp:Location="DomainSysvol\GPO\Machine\{0}"/>' -f $d))
        }
        [void]$sb.Append('<FSObjectFile bkp:Path="%GPO_MACH_FSPATH%\Microsoft\Windows NT\Audit\audit.csv"' +
                         ' bkp:Location="DomainSysvol\GPO\Machine\Microsoft\Windows NT\Audit\audit.csv"/>')
        [void]$sb.Append('</GroupPolicyExtension>')
    }

    [void]$sb.Append('</GroupPolicyObject></GroupPolicyBackupScheme>')
    return $sb.ToString()
}

# Thu tu truong trong <BackupInst>, dung het sau nhu file that cua Microsoft
$BackupInstFields = @('GPOGuid', 'GPODomain', 'GPODomainGuid', 'GPODomainController',
                      'BackupTime', 'ID', 'Comment', 'GPODisplayName')

function New-BackupInst {
    param(
        [Parameter(Mandatory)][string]$GpoGuid, [Parameter(Mandatory)][string]$BackupId,
        [Parameter(Mandatory)][string]$DisplayName, [Parameter(Mandatory)][string]$TimeStamp,
        [Parameter(Mandatory)][hashtable]$DomainInfo, [string]$Comment = ''
    )
    return [pscustomobject][ordered]@{
        GPOGuid             = $GpoGuid
        GPODomain           = [string]$DomainInfo['GPODomain']
        GPODomainGuid       = [string]$DomainInfo['GPODomainGuid']
        GPODomainController = [string]$DomainInfo['GPODomainController']
        BackupTime          = $TimeStamp
        ID                  = $BackupId
        Comment             = $Comment
        GPODisplayName      = $DisplayName
    }
}

# Doc bkupInfo.xml cua mot backup CO SAN -> object <BackupInst>.
# <ID> LUON lay theo TEN THU MUC: do la gia tri Import-GPO -BackupId can, va
# cung la cach MapGuidsToGpoNames.ps1 cua Microsoft xac dinh backup id.
function Read-BackupInst([string]$GpoDir) {
    $id   = Split-Path $GpoDir -Leaf
    $vals = [ordered]@{
        GPOGuid             = $id
        GPODomain           = 'placeholder.local'
        GPODomainGuid       = '{00000000-0000-0000-0000-000000000000}'
        GPODomainController = 'none'
        BackupTime          = (Get-Date).ToString('yyyy-MM-ddTHH:mm:ss')
        ID                  = $id
        Comment             = ''
        GPODisplayName      = ''
    }
    $f = Join-Path $GpoDir 'bkupInfo.xml'
    if (Test-Path -LiteralPath $f -PathType Leaf) {
        try {
            $x = [xml](Get-Content -LiteralPath $f -Raw)
            foreach ($k in $BackupInstFields) {
                # local-name() -> khong phu thuoc namespace/prefix cua file
                $n = $x.DocumentElement.SelectSingleNode("*[local-name()='$k']")
                if ($n) { $vals[$k] = [string]$n.InnerText }
            }
        } catch { }
    }
    if (-not $vals['GPODisplayName']) {
        $nm = Get-GpoDisplayName $GpoDir
        $vals['GPODisplayName'] = if ($nm) { $nm } else { $id }
    }
    $vals['ID'] = $id          # ten thu muc la nguon su that
    return [pscustomobject]$vals
}

function ConvertTo-BackupInstXml {
    param([Parameter(Mandatory)]$Inst, [switch]$WithNamespace)
    $sb = New-Object System.Text.StringBuilder
    if ($WithNamespace) {
        [void]$sb.Append(('<BackupInst xmlns="{0}">' -f $ManifestNs))
    } else {
        [void]$sb.Append('<BackupInst>')
    }
    foreach ($k in $BackupInstFields) {
        [void]$sb.Append(('<{0}><![CDATA[{1}]]></{0}>' -f $k, (Protect-Cdata ([string]$Inst.$k))))
    }
    [void]$sb.Append('</BackupInst>')
    return $sb.ToString()
}

# manifest.xml: mot dong, UTF-8 khong BOM, khong XML declaration - giong het
# manifest.xml that cua baseline. GPMC "Import Settings" doc file nay de liet
# ke cac backup co trong thu muc, nen no PHAI phu dung tap {GUID} co mat.
# Sap xep BackupTime giam dan cho giong file do GPMC sinh ra. Thu tu nay chi
# la hien thi: thu tu IMPORT nam trong Import-AllGpos.ps1.
function New-ManifestXml($Insts) {
    $sorted = @($Insts | Sort-Object -Property BackupTime -Descending)
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append(('<Backups xmlns="{0}" xmlns:mfst="{0}" mfst:version="1.0">' -f $ManifestNs))
    foreach ($i in $sorted) { [void]$sb.Append((ConvertTo-BackupInstXml $i)) }
    [void]$sb.Append('</Backups>')
    return $sb.ToString()
}

# ============================================================
# 5b. Sinh Import-AllGpos.ps1 trong thu muc xuat
# ============================================================
function New-ImportScript {
    param(
        [Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$PkgName,
        [Parameter(Mandatory)][string]$ModeKey, [Parameter(Mandatory)][string]$TimeStamp,
        [Parameter(Mandatory)]$Entries        # @{ Id; Name; Kind } theo dung thu tu import
    )
    $lines = New-Object System.Collections.Generic.List[string]
    $lines.Add('#Requires -Version 5.1')
    $lines.Add('<#')
    $lines.Add('    Import-AllGpos.ps1   ** FILE SINH TU DONG boi Export-GpoBackup.ps1 **')
    $lines.Add('    Package   : ' + $PkgName)
    $lines.Add('    Role/mode : ' + $ModeKey)
    $lines.Add('    Generated : ' + $TimeStamp)
    $lines.Add('')
    $lines.Add('    Import TAT CA GPO trong thu muc nay vao domain hien tai.')
    $lines.Add('    Chay tren may co RSAT Group Policy, bang tai khoan tao duoc GPO.')
    $lines.Add('')
    $lines.Add('    THU TU: baseline cua Microsoft truoc, GPO delta CUOI CUNG.')
    $lines.Add('    Import-GPO KHONG link GPO. Sau khi import, link vao OU va dat GPO')
    $lines.Add('    delta o Link Order 1 (uu tien CAO NHAT) de no ghi de baseline -')
    $lines.Add('    giong thu tu ApplyBaselinev2.ps1 ap o local.')
    $lines.Add('')
    $lines.Add('    LUON chay -WhatIf truoc, va thu trong domain test truoc khi dung that.')
    $lines.Add('#>')
    $lines.Add('[CmdletBinding(SupportsShouldProcess = $true)]')
    $lines.Add('param([string]$Prefix = '''')')
    $lines.Add('')
    $lines.Add('$ErrorActionPreference = ''Stop''')
    $lines.Add('Import-Module GroupPolicy -ErrorAction Stop')
    $lines.Add('')
    $lines.Add('$here = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }')
    $lines.Add('')
    $lines.Add('$Gpos = @(')
    foreach ($e in $Entries) {
        $lines.Add(("    [pscustomobject]@{{ Id = '{0}'; Kind = '{1}'; Name = '{2}' }}" -f `
                    $e.Id, $e.Kind, ($e.Name -replace "'", "''")))
    }
    $lines.Add(')')
    $lines.Add('')
    $lines.Add('Write-Host ("Importing {0} GPO(s) from {1}" -f $Gpos.Count, $here) -ForegroundColor Cyan')
    $lines.Add('$failed = New-Object System.Collections.Generic.List[string]')
    $lines.Add('$done   = New-Object System.Collections.Generic.List[string]')
    $lines.Add('')
    $lines.Add('foreach ($g in $Gpos) {')
    $lines.Add('    $target = $Prefix + $g.Name')
    $lines.Add('    Write-Host ("  [{0,-8}] {1}" -f $g.Kind, $target) -ForegroundColor Cyan')
    $lines.Add('    if (-not $PSCmdlet.ShouldProcess($target, ("Import-GPO -BackupId " + $g.Id))) { continue }')
    $lines.Add('    try {')
    $lines.Add('        Import-GPO -BackupId $g.Id -Path $here -TargetName $target -CreateIfNeeded | Out-Null')
    $lines.Add('        $done.Add($target)')
    $lines.Add('    } catch {')
    $lines.Add('        Write-Host ("      FAILED: " + $_.Exception.Message) -ForegroundColor Red')
    $lines.Add('        $failed.Add($target)')
    $lines.Add('    }')
    $lines.Add('}')
    $lines.Add('')
    $lines.Add('Write-Host ""')
    $lines.Add('Write-Host ("Imported {0} GPO(s), {1} failed." -f $done.Count, $failed.Count) `')
    $lines.Add('    -ForegroundColor $(if ($failed.Count) { ''Red'' } else { ''Green'' })')
    $lines.Add('foreach ($f in $failed) { Write-Host ("  failed: " + $f) -ForegroundColor Red }')
    $lines.Add('')
    $lines.Add('if ($done.Count -gt 0) {')
    $lines.Add('    Write-Host ""')
    $lines.Add('    Write-Host "NEXT: link the GPOs to the target OU." -ForegroundColor Cyan')
    $lines.Add('    Write-Host "      The delta GPO must have Link Order 1 (highest precedence):"')
    foreach ($e in @($Entries | Where-Object { $_.Kind -eq 'delta' })) {
        $lines.Add(('    Write-Host "        {0}"' -f ($e.Name -replace '"', '""')))
    }
    $lines.Add('}')
    $lines.Add('')
    $lines.Add('if ($failed.Count -gt 0) { exit 1 }')
    $lines.Add('exit 0')
    Write-PlainText $Path $lines.ToArray()
}

# ============================================================
# 6. Build 1 to hop goi x mode -> mot backup store hoan chinh
# ============================================================
function New-GpoBackupStore {
    param(
        [Parameter(Mandatory)][string]$PkgName, [Parameter(Mandatory)][string]$ModeKey,
        [Parameter(Mandatory)][string]$GpoName, [Parameter(Mandatory)][string]$Dir,
        $TemplateGpos, [string[]]$ExcludedNames, [string]$ModeSource, [string]$ModeError
    )

    $deltas   = @(Get-DeltaFiles $PkgName $ModeKey)
    $templates = @($TemplateGpos)

    if ($deltas.Count -eq 0 -and $templates.Count -eq 0) {
        Write-Host ("  [SKIP] {0} / {1}: no delta files and no baseline GPO for this role" -f $PkgName, $ModeKey) -ForegroundColor Yellow
        return $null
    }

    Write-Host ""
    Write-Host ("---- {0} / {1} ----" -f $PkgName, $ModeKey) -ForegroundColor Cyan

    if ($templates.Count -gt 0) {
        Write-Host ("       baseline GPOs for this role ({0}, source: {1}):" -f $templates.Count, $ModeSource) -ForegroundColor DarkCyan
        foreach ($g in $templates) { Write-Host ("         + {0}" -f $g.Name) -ForegroundColor DarkCyan }
    } elseif ($ModeError) {
        Write-Host ("       no baseline GPO copied: {0}" -f $ModeError) -ForegroundColor Yellow
    }
    foreach ($n in @($ExcludedNames)) { Write-Host ("         - {0}  (excluded)" -f $n) -ForegroundColor DarkGray }

    if ($deltas.Count -gt 0) {
        Write-Host ("       delta files ({0}, apply order - later wins):" -f $deltas.Count) -ForegroundColor DarkCyan
        foreach ($d in $deltas) { Write-Host ("         [{0}] {1}" -f $d.Layer, $d.Display) -ForegroundColor DarkCyan }
    } else {
        Write-Host "       no delta files - the store will contain baseline GPOs only" -ForegroundColor Yellow
    }

    # --- thu muc dich ---
    $root = Join-Path $Dir ('{0}_{1}' -f (Format-Token $PkgName), (Format-Token $ModeKey))
    if (Test-Path -LiteralPath $root) { Remove-Item -LiteralPath $root -Recurse -Force }
    New-Item -ItemType Directory -Path $root -Force | Out-Null

    $stamp  = (Get-Date).ToString('yyyy-MM-ddTHH:mm:ss')
    $notes  = New-Object System.Collections.Generic.List[string]
    $checks = New-Object System.Collections.Generic.List[string]
    $insts  = New-Object System.Collections.Generic.List[object]
    $entries = New-Object System.Collections.Generic.List[object]

    # ------------------------------------------------------------
    # 6a. Copy NGUYEN VEN cac GPO baseline cua Microsoft
    # ------------------------------------------------------------
    foreach ($g in $templates) {
        $dest = Join-Path $root $g.Guid
        Copy-Item -LiteralPath $g.Path -Destination $dest -Recurse -Force
        $inst = Read-BackupInst $dest
        $insts.Add($inst)
        $entries.Add([pscustomobject]@{ Id = $g.Guid; Name = $inst.GPODisplayName; Kind = 'baseline' })
    }
    if ($templates.Count -gt 0) {
        Write-Host ("       copied {0} baseline GPO folder(s) verbatim" -f $templates.Count) -ForegroundColor Green
    }

    # Domain cua store: lay theo cac GPO Microsoft de ca thu muc dong nhat.
    # Gia tri nay chi la metadata; "Import Settings" / Import-GPO KHONG dung no
    # (chi Restore moi doi hoi dung domain).
    $domainInfo = @{
        GPODomain           = 'placeholder.local'
        GPODomainGuid       = '{00000000-0000-0000-0000-000000000000}'
        GPODomainController = 'none'
    }
    if ($insts.Count -gt 0) {
        $domainInfo['GPODomain']           = [string]$insts[0].GPODomain
        $domainInfo['GPODomainGuid']       = [string]$insts[0].GPODomainGuid
        $domainInfo['GPODomainController'] = [string]$insts[0].GPODomainController
    }

    # ------------------------------------------------------------
    # 6b. Build GPO delta
    # ------------------------------------------------------------
    $deltaGuid = $null
    $hasMach = $false; $hasUser = $false; $hasSec = $false; $hasAud = $false

    if ($deltas.Count -gt 0) {
        $txt = @($deltas | Where-Object { $_.Kind -eq 'text' })
        $inf = @($deltas | Where-Object { $_.Kind -eq 'inf' })
        $csv = @($deltas | Where-Object { $_.Kind -eq 'audit' })

        # ten thu muc = backup ID (tham so -BackupId); GPOGuid la GUID khac
        $backupId = '{' + ([guid]::NewGuid().ToString().ToUpperInvariant()) + '}'
        $gpoGuid  = '{' + ([guid]::NewGuid().ToString().ToUpperInvariant()) + '}'
        $bak      = Join-Path $root $backupId
        $machDir  = Join-Path $bak 'DomainSysvol\GPO\Machine'
        $userDir  = Join-Path $bak 'DomainSysvol\GPO\User'
        $secDir   = Join-Path $machDir 'microsoft\windows nt\SecEdit'
        $audDir   = Join-Path $machDir 'microsoft\windows nt\Audit'
        foreach ($d in @($machDir, $userDir)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }

        # --- registry.pol qua LGPO.exe /r /w ---
        if ($txt.Count -gt 0) {
            $merged = Merge-LgpoText $txt
            foreach ($u in $merged.Unsupported) { $notes.Add("UNSUPPORTED: $u") }

            foreach ($side in @(
                @{ Recs = $merged.Machine; Pol = (Join-Path $machDir 'registry.pol'); Label = 'Machine'; Switch = '/m' },
                @{ Recs = $merged.User;    Pol = (Join-Path $userDir 'registry.pol'); Label = 'User';    Switch = '/u' })) {

                if (@($side.Recs).Count -eq 0) { continue }
                $tmpTxt = Join-Path $env:TEMP ("lgpo_build_" + [guid]::NewGuid().ToString('N') + ".txt")
                try {
                    Write-PlainText $tmpTxt (ConvertTo-LgpoTextLines $side.Recs)
                    $r = Invoke-Lgpo -Arguments @('/r', $tmpTxt, '/w', $side.Pol)
                    if ($r.Code -ne 0 -or -not (Test-Path -LiteralPath $side.Pol)) {
                        throw ("LGPO /r /w failed for {0} (exit {1}): {2}" -f $side.Label, $r.Code, ($r.Err + $r.Out))
                    }
                    Write-Host ("       built delta {0}\registry.pol  ({1} setting(s))" -f $side.Label, @($side.Recs).Count) -ForegroundColor Green
                    if ($side.Label -eq 'Machine') { $hasMach = $true } else { $hasUser = $true }

                    # --- SELF-CHECK: de LGPO doc lai chinh file no vua ghi ---
                    # /parse phai la directive dau tien; /q de khong in header.
                    $p = Invoke-Lgpo -Arguments @('/parse', '/q', $side.Switch, $side.Pol)
                    if ($p.Code -ne 0) {
                        $checks.Add(("{0}: /parse failed (exit {1})" -f $side.Label, $p.Code))
                    } else {
                        $back = @()
                        $plines = @(($p.Out -split "`r?`n") |
                                    Where-Object { $_.Trim() -ne '' -and -not $_.TrimStart().StartsWith(';') })
                        for ($i = 0; ($i + 4) -le $plines.Count; $i += 4) {
                            $back += ('{0}|{1}|{2}' -f $plines[$i].Trim(), $plines[$i+1].Trim(), $plines[$i+2].Trim()).ToLowerInvariant()
                        }
                        $want = @($side.Recs | ForEach-Object { ('{0}|{1}|{2}' -f $_.Config, $_.Key, $_.Value).ToLowerInvariant() })
                        $missing = @($want | Where-Object { $back -notcontains $_ })
                        $extra   = @($back | Where-Object { $want -notcontains $_ })
                        if ($missing.Count -eq 0 -and $extra.Count -eq 0) {
                            $checks.Add(("{0}: OK - {1}/{1} settings read back by LGPO /parse" -f $side.Label, $want.Count))
                            Write-Host ("       self-check {0}: OK ({1} settings)" -f $side.Label, $want.Count) -ForegroundColor Green
                        } else {
                            $checks.Add(("{0}: MISMATCH - {1} missing, {2} unexpected" -f $side.Label, $missing.Count, $extra.Count))
                            foreach ($m in $missing) { $checks.Add("    missing:    $m") }
                            foreach ($m in $extra)   { $checks.Add("    unexpected: $m") }
                            Write-Host ("       self-check {0}: MISMATCH ({1} missing, {2} unexpected)" -f `
                                $side.Label, $missing.Count, $extra.Count) -ForegroundColor Red
                        }
                    }
                } finally {
                    Remove-Item -LiteralPath $tmpTxt -Force -ErrorAction SilentlyContinue
                }
            }
        }

        # --- GptTmpl.inf ---
        if ($inf.Count -gt 0) {
            $infLines = Merge-InfFiles $inf
            if ($infLines) {
                New-Item -ItemType Directory -Path $secDir -Force | Out-Null
                # Unicode (UTF-16LE + BOM), giong dinh dang .inf cua Microsoft
                Set-Content -LiteralPath (Join-Path $secDir 'GptTmpl.inf') -Value $infLines -Encoding Unicode
                $hasSec = $true
                $n = @($infLines | Where-Object { $_ -match '=' -and $_ -notmatch '^\[' }).Count
                Write-Host ("       built delta GptTmpl.inf  ({0} line(s))" -f $n) -ForegroundColor Green
            }
        }

        # --- audit.csv ---
        if ($csv.Count -gt 0) {
            $csvLines = Merge-AuditCsv $csv
            if ($csvLines) {
                New-Item -ItemType Directory -Path $audDir -Force | Out-Null
                Write-PlainText (Join-Path $audDir 'audit.csv') $csvLines
                $hasAud = $true
                Write-Host ("       built delta audit.csv  ({0} row(s))" -f ($csvLines.Count - 1)) -ForegroundColor Green
            }
        }

        if ($hasMach -or $hasUser -or $hasSec -or $hasAud) {
            # LGPO /r khong tao file rong -> xoa thu muc User neu khong dung
            if (-not $hasUser) { Remove-Item -LiteralPath $userDir -Recurse -Force -ErrorAction SilentlyContinue }

            Write-XmlFile (Join-Path $bak 'Backup.xml') `
                (New-BackupXml -GpoGuid $gpoGuid -DisplayName $GpoName -Domain $domainInfo['GPODomain'] `
                               -HasMachineRegistry $hasMach -HasUserRegistry $hasUser `
                               -HasSecurity $hasSec -HasAudit $hasAud)
            $deltaInst = New-BackupInst -GpoGuid $gpoGuid -BackupId $backupId -DisplayName $GpoName `
                                        -TimeStamp $stamp -DomainInfo $domainInfo `
                                        -Comment 'Delta GPO built by Export-GpoBackup.ps1'
            Write-XmlFile (Join-Path $bak 'bkupInfo.xml') (ConvertTo-BackupInstXml $deltaInst -WithNamespace)
            Write-Host "       built delta Backup.xml + bkupInfo.xml" -ForegroundColor Green

            $insts.Add($deltaInst)
            $entries.Add([pscustomobject]@{ Id = $backupId; Name = $GpoName; Kind = 'delta' })
            $deltaGuid = $backupId
        } else {
            Write-Host "       delta files produced no settings - delta GPO not created" -ForegroundColor Yellow
            $notes.Add('Delta files were found but produced no usable settings; no delta GPO was created.')
            Remove-Item -LiteralPath $bak -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    if ($entries.Count -eq 0) {
        Write-Host ("  [SKIP] {0} / {1}: nothing to export" -f $PkgName, $ModeKey) -ForegroundColor Yellow
        Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
        return $null
    }

    # ------------------------------------------------------------
    # 6c. manifest.xml + Import-AllGpos.ps1
    # ------------------------------------------------------------
    Write-XmlFile (Join-Path $root 'manifest.xml') (New-ManifestXml $insts)
    Write-Host ("       built manifest.xml  ({0} backup(s) listed)" -f $insts.Count) -ForegroundColor Green

    New-ImportScript -Path (Join-Path $root 'Import-AllGpos.ps1') -PkgName $PkgName -ModeKey $ModeKey `
                     -TimeStamp $stamp -Entries $entries.ToArray()
    Write-Host "       built Import-AllGpos.ps1" -ForegroundColor Green

    # ------------------------------------------------------------
    # 6d. BUILD-INFO.txt
    # ------------------------------------------------------------
    $info = New-Object System.Collections.Generic.List[string]
    $info.Add('=' * 70)
    $info.Add(' GPO BACKUP STORE - BUILD INFO')
    $info.Add('=' * 70)
    $info.Add(' Package        : ' + $PkgName)
    $info.Add(' Role / mode    : ' + $ModeKey)
    $info.Add(' GPO set source : ' + $ModeSource)
    $info.Add(' Generated      : ' + $stamp)
    $info.Add('')
    $info.Add(' IMPORT ORDER (baseline first, delta LAST):')
    foreach ($e in $entries) {
        $info.Add(('   {0,-8}  {1}  {2}' -f $e.Kind, $e.Id, $e.Name))
    }
    if ($ExcludedNames -and @($ExcludedNames).Count -gt 0) {
        $info.Add('')
        $info.Add(' EXCLUDED baseline GPOs (-Exclude), NOT in this folder:')
        foreach ($n in @($ExcludedNames)) { $info.Add('   - ' + $n) }
    }
    if ($templates.Count -eq 0 -and $ModeError) {
        $info.Add('')
        $info.Add(' NO baseline GPO was copied: ' + $ModeError)
    }
    $info.Add('')
    $info.Add(' Baseline GPO folders are copied VERBATIM from')
    $info.Add(('   baseline_template\{0}\GPOs\' -f $PkgName))
    $info.Add(' and are not modified in any way.')
    $info.Add('')
    if ($deltas.Count -gt 0) {
        $info.Add(' Delta source files, in apply order (later wins):')
        foreach ($d in $deltas) { $info.Add(('   [{0}] {1}' -f $d.Layer, $d.Display)) }
    } else {
        $info.Add(' No delta files for this package/mode - baseline GPOs only.')
    }
    $info.Add('')
    if ($deltaGuid) {
        $info.Add(' Delta GPO payload written:')
        if ($hasMach) { $info.Add('   DomainSysvol\GPO\Machine\registry.pol') }
        if ($hasUser) { $info.Add('   DomainSysvol\GPO\User\registry.pol') }
        if ($hasSec)  { $info.Add('   DomainSysvol\GPO\Machine\microsoft\windows nt\SecEdit\GptTmpl.inf') }
        if ($hasAud)  { $info.Add('   DomainSysvol\GPO\Machine\microsoft\windows nt\Audit\audit.csv') }
        $info.Add('')
        $info.Add(' SELF-CHECK (LGPO.exe /parse reading back its own registry.pol):')
        if ($checks.Count -eq 0) { $info.Add('   (no registry payload)') }
        foreach ($c in $checks) { $info.Add('   ' + $c) }
    }
    if ($notes.Count -gt 0) {
        $info.Add('')
        $info.Add(' NOTES:')
        foreach ($n in $notes) { $info.Add('   ' + $n) }
    }
    $info.Add('')
    $info.Add('=' * 70)
    $info.Add(' HOW TO IMPORT')
    $info.Add('=' * 70)
    $info.Add(' Option A - this folder, one command (needs RSAT Group Policy):')
    $info.Add('   .\Import-AllGpos.ps1 -WhatIf      # see what it would do')
    $info.Add('   .\Import-AllGpos.ps1')
    $info.Add('')
    $info.Add(' Option B - GPMC GUI, one GPO at a time:')
    $info.Add('   right-click a GPO -> Import Settings -> backup location = this folder')
    $info.Add('   (manifest.xml in this folder lists exactly the backups above)')
    $info.Add('')
    $info.Add(' AFTER importing, link the GPOs to the target OU. The delta GPO must')
    $info.Add(' have Link Order 1 (highest precedence) so it overrides the baseline,')
    $info.Add(' matching the order ApplyBaselinev2.ps1 uses locally.')
    if ($deltaGuid) {
        $info.Add('')
        $info.Add('=' * 70)
        $info.Add(' BEFORE USING THIS IN PRODUCTION - acceptance test on the DELTA GPO:')
        $info.Add('=' * 70)
        $info.Add(("   Import-GPO -BackupId '{0}' -Path '{1}' ``" -f $deltaGuid, $root))
        $info.Add("              -TargetName 'TEST Delta' -CreateIfNeeded")
        $info.Add("   Get-GPOReport -Name 'TEST Delta' -ReportType Html -Path .\test.html")
        $info.Add('')
        $info.Add(' Open test.html and confirm EVERY expected setting is present.')
        $info.Add(' Cross-check against the reference produced by:')
        $info.Add(("   .\ApplyBaselinev2.ps1 -Export -Baseline {0} -Mode {1}" -f $PkgName, $ModeKey))
        $info.Add(' A wrong Backup.xml does NOT raise an error - it silently drops settings.')
        $info.Add(' The baseline GPO folders need no such test: they are Microsoft''s own')
        $info.Add(' files, copied byte-for-byte.')
    }
    Write-PlainText (Join-Path $root 'BUILD-INFO.txt') $info.ToArray()

    $bad = @($checks | Where-Object { $_ -match 'MISMATCH|failed' }).Count -gt 0
    return [pscustomobject]@{
        Package       = $PkgName
        Mode          = $ModeKey
        GpoName       = $GpoName
        Root          = $root
        DeltaGuid     = $deltaGuid
        TemplateCount = $templates.Count
        TotalCount    = $entries.Count
        HasProblem    = $bad
    }
}

# ============================================================
# 7. Main
# ============================================================
$packages = @(Get-BaselinePackages)
if ($packages.Count -eq 0) {
    Write-Host "[ERROR] No baseline package folders found under baseline_template\ or deltas\" -ForegroundColor Red
    exit 1
}

# Mode cua tung goi - doc 1 lan, dung lai
$PkgModes = @{}
foreach ($p in $packages) { $PkgModes[$p] = Get-PackageGpoModes $p }

if ($List) {
    Write-Host "======================================================================"
    Write-Host " BASELINE GPOs + DELTA FILES PER PACKAGE / DOMAIN ROLE"
    Write-Host "======================================================================"
    foreach ($p in $packages) {
        $pm = $PkgModes[$p]
        Write-Host ""
        Write-Host (" {0}   (GPO set: {1})" -f $p, $pm.Source) -ForegroundColor Cyan
        if ($pm.Error) { Write-Host ("   [!] {0}" -f $pm.Error) -ForegroundColor Yellow }
        foreach ($m in $DomainModes) {
            $gp = if ($pm.Modes.Contains($m)) { @($pm.Modes[$m]) } else { @() }
            $d  = @(Get-DeltaFiles $p $m)
            if ($gp.Count -eq 0 -and $d.Count -eq 0) {
                Write-Host ("   {0,-15} -" -f $m) -ForegroundColor DarkGray
                continue
            }
            Write-Host ("   {0,-15} {1} baseline GPO(s) + {2} delta file(s)" -f $m, $gp.Count, $d.Count) -ForegroundColor Green
            foreach ($g in $gp) { Write-Host ("       GPO    {0}" -f $g.Name) -ForegroundColor DarkCyan }
            foreach ($f in $d)  { Write-Host ("       delta  [{0}] {1}" -f $f.Layer, $f.Display) -ForegroundColor DarkCyan }
        }
    }
    Write-Host ""
    Write-Host "Modes *-nondomain are not listed: a domain GPO only reaches domain-joined machines."
    exit 0
}

if (-not (Test-Path -LiteralPath $LgpoExe)) {
    Write-Host "[ERROR] LGPO.exe not found at: $LgpoExe" -ForegroundColor Red
    Write-Host "        It builds registry.pol; this script will not hand-write that format." -ForegroundColor Red
    exit 1
}

$ExportDir = if ($OutDir) {
    if ([IO.Path]::IsPathRooted($OutDir)) { $OutDir } else { Join-Path $ScriptRoot $OutDir }
} else {
    Join-Path $ScriptRoot 'exports\gpo'
}
New-Item -ItemType Directory -Path $ExportDir -Force | Out-Null

# --- chon cac cap (goi, mode) ---
$pairs = New-Object System.Collections.Generic.List[object]
if ($All) {
    foreach ($p in $packages) {
        if ($Baseline -and $p -ne $Baseline) { continue }
        foreach ($m in $DomainModes) {
            if ($Mode -and $m -ne $Mode) { continue }
            $hasGpo   = $PkgModes[$p].Modes.Contains($m)
            $hasDelta = @(Get-DeltaFiles $p $m).Count -gt 0
            if (-not $hasGpo -and -not $hasDelta) { continue }
            $pairs.Add([pscustomobject]@{ Pkg = $p; Mode = $m })
        }
    }
    if ($pairs.Count -eq 0) {
        Write-Host "[ERROR] No package/role combination matched." -ForegroundColor Red
        Write-Host "        Run with -List to see what is available." -ForegroundColor Red
        exit 1
    }
} else {
    $pkg = $Baseline
    if (-not $pkg) {
        $pkg = $packages[(Select-FromList -Title "Baseline package:" -Items $packages)]
    } elseif ($packages -notcontains $pkg) {
        Write-Host "[ERROR] Package '$pkg' not found. Available: $($packages -join ', ')" -ForegroundColor Red
        exit 1
    }
    $md = $Mode
    if (-not $md) {
        $pm = $PkgModes[$pkg]
        $items = @($DomainModes | ForEach-Object {
            $gp = if ($pm.Modes.Contains($_)) { @($pm.Modes[$_]).Count } else { 0 }
            '{0,-15} {1} baseline GPO(s) + {2} delta file(s)' -f $_, $gp, @(Get-DeltaFiles $pkg $_).Count })
        $md = $DomainModes[(Select-FromList -Title "Role / mode (domain-joined only):" -Items $items)]
    }
    $pairs.Add([pscustomobject]@{ Pkg = $pkg; Mode = $md })
}

Write-Host ""
Write-Host "======================================================================"
Write-Host " BUILD GPO BACKUP STORE (baseline GPOs + delta, importable into a domain)"
Write-Host "======================================================================"
Write-Host ("  output folder = {0}" -f $ExportDir)
Write-Host  "  baseline GPOs = copied verbatim from baseline_template\<package>\GPOs"
Write-Host  "  delta GPO     = registry.pol built by LGPO.exe /r /w, verified with /parse"
Write-Host  "  nothing on this machine is read or changed"
if ($DeltaOnly) { Write-Host "  -DeltaOnly: baseline GPOs will NOT be copied" -ForegroundColor Yellow }

$results  = New-Object System.Collections.Generic.List[object]
$warnings = New-Object System.Collections.Generic.List[string]

foreach ($pair in $pairs) {
    $pm = $PkgModes[$pair.Pkg]

    # --- bo GPO baseline cua role nay ---
    $tpl = @()
    $excluded = @()
    $modeError = $pm.Error
    if ($DeltaOnly) {
        $modeError = '-DeltaOnly was specified'
    } elseif ($pm.Modes.Contains($pair.Mode)) {
        $split = Split-GposByExclude -Gpos @($pm.Modes[$pair.Mode]) -Keywords $Exclude
        $tpl      = @($split.Gpos)
        $excluded = @($split.Excluded)
        foreach ($u in @($split.Unmatched)) {
            $warnings.Add(("{0} / {1}: -Exclude keyword '{2}' matches no GPO of this role." -f $pair.Pkg, $pair.Mode, $u))
        }
        if ($tpl.Count -eq 0) {
            $modeError = 'all baseline GPOs of this role were removed by -Exclude'
            $warnings.Add(("{0} / {1}: {2}" -f $pair.Pkg, $pair.Mode, $modeError))
        }
    } elseif (-not $modeError) {
        $modeError = ("this package has no GPO set for role '{0}' (available: {1})" -f `
                      $pair.Mode, (@($pm.Modes.Keys) -join ', '))
        $warnings.Add(("{0} / {1}: {2}" -f $pair.Pkg, $pair.Mode, $modeError))
    }

    $gpoName = if ($Name -and $pairs.Count -eq 1) { $Name }
               else { 'ORG Delta - {0} {1}' -f $pair.Pkg, $pair.Mode }

    $r = New-GpoBackupStore -PkgName $pair.Pkg -ModeKey $pair.Mode -GpoName $gpoName -Dir $ExportDir `
                            -TemplateGpos $tpl -ExcludedNames $excluded `
                            -ModeSource $pm.Source -ModeError $modeError
    if ($r) { $results.Add($r) }
}

Write-Host ""
Write-Host "======================================================================"
Write-Host (" DONE - built {0} GPO backup store(s)" -f $results.Count)
Write-Host "======================================================================"
foreach ($r in $results) {
    $flag = if ($r.HasProblem) { '  [SELF-CHECK PROBLEM - read BUILD-INFO.txt]' } else { '' }
    Write-Host ("  {0}" -f $r.Root) -ForegroundColor $(if ($r.HasProblem) { 'Red' } else { 'Gray' })
    Write-Host ("      {0} baseline GPO(s) + {1} delta GPO = {2} importable GPO(s){3}" -f `
        $r.TemplateCount, $(if ($r.DeltaGuid) { 1 } else { 0 }), $r.TotalCount, $flag) `
        -ForegroundColor $(if ($r.HasProblem) { 'Red' } else { 'DarkGray' })
}

if ($warnings.Count -gt 0) {
    Write-Host ""
    Write-Host "WARNINGS" -ForegroundColor Yellow
    foreach ($w in $warnings) { Write-Host ("  - {0}" -f $w) -ForegroundColor Yellow }
}

if ($results.Count -gt 0) {
    Write-Host ""
    Write-Host "NEXT STEPS" -ForegroundColor Cyan
    Write-Host "  1. Copy the folder to a machine with RSAT Group Policy, then:"
    foreach ($r in $results) {
        Write-Host ("       cd '{0}' ; .\Import-AllGpos.ps1 -WhatIf   # then without -WhatIf" -f $r.Root)
    }
    Write-Host "     (or in GPMC: right-click a GPO -> Import Settings -> point at the folder)"
    Write-Host "  2. ACCEPTANCE TEST the DELTA GPO in a test domain / throwaway GPO FIRST:"
    foreach ($r in $results) {
        if (-not $r.DeltaGuid) { continue }
        Write-Host ("       Import-GPO -BackupId '{0}' -Path '{1}' -TargetName 'TEST Delta' -CreateIfNeeded" -f `
            $r.DeltaGuid, $r.Root)
    }
    Write-Host "       Get-GPOReport -Name 'TEST Delta' -ReportType Html -Path .\test.html"
    Write-Host "     Confirm EVERY expected setting appears, cross-checked against"
    Write-Host "     .\ApplyBaselinev2.ps1 -Export  output. A bad Backup.xml does NOT"
    Write-Host "     error - it silently drops settings." -ForegroundColor Yellow
    Write-Host "  3. Link the GPOs to the OU, with the delta GPO at Link Order 1"
    Write-Host "     (highest precedence) so it overrides the baseline."
}

if (@($results | Where-Object { $_.HasProblem }).Count -gt 0) { exit 1 }
exit 0
