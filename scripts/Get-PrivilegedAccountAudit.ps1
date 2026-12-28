[CmdletBinding()]
param(
    [ValidateRange(1,3650)][int]$InactiveDays = 90,
    [Parameter(Mandatory)][string]$OutputPath
)
$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory
$domain = Get-ADDomain
$server = $domain.PDCEmulator
$group = Get-ADGroup -Identity "$($domain.DomainSID.Value)-512" -Server $server
$cutoff = [DateTime]::UtcNow.AddDays(-$InactiveDays)
$rows = @(foreach ($member in Get-ADGroupMember -Identity $group -Recursive -Server $server) {
    if ($member.objectClass -ne 'user') {
        [pscustomobject]@{ Identity = $member.SID.Value; Status = 'NonUserReview'; Enabled = $null; LastLogonUtc = $null }
        continue
    }
    try {
        $user = Get-ADUser -Identity $member.SID.Value -Server $server -Properties LastLogonDate
        $last = $user.LastLogonDate
        $status = if (-not $user.Enabled) { 'Disabled' } elseif (-not $last) { 'UnknownLastLogon' } elseif ($last.ToUniversalTime() -lt $cutoff) { 'PotentiallyInactive' } else { 'Recent' }
        [pscustomobject]@{ Identity = $user.SID.Value; Status = $status; Enabled = $user.Enabled; LastLogonUtc = if ($last) { $last.ToUniversalTime().ToString('o') } else { $null } }
    } catch {
        [pscustomobject]@{ Identity = $member.SID.Value; Status = 'LookupFailed'; Enabled = $null; LastLogonUtc = $null }
    }
})
[ordered]@{ Scope = 'Current domain Domain Admins recursive membership'; GeneratedAtUtc = [DateTime]::UtcNow.ToString('o'); InactiveDays = $InactiveDays; Members = $rows } | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $OutputPath -Encoding UTF8
