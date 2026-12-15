function Get-RulesFromXml {
    param([Parameter(Mandatory)][xml]$Config)

    $nodes = $Config.SelectNodes("//rulebase/security/rules/entry")
    $position = 0
    foreach ($r in $nodes) {
        $position++
        [PSCustomObject]@{
            Position    = $position
            Name        = $r.name
            From        = @($r.from.member)
            To          = @($r.to.member)
            Source      = @($r.source.member)
            Destination = @($r.destination.member)
            Application = @($r.application.member)
            Service     = @($r.service.member)
            Action      = $r.action
            Disabled    = ($r.disabled -eq 'yes')
            LogEnd      = ($r.'log-end' -ne 'no')   # PAN-OS default is yes
            HasProfile  = [bool]$r.'profile-setting'
            Description = $r.description
        }
    }
}

function Test-AnyAny {
    param($Rules)
    foreach ($r in $Rules | Where-Object { $_.Action -eq 'allow' -and -not $_.Disabled }) {
        if ($r.Source -contains 'any' -and $r.Destination -contains 'any' -and
            $r.Application -contains 'any' -and $r.Service -contains 'any') {
            [PSCustomObject]@{
                Rule     = $r.Name
                Position = $r.Position
                Check    = 'AnyAny'
                Severity = 'High'
                Detail   = 'Allows any source, destination, application and service'
            }
        }
    }
}

function Test-BroadRule {
    param($Rules)
    foreach ($r in $Rules | Where-Object { $_.Action -eq 'allow' -and -not $_.Disabled }) {
        if (($r.Destination -contains 'any' -and $r.Service -contains 'any') -or
            $r.Application -contains 'any') {
            [PSCustomObject]@{
                Rule     = $r.Name
                Position = $r.Position
                Check    = 'BroadRule'
                Severity = 'Medium'
                Detail   = 'Allows any destination and service, or any application'
            }
        }
    }
}

function Test-NoProfile {
    param($Rules)
    foreach ($r in $Rules | Where-Object { $_.Action -eq 'allow' -and -not $_.Disabled }) {
        if  (-not $r.HasProfile) {
            [PSCustomObject]@{
                Rule     = $r.Name
                Position = $r.Position
                Check    = 'NoSecurityProfile'
                Severity = 'Medium'
                Detail   = 'Allow rule has no security profile (no threat inspection)'
            }
        }
    }
}

function Test-LoggingOff {
    param($Rules)
    foreach ($r in $Rules | Where-Object { $_.Action -eq 'allow' -and -not $_.Disabled }) {
        if (-not $r.LogEnd) {
            [PSCustomObject]@{
                Rule     = $r.Name
                Position = $r.Position
                Check    = 'LoggingOff'
                Severity = 'Medium'
                Detail   = 'Logging at session end is disabled (no audit trail)'
            }
        }
    }
}

function Test-Disabled {
    param($Rules)
    foreach ($r in $Rules) {
        if ($r.Disabled) {
            [PSCustomObject]@{
                Rule     = $r.Name
                Position = $r.Position
                Check    = 'Disabled'
                Severity = 'Low'
                Detail   = 'Rule is disabled (clean-up candidate)'
            }
        }
    }
}

function Test-NoDescription {
    param($Rules)
    foreach ($r in $Rules) {
        if ([string]::IsNullOrWhiteSpace($r.Description)) {
            [PSCustomObject]@{
                Rule     = $r.Name
                Position = $r.Position
                Check    = 'NoDescription'
                Severity = 'Low'
                Detail   = 'Rule has no description (purpose and owner unclear)'
            }
        }
    }
}

function Test-Covers {
    param($A, $B)
    ($A -contains 'any') -or (@($B | Where-Object { $A -notcontains $_ }).Count -eq 0)
}

function Test-Shadowed {
    param($Rules)
    $active = @($Rules | Where-Object { -not $_.Disabled })
    for ($i = 1; $i -lt $active.Count; $i++) {
        $b = $active[$i]
        for ($j = 0; $j -lt $i; $j++) {
            $a = $active[$j]
            $covered = (Test-Covers $a.From        $b.From) -and
                       (Test-Covers $a.To          $b.To) -and
                       (Test-Covers $a.Source      $b.Source) -and
                       (Test-Covers $a.Destination $b.Destination) -and
                       (Test-Covers $a.Application $b.Application) -and
                       (Test-Covers $a.Service     $b.Service)
            if ($covered) {
                [PSCustomObject]@{
                    Rule     = $b.Name
                    Position = $b.Position
                    Check    = 'Shadowed'
                    Severity = 'High'
                    Detail   = "Shadowed by earlier rule '$($a.Name)' (position $($a.Position)); this rule is never reached"
                }
                break
            }
        }
    }
}

function Invoke-AllChecks {
    param($Rules)
    @(
        Test-AnyAny        $Rules
        Test-BroadRule     $Rules
        Test-NoProfile     $Rules
        Test-LoggingOff    $Rules
        Test-Disabled      $Rules
        Test-NoDescription $Rules
        Test-Shadowed      $Rules
    )
}