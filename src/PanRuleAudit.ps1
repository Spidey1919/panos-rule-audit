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