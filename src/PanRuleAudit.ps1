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
