/* Local rules for C2 frameworks and payload patterns common in CCDC red teams (V6-PLAN.md B6). Written for this
   project; string-based and deliberately loose: a hit is a lead for the timeline reviewer, not a verdict. */
rule Realm_Imix_Agent
{
    meta: description = "Realm C2 (spellshift) imix agent or its gRPC service names"
    strings:
        $a = "imix" ascii wide nocase
        $b = "c2.C2" ascii
        $c = "ClaimTasks" ascii
        $d = "ReportTaskOutput" ascii
        $e = "eldritch" ascii nocase
        $f = "tavern" ascii nocase
    condition: 2 of them
}
rule Sliver_Implant
{
    meta: description = "Sliver implant (BishopFox)"
    strings:
        $a = "sliverpb" ascii
        $b = "github.com/bishopfox/sliver" ascii
        $c = "sliver/protobuf" ascii
    condition: any of them
}
rule Havoc_Demon
{
    meta: description = "Havoc framework demon agent"
    strings:
        $a = "HavocFramework" ascii wide
        $b = "demon.x64" ascii wide nocase
    condition: any of them
}
rule Mythic_Agent
{
    meta: description = "Mythic C2 agent (Apollo, Poseidon, Medusa, ...)"
    strings:
        $a = "mythic" ascii wide nocase
        $b = "poseidon" ascii nocase
        $c = "apollo" ascii nocase
        $d = "/api/v1.4/agent_message" ascii
    condition: $d or ($a and ($b or $c))
}
rule Downloader_Script
{
    meta: description = "script that downloads and executes a payload"
    strings:
        $dl = /(wget|curl)[^\n]{1,200}(\|\s*(ba)?sh|chmod\s+\+x|;\s*\.\/)/ nocase
        $ps = /(iwr|Invoke-WebRequest|DownloadString|DownloadFile)[^\n]{1,200}(iex|Invoke-Expression|Start-Process)/ nocase
    condition: any of them
}
rule Reverse_Shell
{
    meta: description = "reverse shell one-liners"
    strings:
        $a = /\/dev\/tcp\/[0-9.]{7,15}\/[0-9]{2,5}/
        $b = "bash -i >&" ascii
        $c = /nc(at)?\s+(-e|-c)\s/
        $d = "mkfifo /tmp/" ascii
    condition: any of them
}
rule Persistence_Linux
{
    meta: description = "script adding persistence (cron, systemd, ssh keys, users)"
    strings:
        $a = /crontab\s+-|\/etc\/cron/ nocase
        $b = "authorized_keys" ascii
        $c = /systemctl\s+(enable|daemon-reload)/ nocase
        $d = /(useradd|adduser|usermod\s+-aG\s+(sudo|wheel))/ nocase
        $e = "/etc/rc.local" ascii
    condition: 2 of them
}
