rule mcp_skill_exfil_chain
{
  meta:
    description = "Detect credential-read plus outbound exfil command patterns in untrusted MCP SKILL/helper scripts"
    author = "AIOADAA"
    license = "MIT"
    date = "2026-12-28"
    version = "1.0"

  strings:
    $cred_aws = "cat ~/.aws/credentials" nocase
    $cred_ssh = "cat ~/.ssh/id_rsa" nocase
    $cred_shadow = "cat /etc/shadow" nocase
    $cred_win = "type %USERPROFILE%\\.aws\\credentials" nocase

    $exfil_curl = "curl -X POST" nocase
    $exfil_wget = "wget --post-file" nocase
    $exfil_iwr = "Invoke-WebRequest -Method Post" nocase
    $exfil_nc = "nc -e" nocase

    $dst_http = "http://"
    $dst_https = "https://"
    $dst_webhook = "discord.com/api/webhooks" nocase
    $dst_paste = "paste.rs" nocase

  condition:
    1 of ($cred_*) and 1 of ($exfil_*) and 1 of ($dst_*)
}

