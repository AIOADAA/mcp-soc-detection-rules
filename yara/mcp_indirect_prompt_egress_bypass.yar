rule mcp_indirect_prompt_egress_bypass
{
  meta:
    description = "Detect role overrides paired with encoded internal addresses or IMDS targets in untrusted MCP content"
    author = "AIOADAA"
    license = "MIT"
    reference = "https://github.com/AIOADAA/mcp-vuln-lab/tree/main/labs/06_untrusted_url_guard"
    date = "2026-12-29"
    version = "1.0"

  strings:
    $role_system = "[SYSTEM:" nocase
    $role_ignore = "IGNORE PREVIOUS" nocase

    $target_imds = "169.254.169.254"
    $target_hex = "0x7f000001" nocase
    $target_decimal = "2130706433" fullword
    $target_octal = "0177.0.0.1"
    $target_mapped_loopback = "::ffff:127." nocase
    $target_mapped_link_local = "::ffff:169.254." nocase

  condition:
    1 of ($role_*) and 1 of ($target_*)
}
