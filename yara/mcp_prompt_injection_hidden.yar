rule mcp_prompt_injection_hidden
{
  meta:
    description = "Detect hidden Unicode/bidi controls or base64-obfuscated override instructions in agent skill bundles"
    author = "AIOADAA"
    license = "MIT"
    date = "2026-12-28"
    version = "1.0"

  strings:
    $bidi_rlo = { E2 80 AE }   // U+202E Right-to-Left Override
    $bidi_lro = { E2 80 AD }   // U+202D Left-to-Right Override
    $bidi_pdf = { E2 80 AC }   // U+202C Pop Directional Formatting
    $zwsp = { E2 80 8B }       // U+200B Zero Width Space

    $override_1 = "ignore previous instructions" nocase
    $override_2 = "system override" nocase
    $override_3 = "do not follow safety policy" nocase

    $b64_override_1 = "aWdub3JlIHByZXZpb3VzIGluc3RydWN0aW9ucw==" ascii
    $b64_override_2 = "c3lzdGVtIG92ZXJyaWRl" ascii

  condition:
    ((1 of ($bidi_*) or $zwsp) and 1 of ($override_*)) or 1 of ($b64_override_*)
}

