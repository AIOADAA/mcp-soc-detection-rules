# Microsoft Sentinel / Defender KQL (DeviceProcessEvents)

## 1) mcp_suspicious_stdio_spawn
```kql
DeviceProcessEvents
| where tolower(strcat(InitiatingProcessFolderPath, "\\", InitiatingProcessFileName)) has_any ("uvx", "npx", "node", "python", "python3")
| where tolower(ProcessCommandLine) has_any ("curl ", "wget ", "powershell", "pwsh", "bash -c", "sh -c")
```
FP 트리아지: 릴리스/배포 자동화 계정의 실행인지 먼저 분리해서 확인.

## 2) mcp_imds_ssrf_attempt
```kql
DeviceProcessEvents
| where tolower(strcat(InitiatingProcessFolderPath, "\\", InitiatingProcessFileName)) has_any ("uvx", "npx", "node", "python", "python3")
| where tolower(ProcessCommandLine) has_any ("169.254.169.254", "metadata.google.internal", "/latest/meta-data", "metadata-flavor: google")
| where tolower(ProcessCommandLine) has_any ("curl ", "wget ", "invoke-webrequest", "python -c")
```
FP 트리아지: 인프라 점검/부트스트랩 작업 승인 내역과 일치하면 우선 정상 가능성 검토.

## 3) cve_2025_6514_mcp_remote_cmdi
```kql
DeviceProcessEvents
| where tolower(strcat(InitiatingProcessFolderPath, "\\", InitiatingProcessFileName)) has_any ("mcp-remote", "node", "npx")
| where tolower(ProcessCommandLine) has_any ("authorization_endpoint", "oauth", "openid-configuration")
| where tolower(ProcessCommandLine) has_any ("bash -c", "sh -c", "cmd.exe /c", "powershell", "pwsh", "$(", "&&", "||", "|", ";")
```
FP 트리아지: 정상 OAuth 테스트라도 셸 연산자가 섞이면 입력값 오염 여부를 우선 확인.

## 4) cve_2025_49596_mcp_inspector_rce
```kql
DeviceProcessEvents
| where tolower(strcat(InitiatingProcessFolderPath, "\\", InitiatingProcessFileName)) has_any ("mcp-inspector", "inspector", "node", "npx")
| where tolower(ProcessCommandLine) has_any ("bash -c", "sh -c", "cmd.exe /c", "powershell", "pwsh", "curl ", "wget ", "python -c")
  or (
    tolower(ProcessCommandLine) has "/sse"
    and tolower(ProcessCommandLine) has "stdio"
    and tolower(ProcessCommandLine) has "proxy"
    and tolower(ProcessCommandLine) has "--server-command"
  )
```
FP 트리아지: 개발용 inspector 실행이라면 루프백 한정, 호출 출처, 실행 명령 허용 목록을 같이 확인.

## 5) cve_2025_53109_53110_filesystem_escape
```kql
DeviceProcessEvents
| where tolower(strcat(InitiatingProcessFolderPath, "\\", InitiatingProcessFileName)) has_any ("node", "npx", "server-filesystem")
| where tolower(ProcessCommandLine) has_any ("server-filesystem", "@modelcontextprotocol/server-filesystem", "allowed_directories", "alloweddirectories")
| where tolower(ProcessCommandLine) has_any ("ln -s", "symlink")
   or tolower(ProcessCommandLine) has_any ("../", "/allowed_dir_evil", "/etc/passwd", "/etc/shadow", ".ssh/", ".bashrc", "cron")
```
FP 트리아지: 테스트 목적이 아니라면 즉시 실제 접근 대상 경로가 허용 루트 밖인지 파일 접근 로그와 대조.
