# Microsoft Sentinel / Defender KQL (DeviceProcessEvents)

## 1) mcp_suspicious_stdio_spawn
```kql
// Scope: Windows process events only (logsource.product: windows)
DeviceProcessEvents
| join kind=inner (
    DeviceInfo
    | summarize arg_max(Timestamp, OSPlatform) by DeviceId
    | where OSPlatform startswith "Windows"
  ) on DeviceId
| where tolower(strcat(InitiatingProcessFolderPath, "\\", InitiatingProcessFileName)) contains "uvx"
   or tolower(strcat(InitiatingProcessFolderPath, "\\", InitiatingProcessFileName)) contains "npx"
   or tolower(strcat(InitiatingProcessFolderPath, "\\", InitiatingProcessFileName)) contains "node"
   or tolower(strcat(InitiatingProcessFolderPath, "\\", InitiatingProcessFileName)) contains "python"
   or tolower(strcat(InitiatingProcessFolderPath, "\\", InitiatingProcessFileName)) contains "python3"
| where tolower(ProcessCommandLine) contains "curl "
   or tolower(ProcessCommandLine) contains "wget "
   or tolower(ProcessCommandLine) contains "powershell"
   or tolower(ProcessCommandLine) contains "pwsh"
   or tolower(ProcessCommandLine) contains "bash -c"
   or tolower(ProcessCommandLine) contains "sh -c"
```
FP 트리아지: 릴리스/배포 자동화 계정의 실행인지 먼저 분리해서 확인.

## 2) mcp_imds_ssrf_attempt
```kql
// Scope: Linux process events only (logsource.product: linux)
DeviceProcessEvents
| join kind=inner (
    DeviceInfo
    | summarize arg_max(Timestamp, OSPlatform) by DeviceId
    | where OSPlatform == "Linux"
  ) on DeviceId
| where tolower(strcat(InitiatingProcessFolderPath, "/", InitiatingProcessFileName)) contains "uvx"
   or tolower(strcat(InitiatingProcessFolderPath, "/", InitiatingProcessFileName)) contains "npx"
   or tolower(strcat(InitiatingProcessFolderPath, "/", InitiatingProcessFileName)) contains "node"
   or tolower(strcat(InitiatingProcessFolderPath, "/", InitiatingProcessFileName)) contains "python"
   or tolower(strcat(InitiatingProcessFolderPath, "/", InitiatingProcessFileName)) contains "python3"
| where tolower(ProcessCommandLine) contains "169.254.169.254"
   or tolower(ProcessCommandLine) contains "metadata.google.internal"
   or tolower(ProcessCommandLine) contains "/latest/meta-data"
   or tolower(ProcessCommandLine) contains "metadata-flavor: google"
| where tolower(ProcessCommandLine) contains "curl "
   or tolower(ProcessCommandLine) contains "wget "
   or tolower(ProcessCommandLine) contains "invoke-webrequest"
   or tolower(ProcessCommandLine) contains "python -c"
```
FP 트리아지: 인프라 점검/부트스트랩 작업 승인 내역과 일치하면 우선 정상 가능성 검토.

## 3) cve_2025_6514_mcp_remote_cmdi
```kql
// Scope: Linux process events only (logsource.product: linux)
DeviceProcessEvents
| join kind=inner (
    DeviceInfo
    | summarize arg_max(Timestamp, OSPlatform) by DeviceId
    | where OSPlatform == "Linux"
  ) on DeviceId
| where tolower(strcat(InitiatingProcessFolderPath, "/", InitiatingProcessFileName)) contains "mcp-remote"
   or tolower(strcat(InitiatingProcessFolderPath, "/", InitiatingProcessFileName)) contains "node"
   or tolower(strcat(InitiatingProcessFolderPath, "/", InitiatingProcessFileName)) contains "npx"
| where tolower(ProcessCommandLine) contains "authorization_endpoint"
   or tolower(ProcessCommandLine) contains "oauth"
   or tolower(ProcessCommandLine) contains "openid-configuration"
| where tolower(ProcessCommandLine) contains "bash -c"
   or tolower(ProcessCommandLine) contains "sh -c"
   or ProcessCommandLine contains "$("
   or ProcessCommandLine contains "&&"
   or ProcessCommandLine contains "||"
   or ProcessCommandLine contains "|"
   or ProcessCommandLine contains ";"
```
FP 트리아지: 정상 OAuth 테스트라도 셸 연산자가 섞이면 입력값 오염 여부를 우선 확인.

## 4) cve_2025_49596_mcp_inspector_rce
```kql
// Scope: Linux process events only (logsource.product: linux)
DeviceProcessEvents
| join kind=inner (
    DeviceInfo
    | summarize arg_max(Timestamp, OSPlatform) by DeviceId
    | where OSPlatform == "Linux"
  ) on DeviceId
| where tolower(strcat(InitiatingProcessFolderPath, "/", InitiatingProcessFileName)) contains "mcp-inspector"
   or tolower(strcat(InitiatingProcessFolderPath, "/", InitiatingProcessFileName)) contains "inspector"
   or tolower(strcat(InitiatingProcessFolderPath, "/", InitiatingProcessFileName)) contains "node"
   or tolower(strcat(InitiatingProcessFolderPath, "/", InitiatingProcessFileName)) contains "npx"
| where (
    tolower(ProcessCommandLine) contains "bash -c"
    or tolower(ProcessCommandLine) contains "sh -c"
    or tolower(ProcessCommandLine) contains "cmd.exe /c"
    or tolower(ProcessCommandLine) contains "powershell"
    or tolower(ProcessCommandLine) contains "pwsh"
    or tolower(ProcessCommandLine) contains "curl "
    or tolower(ProcessCommandLine) contains "wget "
    or tolower(ProcessCommandLine) contains "python -c"
  )
  or (
    tolower(ProcessCommandLine) contains "/sse"
    and (
      tolower(ProcessCommandLine) contains "stdio"
      or tolower(ProcessCommandLine) contains "proxy"
      or tolower(ProcessCommandLine) contains "--server-command"
    )
  )
```
FP 트리아지: 개발용 inspector 실행이라면 루프백 한정, 호출 출처, 실행 명령 허용 목록을 같이 확인.

## 5) cve_2025_53109_53110_filesystem_escape
```kql
// Scope: Linux process events only (logsource.product: linux)
DeviceProcessEvents
| join kind=inner (
    DeviceInfo
    | summarize arg_max(Timestamp, OSPlatform) by DeviceId
    | where OSPlatform == "Linux"
  ) on DeviceId
| where tolower(strcat(InitiatingProcessFolderPath, "/", InitiatingProcessFileName)) contains "node"
   or tolower(strcat(InitiatingProcessFolderPath, "/", InitiatingProcessFileName)) contains "npx"
   or tolower(strcat(InitiatingProcessFolderPath, "/", InitiatingProcessFileName)) contains "server-filesystem"
| where tolower(ProcessCommandLine) contains "server-filesystem"
   or tolower(ProcessCommandLine) contains "@modelcontextprotocol/server-filesystem"
   or tolower(ProcessCommandLine) contains "allowed_directories"
   or tolower(ProcessCommandLine) contains "alloweddirectories"
| where tolower(ProcessCommandLine) contains "ln -s"
   or tolower(ProcessCommandLine) contains "symlink"
   or tolower(ProcessCommandLine) contains "../"
   or tolower(ProcessCommandLine) contains "/allowed_dir_evil"
   or tolower(ProcessCommandLine) contains "/etc/passwd"
   or tolower(ProcessCommandLine) contains "/etc/shadow"
   or tolower(ProcessCommandLine) contains ".ssh/"
   or tolower(ProcessCommandLine) contains ".bashrc"
   or tolower(ProcessCommandLine) contains "cron"
```
FP 트리아지: 테스트 목적이 아니라면 즉시 실제 접근 대상 경로가 허용 루트 밖인지 파일 접근 로그와 대조.

## 6) mcp_encoded_imds_egress (Rule 11)
```kql
// Scope: Linux process events only (logsource.product: linux)
DeviceProcessEvents
| join kind=inner (
    DeviceInfo
    | summarize arg_max(Timestamp, OSPlatform) by DeviceId
    | where OSPlatform == "Linux"
  ) on DeviceId
| where tolower(strcat(InitiatingProcessFolderPath, "/", InitiatingProcessFileName)) contains "mcp"
   or tolower(strcat(InitiatingProcessFolderPath, "/", InitiatingProcessFileName)) contains "uvx"
   or tolower(strcat(InitiatingProcessFolderPath, "/", InitiatingProcessFileName)) contains "npx"
   or tolower(strcat(InitiatingProcessFolderPath, "/", InitiatingProcessFileName)) contains "node"
   or tolower(strcat(InitiatingProcessFolderPath, "/", InitiatingProcessFileName)) contains "python"
   or tolower(strcat(InitiatingProcessFolderPath, "/", InitiatingProcessFileName)) contains "python3"
| where tolower(ProcessCommandLine) contains "0x7f000001"
   or tolower(ProcessCommandLine) contains "2130706433"
   or tolower(ProcessCommandLine) contains "0177.0.0.1"
   or tolower(ProcessCommandLine) contains "::ffff:127.0.0.1"
   or tolower(ProcessCommandLine) contains "::ffff:169.254.169.254"
   or tolower(ProcessCommandLine) contains "169.254.169.254"
| where tolower(ProcessCommandLine) contains "curl "
   or tolower(ProcessCommandLine) contains "wget "
   or tolower(ProcessCommandLine) contains "python"
   or tolower(ProcessCommandLine) contains "node"
```
FP 트리아지: 로컬 상태 점검이나 클라우드 초기화 작업인지 실행 기록과 대조.
