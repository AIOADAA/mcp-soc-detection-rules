# Splunk SPL 쿼리 번역

## 1) mcp_suspicious_stdio_spawn
```spl
index=windows sourcetype=XmlWinEventLog EventCode=1 (ParentImage="*uvx*" OR ParentImage="*npx*" OR ParentImage="*node*" OR ParentImage="*python*" OR ParentImage="*python3*") (CommandLine="*curl *" OR CommandLine="*wget *" OR CommandLine="*powershell*" OR CommandLine="*pwsh*" OR CommandLine="*bash -c*" OR CommandLine="*sh -c*")
```
FP 트리아지: 정상 배포/업데이트 자동화에서 나온 명령인지 change ticket과 함께 확인.

## 2) mcp_imds_ssrf_attempt
Scope: Linux process creation. Adjust the source, event filter, and field mappings for your Linux Sysmon or auditd data.

```spl
index=linux sourcetype=* (ParentImage="*uvx*" OR ParentImage="*npx*" OR ParentImage="*node*" OR ParentImage="*python*" OR ParentImage="*python3*") (CommandLine="*169.254.169.254*" OR CommandLine="*metadata.google.internal*" OR CommandLine="*/latest/meta-data*" OR CommandLine="*Metadata-Flavor: Google*") (CommandLine="*curl *" OR CommandLine="*wget *" OR CommandLine="*Invoke-WebRequest*" OR CommandLine="*python -c*")
```
FP 트리아지: 클라우드 초기화 스크립트 여부를 호스트 역할 태그와 실행 시간대로 검증.

## 3) cve_2025_6514_mcp_remote_cmdi
Scope: Linux process events only (`logsource.product: linux`).

```spl
index=linux sourcetype=* (ParentImage="*mcp-remote*" OR ParentImage="*node*" OR ParentImage="*npx*") (CommandLine="*authorization_endpoint*" OR CommandLine="*oauth*" OR CommandLine="*openid-configuration*") (CommandLine="*bash -c*" OR CommandLine="*sh -c*" OR CommandLine="*$(*" OR CommandLine="*&&*" OR CommandLine="*||*" OR CommandLine="*|*" OR CommandLine="*;*")
```
FP 트리아지: OAuth 관련 정상 스크립트라도 셸 메타문자 포함 시 즉시 원본 입력값을 확인.

## 4) cve_2025_49596_mcp_inspector_rce
Scope: Linux process events only (`logsource.product: linux`).

```spl
index=linux sourcetype=* (ParentImage="*mcp-inspector*" OR ParentImage="*inspector*" OR ParentImage="*node*" OR ParentImage="*npx*") ((CommandLine="*bash -c*" OR CommandLine="*sh -c*" OR CommandLine="*cmd.exe /c*" OR CommandLine="*powershell*" OR CommandLine="*pwsh*" OR CommandLine="*curl *" OR CommandLine="*wget *" OR CommandLine="*python -c*") OR (CommandLine="*/sse*" AND (CommandLine="*stdio*" OR CommandLine="*proxy*" OR CommandLine="*--server-command*")))
```
FP 트리아지: 로컬 inspector 디버그 세션인지 사용자/단말/목적을 로그온 기록으로 교차 확인.

## 5) cve_2025_53109_53110_filesystem_escape
Scope: Linux process events only (`logsource.product: linux`).

```spl
index=linux sourcetype=* (ParentImage="*node*" OR ParentImage="*npx*" OR ParentImage="*server-filesystem*") (CommandLine="*server-filesystem*" OR CommandLine="*@modelcontextprotocol/server-filesystem*" OR CommandLine="*allowed_directories*" OR CommandLine="*allowedDirectories*") ((CommandLine="*ln -s*" OR CommandLine="*symlink*") OR (CommandLine="*../*" OR CommandLine="*/allowed_dir_evil*" OR CommandLine="*/etc/passwd*" OR CommandLine="*/etc/shadow*" OR CommandLine="*.ssh/*" OR CommandLine="*.bashrc*" OR CommandLine="*cron*"))
```
FP 트리아지: 정당한 테스트가 아니라면 허용 루트 밖 경로 접근 시도 여부를 파일 감사 로그로 즉시 확인.

## 6) mcp_encoded_imds_egress (Rule 11)
Scope: Linux process events only (`logsource.product: linux`).

```spl
index=linux source="*Sysmon*" EventCode=1 (ParentImage="*mcp*" OR ParentImage="*uvx*" OR ParentImage="*npx*" OR ParentImage="*node*" OR ParentImage="*python*" OR ParentImage="*python3*") (CommandLine="*0x7f000001*" OR CommandLine="*2130706433*" OR CommandLine="*0177.0.0.1*" OR CommandLine="*::ffff:127.0.0.1*" OR CommandLine="*::ffff:169.254.169.254*" OR CommandLine="*169.254.169.254*") (CommandLine="*curl *" OR CommandLine="*wget *" OR CommandLine="*python*" OR CommandLine="*node*")
```
FP 트리아지: 로컬 상태 점검이나 클라우드 초기화 작업인지 실행 기록과 대조.
