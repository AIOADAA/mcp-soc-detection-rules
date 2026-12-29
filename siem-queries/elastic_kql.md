# Elastic KQL (ECS) 쿼리 번역

## 1) mcp_suspicious_stdio_spawn
```kql
host.os.type:"windows" and ((process.parent.executable:(*uvx* or *npx* or *node* or *python* or *python3*) or process.parent.name:(uvx or npx or node or python or python3)) and process.command_line:(*curl\ * or *wget\ * or *powershell* or *pwsh* or *bash\ -c* or *sh\ -c*))
```
FP 트리아지: 배포 스크립트/업데이터의 정상 셸 호출인지 변경 이력과 실행 계정 기준으로 먼저 확인.

## 2) mcp_imds_ssrf_attempt
```kql
host.os.type:"linux" and ((process.parent.executable:(*uvx* or *npx* or *node* or *python* or *python3*) or process.parent.name:(uvx or npx or node or python or python3)) and process.command_line:(*169.254.169.254* or *metadata.google.internal* or */latest/meta-data* or *Metadata-Flavor\:\ Google*) and process.command_line:(*curl\ * or *wget\ * or *Invoke-WebRequest* or *python\ -c*))
```
FP 트리아지: 클라우드 부트스트랩/자산 수집 작업 시간대와 일치하는지 먼저 대조.

## 3) cve_2025_6514_mcp_remote_cmdi
```kql
host.os.type:"linux" and ((process.parent.executable:(*mcp-remote* or *node* or *npx*) or process.parent.name:(mcp-remote or node or npx)) and process.command_line:(*authorization_endpoint* or *oauth* or *openid-configuration*) and process.command_line:(*bash\ -c* or *sh\ -c* or *$\(* or *&&* or *||* or *|* or *;*))
```
FP 트리아지: 승인된 OAuth 테스트 자동화인지, 실행된 하위 명령이 사전 허용 목록인지 확인.

## 4) cve_2025_49596_mcp_inspector_rce
```kql
host.os.type:"linux" and ((process.parent.executable:(*mcp-inspector* or *inspector* or *node* or *npx*) or process.parent.name:(mcp-inspector or inspector or node or npx)) and (process.command_line:(*bash\ -c* or *sh\ -c* or *cmd.exe\ /c* or *powershell* or *pwsh* or *curl\ * or *wget\ * or *python\ -c*) or (process.command_line:*/sse* and process.command_line:(*stdio* or *proxy* or *--server-command*))))
```
FP 트리아지: 개발자 로컬 디버깅 세션인지 포트, 사용자, 실행 시간으로 교차 확인.

## 5) cve_2025_53109_53110_filesystem_escape
```kql
host.os.type:"linux" and ((process.parent.executable:(*node* or *npx* or *server-filesystem*) or process.parent.name:(node or npx or server-filesystem)) and process.command_line:(*server-filesystem* or *@modelcontextprotocol/server-filesystem* or *allowed_directories* or *allowedDirectories*) and (process.command_line:(*ln\ -s* or *symlink*) or process.command_line:(*../* or */allowed_dir_evil* or */etc/passwd* or */etc/shadow* or *.ssh/* or *.bashrc* or *cron*)))
```
FP 트리아지: 의도된 파일시스템 보안 테스트가 아니라면 즉시 작업 디렉터리 이탈 여부와 대상 파일 경로를 확인.

## 6) mcp_encoded_imds_egress (Rule 11)
```kql
event.category:process and event.type:start and host.os.type:"linux" and ((process.parent.executable:(*mcp* or *uvx* or *npx* or *node* or *python* or *python3*) or process.parent.name:(*mcp* or uvx or npx or node or python or python3)) and process.command_line:(*0x7f000001* or *2130706433* or *0177.0.0.1* or *\:\:ffff\:127.0.0.1* or *\:\:ffff\:169.254.169.254* or *169.254.169.254*) and process.command_line:(*curl\ * or *wget\ * or *python* or *node*))
```
FP 트리아지: 로컬 상태 점검이나 클라우드 초기화 작업인지 실행 기록과 대조.
