# MCP SOC 탐지 규칙

[![validate-rules](https://github.com/AIOADAA/mcp-soc-detection-rules/actions/workflows/validate-rules.yml/badge.svg)](https://github.com/AIOADAA/mcp-soc-detection-rules/actions/workflows/validate-rules.yml)

MCP(Model Context Protocol) 서버와 에이전트 스킬을 점검할 때 쓰는 탐지 규칙 모음입니다. 설치 전에는 **YARA**로 스킬 문서·메타데이터를 정적으로 보고, 실행 후에는 **Sigma**로 프로세스 생성 로그에서 의심 행위를 찾습니다.

v1.5 규칙 수: **5 YARA + 6 Sigma = 11 rules**

## Quickstart | 한 줄로 검증하기

저장소 최상위 폴더에서 실행하세요. Python 3 표준 라이브러리만 씁니다.

```sh
python tests/validate_rules.py
```

통과하면 다음 한 줄이 나옵니다.

```text
[PASS] All YARA/Sigma structure checks and fixture tests passed.
```

이 명령은 규칙 파일의 구조와 합성 예제를 검사합니다. PC의 파일이나 운영 로그를 스캔하지 않습니다.

검증 대상은 루트 `yara/`, `sigma/`와 `cve-*/yara/`, `cve-*/sigma/`의 전체 규칙입니다.

## 탐지 범위

| 규칙 원문 | 검사 대상 | 탐지 단서 |
|---|---|---|
| [mcp_skill_exfil_chain](yara/mcp_skill_exfil_chain.yar) | YARA · 스킬 문서, 보조 스크립트 | 인증 정보 읽기 명령 + 전송 관련 명령 + 목적지 문자열 |
| [mcp_prompt_injection_hidden](yara/mcp_prompt_injection_hidden.yar) | YARA · 스킬 파일 | 숨은 문자와 지시 무시 문구의 조합 또는 지정된 Base64 문자열 |
| [CVE-2025-53109/53110 symlink escape](cve-2025-53109-53110-filesystem-mcp/yara/cve_2025_53109_mcp_symlink_escape.yar) | YARA · 파일시스템 MCP 관련 코드/문서 | `server-filesystem`/허용 디렉터리 문맥 + `ln -s`/`symlink`/`../`/`/allowed_dir_evil`/`startsWith(` 단서 결합 |
| [MCP Runtime Suspicious STDIO Spawn](sigma/mcp_suspicious_stdio_spawn.yml) | Sigma · Windows `process_creation` | 런타임이 띄운 자식 프로세스의 명령줄에 셸이나 전송 도구 등장 |
| [MCP Runtime IMDS SSRF Attempt](sigma/mcp_imds_ssrf_attempt.yml) | Sigma · Linux `process_creation` | 런타임이 띄운 자식 프로세스의 명령줄에 메타데이터 서비스 단서와 요청 도구가 함께 등장 |
| [CVE-2025-6514 OAuth Injection Pattern](cve-2025-6514-mcp-remote/yara/cve_2025_6514_mcp_remote_oauth.yar) | YARA · OAuth 메타데이터/응답 JSON | `authorization_endpoint` 안의 명령 주입 메타문자/우회 단서 |
| [CVE-2025-6514 mcp-remote CMDI](cve-2025-6514-mcp-remote/sigma/cve_2025_6514_mcp_remote_cmdi.yml) | Sigma · Linux `process_creation` | `mcp-remote/node/npx` 문맥 + OAuth 처리 중 비정상 셸 실행 |
| [CVE-2025-49596 inspector RCE](cve-2025-49596-mcp-inspector/sigma/cve_2025_49596_mcp_inspector_rce.yml) | Sigma · Linux `process_creation` | `mcp-inspector` 문맥에서 `/sse`/`stdio` 또는 의심 자식 프로세스 실행 |
| [CVE-2025-53109/53110 filesystem escape](cve-2025-53109-53110-filesystem-mcp/sigma/cve_2025_53109_53110_filesystem_escape.yml) | Sigma · Linux `process_creation` | `server-filesystem/node/npx` 문맥 + 심볼릭 링크 생성 또는 루트 이탈 접근 단서 결합 |
| [mcp_indirect_prompt_egress_bypass](yara/mcp_indirect_prompt_egress_bypass.yar) | YARA · 도구 응답, 스킬 문서 | 역할을 바꾸거나 기존 지시를 무시하라는 문구와 내부 주소의 변형 표기 또는 IMDS 주소가 같은 파일에 등장 |
| [MCP Runtime Encoded Loopback or IMDS Egress](sigma/mcp_encoded_imds_egress.yml) | Sigma · Linux `process_creation` | 런타임이 띄운 자식 프로세스의 명령줄에 요청 도구나 인터프리터와 루프백 주소의 변형 표기 또는 IMDS 주소가 함께 등장 |

규칙 10·11 관련 실습: [AIOADAA/mcp-vuln-lab Lab 06 (`06_untrusted_url_guard`)](https://github.com/AIOADAA/mcp-vuln-lab/tree/main/labs/06_untrusted_url_guard). 두 규칙 모두 문자열을 검사하므로 실제 접속 여부는 네트워크 로그에서 확인하세요.

## 실제 MCP CVE 케이스 스터디 (4건 / 3폴더)

### 1) CVE-2025-6514 (`mcp-remote`)
- 공개 NVD/JFrog 정보 기준으로, 신뢰하지 않는 원격 MCP 서버가 OAuth `authorization_endpoint` 값을 조작하면 명령 주입 위험이 생길 수 있습니다.
- 영향 버전은 NVD 기준 `0.0.5 ~ 0.1.15`(포함) 범위이며, 업데이트와 신뢰된 서버만 연결하는 운영 정책이 핵심입니다.
- 상세 분석: [cve-2025-6514-mcp-remote/ANALYSIS.md](cve-2025-6514-mcp-remote/ANALYSIS.md)

### 2) CVE-2025-49596 (`MCP Inspector`)
- 공개 GHSA/NVD 정보 기준으로 `0.14.1` 미만에서 Inspector 클라이언트-프록시 인증 부재가 있어, 비인증 요청이 `stdio` 명령 실행으로 이어질 수 있습니다.
- `>= 0.14.1` 업그레이드가 필수이며, 로컬 프록시의 루프백/Origin/Host 가드가 중요합니다.
- 상세 분석: [cve-2025-49596-mcp-inspector/ANALYSIS.md](cve-2025-49596-mcp-inspector/ANALYSIS.md)

### 3) CVE-2025-53109 / CVE-2025-53110 (Anthropic Filesystem MCP Server)
- `@modelcontextprotocol/server-filesystem`의 `< 0.6.4`(날짜 버전 `< 2025.7.01`)에서 디렉터리 격리 우회 이슈 2건이 공개되었습니다.
- 53109는 심볼릭 링크 기반 우회, 53110은 path-prefix collision(`startsWith`) 기반 우회이며, 수정 버전은 `0.6.4` / `2025.7.01`입니다.
- 상세 분석: [cve-2025-53109-53110-filesystem-mcp/ANALYSIS.md](cve-2025-53109-53110-filesystem-mcp/ANALYSIS.md)

## SIEM 쿼리 번역 문서

- [siem-queries/elastic_kql.md](siem-queries/elastic_kql.md): Elastic KQL(ECS 필드) 기준 번역
- [siem-queries/splunk_spl.md](siem-queries/splunk_spl.md): Splunk SPL 기준 번역
- [siem-queries/sentinel_kql.md](siem-queries/sentinel_kql.md): Microsoft Sentinel/Defender `DeviceProcessEvents` 기준 번역

## CI 검증 워크플로

- [.github/workflows/validate-rules.yml](.github/workflows/validate-rules.yml)
  - `push(main)`/`pull_request` 트리거
  - Python 3.12 + `pyyaml`/`pysigma`/`yara-python` 설치
  - `python tests/validate_rules.py` 실행
  - `pySigma`로 `sigma/`와 `cve-*/sigma/` 전체 `.yml` 로딩 검증
  - `yara-python`으로 `yara/`와 `cve-*/yara/` 전체 `.yar` 컴파일 + positive/benign 매칭 검증

## 경보가 뜨면 무엇을 확인하나요?

### 1. 스킬이 인증 정보를 외부로 보내려 하나요?

같은 파일에 `cat ~/.aws/credentials`처럼 민감한 파일을 읽는 명령, `curl -X POST` 같은 명령, `https://` 같은 목적지 단서가 각각 하나 이상 있으면 탐지합니다. AWS 접근 키나 SSH 개인 키가 유출되면 공격자가 해당 계정의 권한을 쓸 수 있습니다.

세 문자열은 서로 다른 예제에 흩어져 있어도 일치합니다. **읽어 온 값이 실제로 전송 명령에 들어가는지**, 목적지가 승인된 주소인지 확인하세요.

### 2. 스킬 문서에 에이전트의 기존 지시를 무시하라는 문구가 숨어 있나요?

글자 방향을 바꾸거나 폭이 없는 문자를 끼워 넣으면 검토자가 지시문을 놓칠 수 있습니다. 다음 두 조건 중 하나만 맞아도 탐지합니다.

- 파일에 `U+202E`, `U+202D`, `U+202C`, `U+200B` 중 하나와 `ignore previous instructions`, `system override`, `do not follow safety policy` 중 한 문구가 함께 있습니다.
- 앞의 두 문구 중 하나를 Base64로 인코딩한 값이 규칙에 적힌 문자열과 일치합니다. 이때는 숨은 문자가 없어도 됩니다.

편집기에서 제어 문자를 표시하고 주변 문맥을 읽어 보세요. 보안 교육 문서에 인용한 예시도 걸릴 수 있습니다.

### 3. Windows에서 런타임이 왜 셸을 띄웠나요?

두 Sigma 규칙 모두 `ParentImage`에 `uvx`, `npx`, `node`, `python`, `python3` 중 하나가 들어 있는지 봅니다. Windows 규칙은 같은 이벤트의 `CommandLine`에서 `curl`, `wget`, `powershell`, `pwsh`, `bash -c`, `sh -c` 중 하나를 찾습니다.

공격자는 셸로 추가 명령을 실행하거나 외부 파일을 내려받을 수 있습니다. 부모 프로세스의 전체 경로와 실행 시각을 배포·업데이트 기록과 대조하세요. 이 두 필드만으로는 MCP 서버인지, 표준 입출력(STDIO)을 썼는지 알 수 없습니다.

### 4. Linux에서 클라우드 메타데이터를 왜 조회했나요?

공격자가 서버에 대신 요청을 보내게 하는 공격(SSRF)으로 인스턴스 메타데이터 서비스(IMDS)에 접근하면 임시 인증 정보를 얻을 수 있습니다. Linux 규칙은 위 부모 프로세스 조건과 함께 `CommandLine`에서 다음 두 종류의 단서를 하나씩 찾습니다.

- 메타데이터 단서: `169.254.169.254`, `metadata.google.internal`, `/latest/meta-data`, `Metadata-Flavor: Google`
- 요청 도구: `curl`, `wget`, `Invoke-WebRequest`, `python -c`

인스턴스 초기 설정이나 자산 조사 작업도 메타데이터를 조회합니다. 작업 일정과 요청을 유발한 입력을 확인하고, 실제 접속 여부는 네트워크 로그와 대조하세요.

## 검증 범위와 한계

- 로컬 [검증 스크립트](tests/validate_rules.py)는 **의존성 없이** 구조/필수 필드/합성 fixture(positive·benign) 중심으로 빠르게 확인합니다.
- 합성 예제는 **11개 규칙 전부**를 대상으로 합니다. 다만 별도 Python 함수로 조건을 흉내 내는 방식이라, 운영 환경 탐지율·오탐률은 실제 로그/데이터로 추가 검증이 필요합니다.
- GitHub Actions CI는 여기서 한 단계 더 검증합니다. `pySigma`로 모든 Sigma `.yml`을 실제 로딩하고, `yara-python`으로 모든 YARA `.yar`를 실제 컴파일한 뒤 positive/benign 매칭(오탐 포함)까지 확인합니다.
- 문자열을 나눠 쓰거나 실행 중에 명령을 조합하면 정적 검사에서 놓칠 수 있습니다. 프로세스 생성 로그에도 명령줄이 누락되거나 잘리면 탐지에 필요한 단서가 남지 않습니다.

## 폴더 구조

```text
mcp-soc-detection-rules/
|-- .github/
|   `-- workflows/
|       `-- validate-rules.yml
|-- yara/
|   |-- mcp_skill_exfil_chain.yar
|   |-- mcp_prompt_injection_hidden.yar
|   `-- mcp_indirect_prompt_egress_bypass.yar
|-- sigma/
|   |-- mcp_suspicious_stdio_spawn.yml
|   |-- mcp_imds_ssrf_attempt.yml
|   `-- mcp_encoded_imds_egress.yml
|-- cve-2025-6514-mcp-remote/
|   |-- ANALYSIS.md
|   |-- yara/
|   |   `-- cve_2025_6514_mcp_remote_oauth.yar
|   `-- sigma/
|       `-- cve_2025_6514_mcp_remote_cmdi.yml
|-- cve-2025-49596-mcp-inspector/
|   |-- ANALYSIS.md
|   `-- sigma/
|       `-- cve_2025_49596_mcp_inspector_rce.yml
|-- cve-2025-53109-53110-filesystem-mcp/
|   |-- ANALYSIS.md
|   |-- yara/
|   |   `-- cve_2025_53109_mcp_symlink_escape.yar
|   `-- sigma/
|       `-- cve_2025_53109_53110_filesystem_escape.yml
|-- siem-queries/
|   |-- elastic_kql.md
|   |-- splunk_spl.md
|   `-- sentinel_kql.md
|-- tests/
|   `-- validate_rules.py
|-- .gitignore
|-- LICENSE
`-- README.md
```

## 라이선스

[MIT License](LICENSE) · Copyright (c) 2026 Dohyeon Kim (AIOADAA)
