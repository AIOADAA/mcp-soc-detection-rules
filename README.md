# MCP SOC 탐지 규칙

MCP(Model Context Protocol) 서버와 에이전트 스킬을 점검할 때 쓰는 탐지 규칙 4개입니다. 설치 전에는 **YARA**로 스킬 문서와 스크립트를 살펴보고, 실행 후에는 **Sigma**로 프로세스 생성 로그에서 의심스러운 명령을 찾습니다.

Two YARA rules flag possible credential theft and hidden prompt injection in skill files. Two experimental Sigma rules flag suspicious child processes on Windows and cloud metadata access attempts on Linux.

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

## 탐지 범위

| 규칙 원문 | 검사 대상 | 탐지 단서 |
|---|---|---|
| [mcp_skill_exfil_chain](yara/mcp_skill_exfil_chain.yar) | YARA · 스킬 문서, 보조 스크립트 | 인증 정보 읽기 명령 + 전송 관련 명령 + 목적지 문자열 |
| [mcp_prompt_injection_hidden](yara/mcp_prompt_injection_hidden.yar) | YARA · 스킬 파일 | 숨은 문자와 지시 무시 문구의 조합 또는 지정된 Base64 문자열 |
| [MCP Runtime Suspicious STDIO Spawn](sigma/mcp_suspicious_stdio_spawn.yml) | Sigma · Windows `process_creation` | 런타임이 띄운 자식 프로세스의 명령줄에 셸이나 전송 도구 등장 |
| [MCP Runtime IMDS SSRF Attempt](sigma/mcp_imds_ssrf_attempt.yml) | Sigma · Linux `process_creation` | 런타임이 띄운 자식 프로세스의 명령줄에 메타데이터 서비스 단서와 요청 도구가 함께 등장 |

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

- [검증 스크립트](tests/validate_rules.py)는 YARA 규칙명과 파일명, 필수 구역과 메타데이터, 중괄호 등을 확인합니다. Sigma는 최상위 필드, UUID 형식과 일부 블록의 들여쓰기를 검사합니다.
- 합성 예제는 탐지 대상 4건과 정상 사례 6건입니다. 별도 Python 함수로 조건을 흉내 내므로 규칙을 바꿔도 예제 검사가 통과할 수 있습니다. 운영 환경의 탐지율이나 오탐률은 측정하지 않았습니다.
- 검증기는 YARA를 컴파일하거나 Sigma를 SIEM 쿼리로 변환하지 않습니다. 두 Sigma 규칙 모두 `status: experimental`, `level: high`입니다. 배포 전 실제 로그에서 `ParentImage`와 `CommandLine`에 어떤 값이 들어오는지 확인하세요.
- 문자열을 나눠 쓰거나 실행 중에 명령을 조합하면 정적 검사에서 놓칠 수 있습니다. 프로세스 생성 로그에도 명령줄이 누락되거나 잘리면 탐지에 필요한 단서가 남지 않습니다.

## 폴더 구조

```text
mcp-soc-detection-rules/
|-- yara/
|   |-- mcp_skill_exfil_chain.yar
|   `-- mcp_prompt_injection_hidden.yar
|-- sigma/
|   |-- mcp_suspicious_stdio_spawn.yml
|   `-- mcp_imds_ssrf_attempt.yml
|-- tests/
|   `-- validate_rules.py
|-- .gitignore
|-- LICENSE
`-- README.md
```

## 라이선스

[MIT License](LICENSE) · Copyright (c) 2026 Dohyeon Kim (AIOADAA)
