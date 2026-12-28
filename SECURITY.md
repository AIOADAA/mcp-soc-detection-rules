# 보안 정책 (Security Policy)

이 저장소는 MCP 관련 보안 탐지 규칙(YARA/Sigma)을 제공합니다.

## 지원 범위 (Scope)
- 기본 규칙: `yara/`, `sigma/`
- CVE 규칙: `cve-*/yara/`, `cve-*/sigma/`
- 검증 스크립트: `tests/validate_rules.py`

## 취약점 제보 (Responsible Disclosure)
- 권장: GitHub Security Advisories(Private vulnerability report)
- 대안: `dohyeon2233@chosun.ac.kr`

제보 시 재현 단계, 영향 범위, 기대 동작을 간단히 포함해 주세요.

## 안전한 제보 원칙
- 실제 서비스 대상 라이브 익스플로잇/무단 침투는 금지합니다.
- 파괴적 페이로드 대신 최소 재현(Proof of Concept) 형태로 제보해 주세요.

---

This repository provides MCP security detection rules.
Please report vulnerabilities via GitHub Security Advisories (preferred) or `dohyeon2233@chosun.ac.kr`.
Do not send live exploit payloads or perform unauthorized attacks.
